package gcp

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

//go:embed retained-host-keys.awk
var retainedHostKeys []byte

// CloseBootstrap removes only Forge's exact temporary IAP rule, including after an interrupted setup.
func (s *Service) CloseBootstrap(ctx context.Context) error {
	rules, err := s.firewall(ctx)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if rule.Name != s.Config.Instance+"-bootstrap-iap" {
			continue
		}
		if rule.Description != ownership || base(rule.Network) != s.Config.Network || rule.Direction != "INGRESS" || rule.Priority != 900 || len(rule.SourceRanges) != 1 || rule.SourceRanges[0] != "35.235.240.0/20" || len(rule.TargetTags) != 1 || rule.TargetTags[0] != s.Config.Instance || len(rule.Allowed) != 1 || rule.Allowed[0].Protocol != "tcp" || len(rule.Allowed[0].Ports) != 1 || rule.Allowed[0].Ports[0] != "22" {
			return errors.New("bootstrap firewall rule has unexpected ownership or contents; refusing to delete it")
		}
		_, err := s.run(ctx, "compute", "firewall-rules", "delete", rule.Name)
		return err
	}
	return nil
}

// Bootstrap uses authenticated IAP only for installation. Private profile bytes travel over SSH stdin.
func (s *Service) Bootstrap(ctx context.Context, binary string, bundle workvpn.Bundle) (result map[string]any, err error) {
	if _, err := bundle.OpenVPNConfig(); err != nil {
		return nil, err
	}
	if err := workvpn.CheckDaemonBinary(binary); err != nil {
		return nil, err
	}
	err = s.withIAP(ctx, func() error {
		payload, err := installationArchive(binary, bundle)
		if err != nil {
			return err
		}
		// Only this fixed command enters a shell. All variable data is inside the SSH stream.
		script := `sudo /bin/bash -c 'set -euo pipefail; umask 077; d=$(mktemp -d /tmp/forge-vpn.XXXXXXXXXX); trap '\''rm -rf -- "$d"'\'' EXIT; tar --no-same-owner --no-same-permissions -xf - -C "$d"; bash "$d/install.sh" >/dev/null 2>&1; touch /etc/default/instance_configs.cfg; awk -f "$d/retained-host-keys.awk" /etc/default/instance_configs.cfg > "$d/instance-configs"; install -m 0644 "$d/instance-configs" /etc/default/instance_configs.cfg; install -m 0755 "$d/sw-vpnd" /usr/local/sbin/sw-vpnd; /usr/local/sbin/sw-vpnd install < "$d/bundle.json"; echo SOMEWHERE_VPN_TAILSCALE_STATUS; /usr/local/sbin/sw-vpnd enrol'`
		data, err := s.ssh(ctx, script, bytes.NewReader(payload))
		clear(payload)
		if err != nil {
			return err
		}
		result, err = bootstrapState(data)
		return err
	})
	return result, err
}

func (s *Service) withIAP(ctx context.Context, action func() error) (err error) {
	st, err := s.Status(ctx)
	if err != nil {
		return err
	}
	if st.Instance == nil || st.State != "RUNNING" {
		return errors.New("start the gateway with sw vpn up before installation")
	}
	if err := s.CloseBootstrap(ctx); err != nil {
		return err
	}
	if err := s.ensureFirewall(ctx); err != nil {
		return err
	}
	if _, err := s.run(ctx, "compute", "firewall-rules", "create", s.Config.Instance+"-bootstrap-iap", "--network="+s.Config.Network, "--direction=INGRESS", "--priority=900", "--action=ALLOW", "--rules=tcp:22", "--source-ranges=35.235.240.0/20", "--target-tags="+s.Config.Instance, "--description="+ownership); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if closeErr := s.CloseBootstrap(cleanup); closeErr != nil {
			err = errors.Join(err, errors.New("temporary IAP rule cleanup failed; run sw vpn close-bootstrap"))
		}
	}()

	return action()
}

// WithBootstrapControl provides explicit emergency control while Tailscale is unavailable.
func (s *Service) WithBootstrapControl(ctx context.Context, action func(workvpn.Control) error) error {
	return s.withIAP(ctx, func() error {
		return action(func(ctx context.Context, request workvpn.Request) (workvpn.Response, error) {
			data, err := json.Marshal(request)
			if err != nil {
				return workvpn.Response{}, err
			}
			defer clear(data)
			result, err := s.ssh(ctx, "echo SW_VPN_CONTROL; sudo /usr/local/sbin/sw-vpnd request", bytes.NewReader(data))
			if err != nil {
				return workvpn.Response{}, err
			}
			_, payload, ok := bytes.Cut(result, []byte("SW_VPN_CONTROL\n"))
			if !ok {
				return workvpn.Response{}, errors.New("gateway control response frame is missing")
			}
			var response workvpn.Response
			if err := json.Unmarshal(payload, &response); err != nil {
				return response, fmt.Errorf("invalid gateway control response: %w", err)
			}
			if response.Status.Protocol != workvpn.Protocol {
				return response, errors.New("gateway control protocol mismatch")
			}
			return response, nil
		})
	})
}

func installationArchive(binary string, bundle workvpn.Bundle) ([]byte, error) {
	data, err := os.ReadFile(binary)
	if err != nil {
		return nil, err
	}
	if len(data) > 64<<20 {
		return nil, errors.New("daemon binary exceeds 64 MiB")
	}
	private, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	defer clear(private)
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"sw-vpnd", data}, {"install.sh", workvpn.InstallerScript}, {"retained-host-keys.awk", retainedHostKeys}, {"bundle.json", private}} {
		if err := writer.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.data))}); err != nil {
			return nil, err
		}
		if _, err := writer.Write(entry.data); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func (s *Service) ssh(ctx context.Context, command string, input io.Reader) ([]byte, error) {
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gcloud", Args: []string{"compute", "ssh", s.Config.Instance, "--tunnel-through-iap", "--zone=" + s.Config.Zone, "--project=" + s.Config.Project, "--account=" + s.Config.Account, "--quiet", "--verbosity=error", "--command=" + command, "--", "-T", "-oBatchMode=yes", "-oConnectTimeout=30", "-oServerAliveInterval=15", "-oServerAliveCountMax=3"}, Stdin: input, Env: map[string]string{"CLOUDSDK_CORE_LOG_HTTP": "false"}})
	if err != nil {
		return nil, fmt.Errorf("private IAP installation failed; check Google authentication, OS Login, IAP access and the supported profile: %w", err)
	}
	return result.Stdout, nil
}

func bootstrapState(data []byte) (map[string]any, error) {
	marker := []byte("SOMEWHERE_VPN_TAILSCALE_STATUS\n")
	_, payload, ok := bytes.Cut(data, marker)
	if !ok || bytes.Contains(payload, marker) {
		return nil, errors.New("installation completed but its Tailscale response frame is missing or ambiguous")
	}
	var state map[string]any
	if err := json.Unmarshal(payload, &state); err != nil {
		return nil, fmt.Errorf("installation completed but Tailscale state could not be read: %w", err)
	}
	return state, nil
}
