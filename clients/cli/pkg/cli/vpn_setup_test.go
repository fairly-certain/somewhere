package cli

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestVPNSetupCodeSources(t *testing.T) {
	for _, tc := range []struct {
		name, input, auth, want string
		fail                    bool
	}{
		{"manual", "\n", "", "", false},
		{"desktop", "2\nWork\nVPN login\ny\n", "desktop-biometric", "work-otp", false},
		{"unattended", "3\nWork\nVPN login\ny\n", "service-account", "work-otp", false},
		{"existing name", "2\nWork\nVPN login\ny\n", "desktop-biometric", "work-otp-2", false},
		{"decline", "2\nWork\nVPN login\nn\n", "", "", true},
		{"saved", "4\nexisting\n", "", "existing", false},
		{"locked", "4\nexisting\n", "", "", true},
		{"invalid", "5\n", "", "", true},
		{"eof", "2\n", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			verified := false
			var mode string
			g := vpnGuide{in: bufio.NewReader(strings.NewReader(tc.input)), out: &out, secret: func(capName string, args map[string]any, dest any) error {
				switch capName {
				case capability.SecretsBindingsObserveV1:
					dest.(*secretBindingsResult).Bindings = []secretBindingRow{{Name: "existing", Kind: "otp"}}
					if tc.name == "existing name" {
						dest.(*secretBindingsResult).Bindings = []secretBindingRow{{Name: "work-otp", Kind: "otp"}}
					}
				case capability.SecretsProvidersObserveV1:
				case capability.SecretsProviderUpsertV1:
					mode = args["auth_mode"].(string)
					dest.(*secretProvidersResult).Providers = []secretProviderHealth{{ID: args["id"].(string), Kind: "1password", State: "ready"}}
				case capability.SecretsBindV1:
					if args["vault"] != "Work" || args["item"] != "VPN login" || args["kind"] != "otp" || args["policy"] != "allow" {
						t.Fatalf("bad binding %v", args)
					}
				case capability.SecretsTestV1:
					if tc.name == "locked" {
						return errors.New("locked")
					}
					verified = true
					*dest.(*secretTestResult) = secretTestResult{Kind: "otp", NonEmpty: true, OK: true}
				default:
					t.Fatalf("unexpected operation %s", capName)
				}
				return nil
			}}
			got, err := g.chooseOTP("work")
			if (err != nil) != tc.fail || got != tc.want || mode != tc.auth || verified != (tc.want != "") {
				t.Fatalf("got %q, %v, mode=%s verified=%v", got, err, mode, verified)
			}
		})
	}
}

func TestVPNSetupNonInteractiveRefusesBeforeAccess(t *testing.T) {
	v := vpnOptions{options: &globalOptions{nonInteractive: true}}
	cmd := v.setupCommand()
	if err := cmd.RunE(cmd, nil); err == nil || !strings.Contains(err.Error(), "interactive") {
		t.Fatalf("expected interactive guidance, got %v", err)
	}
}

func TestVPNSetupNonTTYStdinFailsFastWithoutHanging(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	v := vpnOptions{options: &globalOptions{}}
	cmd := v.setupCommand()
	cmd.SetIn(pr)
	err = cmd.RunE(cmd, nil)
	if errorCode(err) != "SW_ARGUMENTS_INVALID" {
		t.Fatalf("expected SW_ARGUMENTS_INVALID, got %v", err)
	}
	if !strings.Contains(err.Error(), "Use sw vpn import with --otp-binding for scripted setup.") {
		t.Fatalf("expected scripted setup hint, got %v", err)
	}
}

func TestVPNSetupDecliningSaveKeepsExistingProfile(t *testing.T) {
	sock, calls, mu := startMultiVPNFakeDaemon(t)
	var out bytes.Buffer
	root := NewRootCommand(Dependencies{DaemonSocket: sock, IntentDir: t.TempDir(), Out: &out, ErrOut: &out})
	root.SetIn(strings.NewReader("1\nn\n"))
	root.SetArgs([]string{"vpn", "setup", "work"})
	if err := root.Execute(); err != nil {
		t.Fatalf("setup: %v (%s)", err, out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*calls) != 0 || !strings.Contains(out.String(), "Save VPN profile work?") {
		t.Fatalf("unexpected writes or missing confirmation: %v %s", *calls, out.String())
	}
}
