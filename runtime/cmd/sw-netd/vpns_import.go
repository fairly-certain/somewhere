package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
	"github.com/fairly-certain/somewhere-net/pkg/driver/wireguard"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

const compatEphemeralVaultSession = "compat-wg-ephemeral"

type legacyHydrationResult struct {
	HTTPProxy  string
	SocksProxy string
}

func defaultLegacyVPNsConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".config", "somewhere", "vpns.yaml")
}

func hydrateLegacyVPNsConfig(ctx context.Context, r *router.Router, cfg serveConfig, stderr io.Writer) (legacyHydrationResult, error) {
	configPath := strings.TrimSpace(cfg.vpnsConfig)
	if configPath == "" {
		configPath = defaultLegacyVPNsConfigPath()
		if configPath == "" {
			return legacyHydrationResult{}, nil
		}
	}

	raw, err := os.ReadFile(filepath.Clean(configPath)) // #nosec G304 -- non-root caller-supplied or default user vpns.yaml
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return legacyHydrationResult{}, nil
		}
		return legacyHydrationResult{}, fmt.Errorf("read vpns config %q: %w", configPath, err)
	}

	var multiCfg multivpn.MultiConfig
	if yamlErr := yaml.Unmarshal(raw, &multiCfg); yamlErr != nil {
		if jsonErr := json.Unmarshal(raw, &multiCfg); jsonErr != nil {
			return legacyHydrationResult{}, fmt.Errorf("parse vpns config %q: %w", configPath, yamlErr)
		}
	}

	yamlIDs := make(map[string]struct{}, len(multiCfg.Profiles))
	for _, prof := range multiCfg.Profiles {
		if id := strings.TrimSpace(prof.ID); id != "" {
			yamlIDs[id] = struct{}{}
		}
	}

	// Remove ghost profiles previously imported from vpns.yaml that were deleted
	// from vpns.yaml so they never cause SW_NET_DNS_CONFLICT on restart.
	existing := make(map[string]driver.ProfileMeta)
	for _, p := range r.ListProfiles() {
		if configBool(p.Config, metaKeyCompatFromVPNsYAML, false) {
			if _, stillPresent := yamlIDs[p.ID]; !stillPresent {
				_ = r.DeleteProfile(p.ID)
				r.Vault().Delete(p.ID, compatEphemeralVaultSession)
				continue
			}
		}
		existing[p.ID] = p
	}

	for _, prof := range multiCfg.Profiles {
		isDefault := multiCfg.Default != "" && multiCfg.Default == prof.ID
		meta, secrets, err := convertLegacyProfile(prof, isDefault)
		if err != nil {
			if stderr != nil {
				_, _ = fmt.Fprintf(stderr, "sw-netd: skipping legacy profile %q: %v\n", prof.ID, err)
			}
			continue
		}

		existingMeta, exists := existing[prof.ID]
		if !exists {
			if _, err := r.UpsertProfile(meta, nil); err != nil {
				secrets.Zero()
				if stderr != nil {
					_, _ = fmt.Fprintf(stderr, "sw-netd: skipping legacy profile %q: %v\n", prof.ID, err)
				}
				continue
			}
			existing[prof.ID] = meta
		} else if configBool(existingMeta.Config, metaKeyCompatFromVPNsYAML, false) {
			if _, err := r.UpsertProfile(meta, nil); err != nil && stderr != nil {
				_, _ = fmt.Fprintf(stderr, "sw-netd: warning updating legacy profile %q: %v\n", prof.ID, err)
			}
		}

		if len(secrets.Values) > 0 {
			if storeErr := r.Vault().Store(prof.ID, compatEphemeralVaultSession, secrets); storeErr != nil {
				secrets.Zero()
				if stderr != nil {
					_, _ = fmt.Fprintf(stderr, "sw-netd: skipping secrets for legacy profile %q: %v\n", prof.ID, storeErr)
				}
				continue
			}
		}

		if prof.Enabled && !cfg.noAutostart {
			if st, ok := r.ProfileState(prof.ID); !ok || st != driver.StateConnected {
				if _, connErr := r.Connect(ctx, prof.ID, cfg.ownerUID, secrets); connErr != nil && stderr != nil {
					_, _ = fmt.Fprintf(stderr, "sw-netd: auto-connect profile %q failed: %v\n", prof.ID, connErr)
				}
			}
		}
		secrets.Zero()
	}

	return legacyHydrationResult{
		HTTPProxy:  strings.TrimSpace(multiCfg.HTTPProxy),
		SocksProxy: strings.TrimSpace(multiCfg.SocksProxy),
	}, nil
}

func convertLegacyProfile(prof multivpn.ProfileConfig, isDefault bool) (driver.ProfileMeta, driver.SecretMaterial, error) {
	drv := strings.TrimSpace(string(prof.Driver))
	if drv == "host-interface" {
		drv = "hostiface"
	}

	routes := make([]netip.Prefix, 0, len(prof.Routes))
	for _, raw := range prof.Routes {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return driver.ProfileMeta{}, driver.SecretMaterial{}, fmt.Errorf("invalid route %q: %w", raw, err)
		}
		routes = append(routes, pfx.Masked())
	}

	dnsAddrs := make([]netip.Addr, 0, len(prof.DNS))
	for _, raw := range prof.DNS {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return driver.ProfileMeta{}, driver.SecretMaterial{}, fmt.Errorf("invalid dns server %q: %w", raw, err)
		}
		dnsAddrs = append(dnsAddrs, addr.Unmap())
	}

	domains := append([]string(nil), prof.Domains...)
	endpoint := strings.TrimSpace(prof.Target)
	if endpoint == "" {
		endpoint = strings.TrimSpace(prof.Remote)
	}
	mtu := prof.MTU

	configMap := map[string]any{
		metaKeyCompatEnabled:      prof.Enabled,
		metaKeyCompatFromVPNsYAML: true,
	}
	if isDefault {
		configMap[metaKeyCompatDefault] = true
	}
	if prof.RoutingMode != "" {
		configMap[metaKeyCompatRoutingMode] = prof.RoutingMode
	}
	if prof.Priority != 0 {
		configMap[metaKeyCompatPriority] = prof.Priority
	}
	if prof.SocksListen != "" {
		configMap[metaKeyCompatSocksListen] = prof.SocksListen
	}
	if prof.HTTPListen != "" {
		configMap[metaKeyCompatHTTPListen] = prof.HTTPListen
	}
	if prof.Protocol != "" {
		configMap["protocol"] = prof.Protocol
	}
	if prof.Username != "" {
		configMap["username"] = prof.Username
	}
	if prof.MFAMode != "" {
		configMap["mfa_mode"] = prof.MFAMode
	}

	secrets := driver.SecretMaterial{Values: map[string][]byte{}}

	if prof.AuthKey != "" {
		secrets.Values["ts_auth_key"] = []byte(prof.AuthKey)
	}
	if prof.AuthFile != "" {
		if err := loadLegacyAuthFile(prof.AuthFile, secrets.Values); err != nil {
			secrets.Zero()
			return driver.ProfileMeta{}, driver.SecretMaterial{}, err
		}
	}

	switch drv {
	case "wireguard":
		rawWG := strings.TrimSpace(prof.WGConfig)
		if rawWG == "" && strings.TrimSpace(prof.ConfigFile) != "" {
			data, err := os.ReadFile(filepath.Clean(prof.ConfigFile)) // #nosec G304 -- non-root legacy config_file
			if err != nil {
				secrets.Zero()
				return driver.ProfileMeta{}, driver.SecretMaterial{}, fmt.Errorf("read wireguard config %q: %w", prof.ConfigFile, err)
			}
			rawWG = string(data)
		}
		if rawWG != "" {
			if err := stripWireGuardConfig(rawWG, &endpoint, &mtu, &routes, &dnsAddrs, &domains, configMap, secrets.Values); err != nil {
				secrets.Zero()
				return driver.ProfileMeta{}, driver.SecretMaterial{}, err
			}
		}
	case "openvpn":
		rawOVPN := strings.TrimSpace(prof.OVPN)
		baseDir := ""
		if strings.TrimSpace(prof.ConfigFile) != "" {
			cleanedCfg := filepath.Clean(prof.ConfigFile)
			baseDir = filepath.Dir(cleanedCfg)
			if rawOVPN == "" {
				data, err := os.ReadFile(cleanedCfg) // #nosec G304 -- non-root legacy config_file
				if err != nil {
					secrets.Zero()
					return driver.ProfileMeta{}, driver.SecretMaterial{}, fmt.Errorf("read openvpn config %q: %w", prof.ConfigFile, err)
				}
				rawOVPN = string(data)
			}
		}
		if rawOVPN != "" {
			sanitized, err := stripOpenVPNSecrets(rawOVPN, baseDir, secrets.Values)
			if err != nil {
				secrets.Zero()
				return driver.ProfileMeta{}, driver.SecretMaterial{}, err
			}
			configMap["ovpn"] = sanitized
		}
	case "openconnect":
		if endpoint != "" {
			if isLoopbackHostPort(endpoint) && !strings.Contains(endpoint, "://") {
				configMap["socks_addr"] = endpoint
				endpoint = ""
			} else if !strings.Contains(endpoint, "://") {
				endpoint = "https://" + endpoint
			}
		}
	}

	meta := driver.ProfileMeta{
		ID:         prof.ID,
		Driver:     drv,
		Mode:       defaultModeForDriver(drv, prof.Protocol),
		Endpoint:   endpoint,
		DNSServers: dnsAddrs,
		Domains:    domains,
		Routes:     routes,
		MTU:        mtu,
		Config:     configMap,
	}
	return meta, secrets, nil
}

func isLoopbackHostPort(raw string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil || host == "" || port == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.Unmap().IsLoopback()
}

func defaultModeForDriver(drv, protocol string) string {
	switch drv {
	case "wireguard":
		return wireguard.ModeUserspaceNetstack
	case "openvpn":
		return openvpn.ModeTunNetns
	case "openconnect":
		switch strings.ToLower(strings.TrimSpace(protocol)) {
		case "anyconnect", "gp", "pulse", "fortinet":
			return strings.ToLower(strings.TrimSpace(protocol))
		default:
			return "anyconnect"
		}
	case "tailscale":
		return "tsnet-gateway"
	case "hostiface":
		return "enrolled-interface"
	default:
		return ""
	}
}

func loadLegacyAuthFile(path string, secretVals map[string][]byte) error {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- non-root legacy auth_file
	defer clear(raw)
	if err != nil {
		return fmt.Errorf("read auth_file %q: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		var authObj struct {
			Username   string `json:"username"`
			Password   string `json:"password"`
			Passphrase string `json:"passphrase"`
		}
		if err := json.Unmarshal(raw, &authObj); err == nil {
			if authObj.Username != "" {
				secretVals[openvpn.SecretKeyUsername] = []byte(authObj.Username)
			}
			if authObj.Password != "" {
				secretVals[openvpn.SecretKeyPassword] = []byte(authObj.Password)
			}
			if authObj.Passphrase != "" {
				secretVals[openvpn.SecretKeyPassphrase] = []byte(authObj.Passphrase)
			}
			return nil
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if len(lines) >= 1 && strings.TrimSpace(lines[0]) != "" {
		secretVals[openvpn.SecretKeyUsername] = []byte(strings.TrimSpace(lines[0]))
	}
	if len(lines) >= 2 && strings.TrimSpace(lines[1]) != "" {
		secretVals[openvpn.SecretKeyPassword] = []byte(strings.TrimSpace(lines[1]))
	}
	return nil
}
