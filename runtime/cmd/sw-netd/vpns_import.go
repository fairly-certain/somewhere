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
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
	"github.com/fairly-certain/somewhere-net/pkg/driver/wireguard"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

const (
	compatEphemeralVaultSession = "compat-wg-ephemeral"
	legacyAutostartTimeout      = 30 * time.Second
)

type legacyHydrationResult struct {
	HTTPProxy    string
	SocksProxy   string
	ControlSock  string
	AutostartIDs []string
}

func defaultLegacyVPNsConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".config", "somewhere", "vpns.yaml")
}

func hydrateLegacyVPNsConfig(r *router.Router, cfg serveConfig, stderr io.Writer) (legacyHydrationResult, error) {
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

	hasPersistedDefault := explicitDefaultProfileID(r.ListProfiles()) != ""
	var autostartIDs []string

	for _, prof := range multiCfg.Profiles {
		isDefault := !hasPersistedDefault && multiCfg.Default != "" && multiCfg.Default == prof.ID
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
			preserveNativeProfileFields(&meta, existingMeta, hasPersistedDefault)
			if _, err := r.UpsertProfile(meta, nil); err != nil {
				secrets.Zero()
				if stderr != nil {
					_, _ = fmt.Fprintf(stderr, "sw-netd: warning updating legacy profile %q: %v\n", prof.ID, err)
				}
				continue
			}
			existing[prof.ID] = meta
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
		secrets.Zero()

		if prof.Enabled && !cfg.noAutostart {
			autostartIDs = append(autostartIDs, prof.ID)
		}
	}

	return legacyHydrationResult{
		HTTPProxy:    strings.TrimSpace(multiCfg.HTTPProxy),
		SocksProxy:   strings.TrimSpace(multiCfg.SocksProxy),
		ControlSock:  strings.TrimSpace(multiCfg.ControlSock),
		AutostartIDs: autostartIDs,
	}, nil
}

func autostartLegacyProfiles(ctx context.Context, r *router.Router, ownerUID int, ids []string, stderr io.Writer) {
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if st, ok := r.ProfileState(id); ok && st == driver.StateConnected {
			continue
		}
		sec, _ := r.Vault().Load(id, compatEphemeralVaultSession)
		connCtx, cancel := context.WithTimeout(ctx, legacyAutostartTimeout)
		_, connErr := r.Connect(connCtx, id, ownerUID, sec)
		cancel()
		sec.Zero()
		if connErr != nil && !errors.Is(connErr, context.Canceled) && stderr != nil {
			_, _ = fmt.Fprintf(stderr, "sw-netd: auto-connect profile %q failed: %v\n", id, connErr)
		}
	}
}

func preserveNativeProfileFields(dst *driver.ProfileMeta, existing driver.ProfileMeta, preserveDefault bool) {
	if len(existing.AllowHosts) > 0 {
		dst.AllowHosts = append([]string(nil), existing.AllowHosts...)
	}
	if existing.KillSwitch {
		dst.KillSwitch = true
	}
	if existing.AutoReconnect {
		dst.AutoReconnect = true
	}
	if existing.DNSMode != "" {
		dst.DNSMode = existing.DNSMode
	}
	if len(existing.SecretRefs) > 0 {
		refs := make(map[string]string, len(existing.SecretRefs))
		for k, v := range existing.SecretRefs {
			refs[k] = v
		}
		dst.SecretRefs = refs
	}
	if preserveDefault && configBool(existing.Config, metaKeyCompatDefault, false) {
		if dst.Config == nil {
			dst.Config = map[string]any{}
		}
		dst.Config[metaKeyCompatDefault] = true
	}
}

func convertLegacyProfile(prof multivpn.ProfileConfig, isDefault bool) (driver.ProfileMeta, driver.SecretMaterial, error) {
	drv := strings.TrimSpace(string(prof.Driver))
	if drv == "host-interface" {
		drv = "hostiface"
	}

	routes := make([]netip.Prefix, 0, len(prof.Routes))
	for _, raw := range prof.Routes {
		pfx, err := parsePrefixOrAddr(raw)
		if err != nil {
			return driver.ProfileMeta{}, driver.SecretMaterial{}, fmt.Errorf("invalid route %q: %w", raw, err)
		}
		routes = appendUniquePrefix(routes, pfx)
	}

	domains := append([]string(nil), prof.Domains...)
	dnsAddrs := make([]netip.Addr, 0, len(prof.DNS))
	for _, raw := range prof.DNS {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			dnsAddrs = appendUniqueAddr(dnsAddrs, addr.Unmap())
		} else if dom := normalizeDNSSearchDomain(trimmed); dom != "" {
			domains = appendUniqueStr(domains, dom)
		}
	}

	endpoint := strings.TrimSpace(prof.Target)
	if endpoint == "" {
		endpoint = strings.TrimSpace(prof.Remote)
	}
	mtu := prof.MTU

	normRouting, err := multivpn.NormalizeRoutingMode(prof.RoutingMode)
	if err != nil {
		return driver.ProfileMeta{}, driver.SecretMaterial{}, err
	}

	configMap := map[string]any{
		metaKeyCompatEnabled:      prof.Enabled,
		metaKeyCompatFromVPNsYAML: true,
		metaKeyCompatRoutingMode:  normRouting,
		"routing_mode":            normRouting,
		"full_tunnel":             normRouting == multivpn.RoutingFullTunnel,
		"route_nopull":            normRouting != multivpn.RoutingFullTunnel,
	}
	if isDefault {
		configMap[metaKeyCompatDefault] = true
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
		} else if socks := strings.TrimSpace(prof.SocksListen); socks != "" {
			configMap["socks_addr"] = socks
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

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		u := addr.Unmap()
		return netip.PrefixFrom(u, u.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR %q", raw)
}

func normalizeDNSSearchDomain(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.TrimPrefix(d, "~")
	d = strings.Trim(d, ".")
	return strings.ToLower(d)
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
