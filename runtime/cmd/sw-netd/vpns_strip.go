package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/wireguard"
)

func stripWireGuardConfig(
	raw string,
	endpoint *string,
	mtu *int,
	routes *[]netip.Prefix,
	dnsAddrs *[]netip.Addr,
	domains *[]string,
	configMap map[string]any,
	secretVals map[string][]byte,
) error {
	section := ""
	peerSections := 0
	var localAddrs []string
	var allowedIPs []netip.Prefix
	var peerPubKey string
	var keepalive, listenPort int

	for idx, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if hashIdx := strings.IndexAny(line, "#;"); hashIdx >= 0 {
			line = strings.TrimSpace(line[:hashIdx])
			if line == "" {
				continue
			}
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peerSections++
				if peerSections > 1 {
					return driver.NewError(
						driver.ReasonInvalidArgument,
						"wireguard config contains multiple [Peer] sections; only a single [Peer] is supported",
						"provide a WireGuard configuration with a single [Peer] section",
					)
				}
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return fmt.Errorf("invalid wireguard config line %d", idx+1)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch key {
		case "preup", "postup", "predown", "postdown", "saveconfig":
			return driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("wireguard lifecycle hook %q is prohibited", key),
				"remove lifecycle hooks from WireGuard configuration",
			)
		}

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				if val != "" {
					secretVals[wireguard.SecretKeyPrivate] = []byte(val)
				}
			case "address":
				localAddrs = append(localAddrs, splitCSV(val)...)
			case "dns":
				for _, part := range splitCSV(val) {
					if addr, err := netip.ParseAddr(part); err == nil {
						*dnsAddrs = appendUniqueAddr(*dnsAddrs, addr.Unmap())
					} else if dom := normalizeDNSSearchDomain(part); dom != "" {
						*domains = appendUniqueStr(*domains, dom)
					}
				}
			case "mtu":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && *mtu == 0 {
					*mtu = n
				}
			case "listenport":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					listenPort = n
				}
			}
		case "peer":
			switch key {
			case "publickey":
				peerPubKey = val
			case "presharedkey":
				if val != "" {
					secretVals[wireguard.SecretKeyPreshared] = []byte(val)
				}
			case "allowedips":
				for _, part := range splitCSV(val) {
					if pfx, err := parsePrefixOrAddr(part); err == nil {
						allowedIPs = append(allowedIPs, pfx)
					}
				}
			case "endpoint":
				if val != "" && *endpoint == "" {
					*endpoint = val
				}
			case "persistentkeepalive":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					keepalive = n
				}
			}
		}
	}

	if len(localAddrs) > 0 {
		configMap["local_addresses"] = localAddrs
		configMap["address"] = strings.Join(localAddrs, ",")
	}
	if peerPubKey != "" {
		configMap["peer_public_key"] = peerPubKey
	}
	for _, pfx := range allowedIPs {
		*routes = appendUniquePrefix(*routes, pfx)
	}
	if len(*routes) > 0 {
		strs := make([]string, 0, len(*routes))
		for _, pfx := range *routes {
			strs = append(strs, pfx.String())
		}
		configMap["allowed_ips"] = strs
	}
	if len(*dnsAddrs) > 0 {
		strs := make([]string, 0, len(*dnsAddrs))
		for _, a := range *dnsAddrs {
			strs = append(strs, a.String())
		}
		configMap["dns_servers"] = strs
	}
	if *mtu > 0 {
		configMap["mtu"] = *mtu
	}
	if keepalive > 0 {
		configMap["persistent_keepalive"] = keepalive
	}
	if listenPort > 0 {
		configMap["listen_port"] = listenPort
	}
	return nil
}
