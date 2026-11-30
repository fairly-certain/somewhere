package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

func dockerNetworkPrefixes(ctx context.Context, socket string) ([]NetworkBlocker, error) {
	info, err := os.Lstat(socket)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("local Docker network endpoint is not a Unix socket")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/networks", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("cannot inspect local Docker address ranges") //nolint:gocritic // debt(cause): drops the Docker API request error
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("local Docker network inventory is unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (8<<20)+1))
	if err != nil || len(data) > 8<<20 {
		return nil, errors.New("local Docker network inventory exceeds its limit")
	}
	var networks []struct {
		IPAM struct {
			Config []struct {
				Subnet string `json:"Subnet"`
			} `json:"Config"`
		} `json:"IPAM"`
	}
	if err := json.Unmarshal(data, &networks); err != nil {
		return nil, errors.New("invalid Docker network inventory") //nolint:gocritic // debt(cause): drops the Docker network inventory decode error
	}
	if networks == nil {
		return nil, errors.New("invalid Docker network inventory")
	}
	result := []NetworkBlocker{}
	for _, network := range networks {
		for _, config := range network.IPAM.Config {
			if config.Subnet == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(config.Subnet)
			if err != nil {
				return nil, errors.New("invalid Docker subnet") //nolint:gocritic // debt(cause): drops the Docker subnet parse error
			}
			if prefix.Addr().Is4() {
				result = append(result, NetworkBlocker{Prefix: prefix.Masked().String(), Source: "docker"})
			}
		}
	}
	return result, nil
}
