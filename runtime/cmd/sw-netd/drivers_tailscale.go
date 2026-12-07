package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/tailscale"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	tsnetUpTimeout            = 15 * time.Second
	tsnetNeedsLoginGrace      = 2 * time.Second
	tsnetStatusPollInterval   = 200 * time.Millisecond
	tsnetEditPrefsTimeout     = 5 * time.Second
	tsnetStateFileName        = "tailscaled.state"
	tsnetLegacyMaxMigrateSize = 4 << 20
)

func newProductionTailscaleDriver(rootMode bool) *tailscale.Driver {
	return &tailscale.Driver{
		Factory: newTSNetNodeFactory(rootMode),
	}
}

func newTSNetNodeFactory(rootMode bool) tailscale.NodeFactory {
	return func(ctx context.Context, stateDir, hostname string, authKey []byte, meta driver.ProfileMeta) (tailscale.NodeDialer, error) {
		dir := strings.TrimSpace(stateDir)
		if dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create tsnet state dir %q: %w", dir, err)
			}
			if !rootMode && meta.ID != "" {
				if legacyDir := legacyTSNetStateDir(meta.ID); legacyDir != "" {
					if err := migrateLegacyTSNetState(dir, legacyDir); err != nil {
						return nil, fmt.Errorf("migrate legacy tsnet state for %q: %w", meta.ID, err)
					}
				}
			}
		}

		srv := &tsnet.Server{
			Dir:      dir,
			Hostname: strings.TrimSpace(hostname),
			AuthKey:  strings.TrimSpace(string(authKey)),
		}
		if controlURL := strings.TrimSpace(configString(meta.Config, "control_url")); controlURL != "" {
			srv.ControlURL = controlURL
		}
		if configBool(meta.Config, "ephemeral", false) {
			srv.Ephemeral = true
		}
		if err := srv.Start(); err != nil {
			_ = srv.Close()
			return nil, fmt.Errorf("start tsnet server: %w", err)
		}
		if err := bringUpTSNetServer(ctx, srv, meta.ID, len(bytesTrimSpace(authKey)) > 0); err != nil {
			_ = srv.Close()
			return nil, err
		}
		return &tsnetNodeDialer{
			srv:   srv,
			hooks: extractNetstackDialHooks(srv),
		}, nil
	}
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func legacyTSNetStateDir(profileID string) string {
	id := strings.TrimSpace(profileID)
	if id == "" || strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".local", "state", "somewhere", "vpns", "profiles", id, "tsnet")
}

func migrateLegacyTSNetState(stateDir, legacyDir string) error {
	if strings.TrimSpace(stateDir) == "" || strings.TrimSpace(legacyDir) == "" {
		return nil
	}
	targetState := filepath.Join(stateDir, tsnetStateFileName)
	if _, err := os.Stat(targetState); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	legacyState := filepath.Join(legacyDir, tsnetStateFileName)
	fi, statErr := os.Lstat(legacyState)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		return statErr
	}
	if !fi.Mode().IsRegular() {
		return nil
	}

	entries, err := os.ReadDir(legacyDir)
	if err != nil {
		return err
	}
	dstRoot, err := os.OpenRoot(stateDir)
	if err != nil {
		return err
	}
	defer func() { _ = dstRoot.Close() }()

	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := ent.Name()
		if name == "" || name != filepath.Base(name) {
			continue
		}
		src := filepath.Join(legacyDir, name)
		if _, err := dstRoot.Stat(name); err == nil {
			continue
		}
		efi, err := os.Lstat(src)
		if err != nil || !efi.Mode().IsRegular() || efi.Size() > tsnetLegacyMaxMigrateSize {
			continue
		}
		data, err := os.ReadFile(filepath.Clean(src)) // #nosec G304 -- migrating user's legacy tsnet state files into new stateDir
		if err != nil {
			return err
		}
		f, openErr := dstRoot.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			clear(data)
			if errors.Is(openErr, os.ErrExist) {
				continue
			}
			return openErr
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		clear(data)
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func bringUpTSNetServer(ctx context.Context, srv *tsnet.Server, profileID string, hasAuthKey bool) error {
	upCtx, upCancel := context.WithTimeout(ctx, tsnetUpTimeout)
	defer upCancel()

	done := make(chan error, 1)
	go func() {
		_, err := srv.Up(upCtx)
		done <- err
	}()

	startedAt := time.Now()
	ticker := time.NewTicker(tsnetStatusPollInterval)
	defer ticker.Stop()

	for {
		select {
		case err := <-done:
			if err == nil {
				return enableTSNetRouteAll(ctx, srv)
			}
			if authErr := checkTSNetNeedsLogin(srv, profileID); authErr != nil {
				return authErr
			}
			return driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("bring up tsnet server: %v", err), "")
		case <-ticker.C:
			lc, err := srv.LocalClient()
			if err != nil {
				continue
			}
			pollCtx, pollCancel := context.WithTimeout(upCtx, 500*time.Millisecond)
			st, err := lc.StatusWithoutPeers(pollCtx)
			pollCancel()
			if err != nil || st == nil {
				continue
			}
			if st.BackendState == "NeedsLogin" {
				authURL := strings.TrimSpace(st.AuthURL)
				if authURL != "" || (!hasAuthKey && time.Since(startedAt) >= tsnetNeedsLoginGrace) {
					upCancel()
					_ = srv.Close()
					_ = <-done
					return needsLoginError(profileID, authURL)
				}
			}
		}
	}
}

func checkTSNetNeedsLogin(srv *tsnet.Server, profileID string) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	st, err := lc.StatusWithoutPeers(checkCtx)
	if err != nil || st == nil || st.BackendState != "NeedsLogin" {
		return nil
	}
	return needsLoginError(profileID, strings.TrimSpace(st.AuthURL))
}

func needsLoginError(profileID, authURL string) error {
	msg := fmt.Sprintf("tailscale profile %q requires login", profileID)
	if authURL != "" {
		msg = fmt.Sprintf("tailscale profile %q requires login (%s)", profileID, authURL)
	}
	return driver.NewError(
		driver.ReasonAuthRequired,
		msg,
		"provide ts_auth_key or complete login at the auth URL",
	)
}

func enableTSNetRouteAll(ctx context.Context, srv *tsnet.Server) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("tailscale local client unavailable: %v", err), "reconnect the Tailscale profile")
	}
	editCtx, cancel := context.WithTimeout(ctx, tsnetEditPrefsTimeout)
	defer cancel()
	if _, err := lc.EditPrefs(editCtx, &ipn.MaskedPrefs{
		Prefs:       ipn.Prefs{RouteAll: true},
		RouteAllSet: true,
	}); err != nil {
		return driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("enable tailscale subnet route acceptance (RouteAll): %v", err), "reconnect the Tailscale profile")
	}
	return nil
}

type tsnetStatusPrefsClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
}

type netstackDialHooks struct {
	useNetstackForIP func(netip.Addr) bool
	dialNetstackTCP  func(context.Context, netip.AddrPort) (net.Conn, error)
	dialNetstackUDP  func(context.Context, netip.AddrPort) (net.Conn, error)
}

func extractNetstackDialHooks(srv *tsnet.Server) netstackDialHooks {
	if srv == nil {
		return netstackDialHooks{}
	}
	sys := srv.Sys()
	if sys == nil {
		return netstackDialHooks{}
	}
	dialer, ok := sys.Dialer.GetOK()
	if !ok || dialer == nil {
		return netstackDialHooks{}
	}
	return netstackDialHooks{
		useNetstackForIP: dialer.UseNetstackForIP,
		dialNetstackTCP:  dialer.NetstackDialTCP,
		dialNetstackUDP:  dialer.NetstackDialUDP,
	}
}

type tsnetNodeDialer struct {
	srv    *tsnet.Server
	client tsnetStatusPrefsClient
	hooks  netstackDialHooks
}

func (d *tsnetNodeDialer) verifyTailnetDestination(ctx context.Context, rawAddr netip.Addr) error {
	if !rawAddr.IsValid() {
		return driver.NewError(driver.ReasonInvalidArgument, "invalid destination address", "")
	}
	lc := d.client
	if lc == nil {
		if d.srv == nil {
			return driver.NewError(driver.ReasonTunnelDown, "tailscale local client unavailable", "reconnect the Tailscale profile")
		}
		var err error
		lc, err = d.srv.LocalClient()
		if err != nil {
			return driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("tailscale local client unavailable: %v", err), "reconnect the Tailscale profile")
		}
	}
	return verifyTailnetDestinationWithClient(ctx, lc, rawAddr)
}

func (d *tsnetNodeDialer) resolveNetstackHooks() (netstackDialHooks, error) {
	h := d.hooks
	if (h.useNetstackForIP == nil || h.dialNetstackTCP == nil || h.dialNetstackUDP == nil) && d.srv != nil {
		live := extractNetstackDialHooks(d.srv)
		if h.useNetstackForIP == nil {
			h.useNetstackForIP = live.useNetstackForIP
		}
		if h.dialNetstackTCP == nil {
			h.dialNetstackTCP = live.dialNetstackTCP
		}
		if h.dialNetstackUDP == nil {
			h.dialNetstackUDP = live.dialNetstackUDP
		}
	}
	if h.useNetstackForIP == nil || h.dialNetstackTCP == nil || h.dialNetstackUDP == nil {
		return netstackDialHooks{}, driver.NewError(driver.ReasonTunnelDown, "tailscale netstack dialer unavailable", "reconnect the Tailscale profile")
	}
	return h, nil
}

func verifyTailnetDestinationWithClient(ctx context.Context, lc tsnetStatusPrefsClient, rawAddr netip.Addr) error {
	if !rawAddr.IsValid() {
		return driver.NewError(driver.ReasonInvalidArgument, "invalid destination address", "")
	}
	if lc == nil {
		return driver.NewError(driver.ReasonTunnelDown, "tailscale local client unavailable", "reconnect the Tailscale profile")
	}
	st, err := lc.Status(ctx)
	if err != nil || st == nil || st.BackendState != "Running" {
		state := "unknown"
		if st != nil && st.BackendState != "" {
			state = st.BackendState
		}
		return driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("tailscale node not running (state=%s)", state), "reconnect the Tailscale profile")
	}
	prefs, err := lc.GetPrefs(ctx)
	if err != nil || prefs == nil {
		return driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("tailscale prefs unavailable: %v", err), "reconnect the Tailscale profile")
	}
	dest := rawAddr.Unmap()
	if !isAddrAdmittedByTailnetStatus(dest, st, prefs.RouteAll) {
		return driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("destination %s is not routed over tailnet; refusing host egress fallback", dest),
			"add an approved Tailscale subnet route or enable a Tailscale exit node",
		)
	}
	return nil
}

func isAddrAdmittedByTailnetStatus(dest netip.Addr, st *ipnstate.Status, routeAll bool) bool {
	if !dest.IsValid() || st == nil || st.BackendState != "Running" {
		return false
	}
	dest = dest.Unmap()
	if dest.IsUnspecified() || dest.IsLoopback() {
		return false
	}

	if st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			if ip.IsValid() && ip.Unmap() == dest {
				return true
			}
		}
	}

	for _, peer := range st.Peer {
		if peer == nil || peer.Expired || (!peer.Online && !peer.Active) {
			continue
		}
		for _, ip := range peer.TailscaleIPs {
			if ip.IsValid() && ip.Unmap() == dest {
				return true
			}
		}
		if routeAll && peer.PrimaryRoutes != nil {
			for _, pfx := range peer.PrimaryRoutes.AsSlice() {
				if pfx.IsValid() && pfx.Bits() > 0 && pfx.Contains(dest) {
					return true
				}
			}
		}
		if peer.ExitNode {
			if peer.AllowedIPs != nil {
				for _, pfx := range peer.AllowedIPs.AsSlice() {
					if pfx.IsValid() && pfx.Bits() == 0 && pfx.Contains(dest) {
						return true
					}
				}
			}
			if peer.PrimaryRoutes != nil {
				for _, pfx := range peer.PrimaryRoutes.AsSlice() {
					if pfx.IsValid() && pfx.Bits() == 0 && pfx.Contains(dest) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (d *tsnetNodeDialer) prepareNetstackDial(ctx context.Context, addr netip.AddrPort) (netip.AddrPort, netstackDialHooks, error) {
	if !addr.IsValid() {
		return netip.AddrPort{}, netstackDialHooks{}, driver.NewError(driver.ReasonInvalidArgument, "invalid destination address", "")
	}
	dest := addr.Addr().Unmap()
	if err := d.verifyTailnetDestination(ctx, dest); err != nil {
		return netip.AddrPort{}, netstackDialHooks{}, err
	}
	hooks, err := d.resolveNetstackHooks()
	if err != nil {
		return netip.AddrPort{}, netstackDialHooks{}, err
	}
	if !hooks.useNetstackForIP(dest) {
		return netip.AddrPort{}, netstackDialHooks{}, driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("tailscale netstack has no peer route for %s", dest),
			"verify the Tailscale peer or subnet route is active",
		)
	}
	return netip.AddrPortFrom(dest, addr.Port()), hooks, nil
}

func (d *tsnetNodeDialer) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	normAddr, hooks, err := d.prepareNetstackDial(ctx, addr)
	if err != nil {
		return nil, err
	}
	conn, err := hooks.dialNetstackTCP(ctx, normAddr)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, driver.NewError(driver.ReasonTunnelDown, "tailscale netstack TCP dial returned nil connection", "reconnect the Tailscale profile")
	}
	return conn, nil
}

func (d *tsnetNodeDialer) DialUDP(ctx context.Context, addr netip.AddrPort) (driver.DatagramConn, error) {
	normAddr, hooks, err := d.prepareNetstackDial(ctx, addr)
	if err != nil {
		return nil, err
	}
	conn, err := hooks.dialNetstackUDP(ctx, normAddr)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, driver.NewError(driver.ReasonTunnelDown, "tailscale netstack UDP dial returned nil connection", "reconnect the Tailscale profile")
	}
	return &connDatagramAdapter{conn: conn}, nil
}

func (d *tsnetNodeDialer) Close() error {
	if d.srv == nil {
		return nil
	}
	return d.srv.Close()
}
