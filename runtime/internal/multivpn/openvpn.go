package multivpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fairly-certain/somewhere/runtime/internal/netenv"
	"github.com/fairly-certain/somewhere/runtime/internal/runner"
)

// ErrUnboundTunnelInterface is returned when an OpenVPN tunnel cannot bind
// outbound sockets to its tunnel interface or install its interface-scoped route,
// preventing protected traffic from silently escaping via default host egress.
var ErrUnboundTunnelInterface = errors.New("SW_VPN_UNBOUND_EGRESS: tunnel interface unavailable")

var errStaleConnGen = errors.New("stale openvpn connection generation")

type localInterface struct {
	Name  string
	Addrs []net.IP
}

var defaultBridgeDialer atomic.Pointer[BridgeDialFunc]

// SetBridgeDialer registers the default cross-netns Unix bridge dialer used when
// ProfileConfig.DialBridgeSocket is set without a per-profile DialBridge callback.
func SetBridgeDialer(fn BridgeDialFunc) {
	if fn == nil {
		defaultBridgeDialer.Store(nil)
		return
	}
	defaultBridgeDialer.Store(&fn)
}

type openvpnAuth struct {
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

// OpenVPNTunnel manages either a direct `.ovpn` OpenVPN process (driven over its
// local Unix management socket with 2FA/OTP challenge support) or bridges an
// existing per-instance OpenVPN gateway control socket / local SOCKS5 forwarder.
type OpenVPNTunnel struct {
	mu          sync.RWMutex
	routeMu     sync.Mutex
	profile     ProfileConfig
	status      TunnelStatus
	closed      bool
	exiting     bool
	mgmtSock    string
	mgmtConn    net.Conn
	mgmtWriteMu sync.Mutex
	// pendingChallenge stores server CRV1 state_id when answering a dynamic 2FA challenge.
	pendingChallenge  string
	pendingKind       string // "auth_otp", "crv1", or "private_key"
	runtimeCfgPath    string
	connGen           uint64
	everConnected     bool
	openedIface       string
	tunnelIface       string
	lastBoundIface    string
	routeErr          string
	pushedDNS         []string
	pushPending       []string
	claimedIfaceCheck func(string) bool
	onMonitorEvent    func(MonitorEvent)
	listInterfaces    func() ([]localInterface, error)
	routeRunner       runner.Runner
	useDarwinRoute    func() bool
	boundDialFactory  func(iface string) func(context.Context, string, string) (net.Conn, error)
	cancel            context.CancelFunc
}

// StartOpenVPN constructs a direct OpenVPN tunnel when inline OVPN or ConfigFile is set,
// or bridges an existing gateway control socket / SOCKS5 forwarder otherwise.
func StartOpenVPN(ctx context.Context, profile ProfileConfig) (Tunnel, error) {
	if strings.TrimSpace(profile.OVPN) != "" || (!profile.StrictRootMode && strings.TrimSpace(profile.ConfigFile) != "") {
		return startManagedOpenVPN(ctx, profile)
	}
	st := TunnelStatus{
		ID:              profile.ID,
		Driver:          DriverOpenVPN,
		State:           StateDisconnected,
		Endpoint:        firstNonEmpty(profile.Remote, profile.ControlSocket),
		Domains:         append([]string(nil), profile.Domains...),
		Routes:          append([]string(nil), profile.Routes...),
		SyntheticPrefix: profile.SyntheticPrefix,
		SocksAddr:       profile.SocksListen,
		MFAMode:         profile.MFAMode,
		UpdatedAt:       time.Now().UTC(),
	}
	if profile.ControlSocket != "" {
		if ok, detail := probeOpenVPNSocket(ctx, profile.ControlSocket); ok {
			st.State = StateConnected
		} else {
			st.Problem = detail
		}
	} else if profile.SocksListen != "" {
		st.State = StateConnected
		st.Endpoint = profile.SocksListen
	}
	return &OpenVPNTunnel{
		profile:           profile,
		status:            st,
		claimedIfaceCheck: profile.ClaimedInterfaceCheck,
	}, nil
}

func isExecutableFile(path string) bool {
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) {
		return false
	}
	info, err := os.Stat(cleaned) // #nosec G703 -- cleaned absolute path to configured or known openvpn binary
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// findOpenVPNBinary resolves the OpenVPN executable in strict precedence order:
//  1. Explicit profile override (`override`) or `SOMEWHERE_OPENVPN_BIN` env var.
//  2. Bundled `sw-openvpn` (exe-adjacent, ~/.local/bin, /usr/local/libexec/sw-vpn, PATH).
//  3. Legacy helper `/usr/local/libexec/sw-vpn/openvpn` or system/Homebrew `openvpn`.
func findOpenVPNBinary(override string) (string, error) {
	if explicit := strings.TrimSpace(override); explicit != "" {
		cleaned := filepath.Clean(explicit)
		if isExecutableFile(cleaned) {
			return cleaned, nil
		}
		return "", fmt.Errorf("configured openvpn_binary %q must be an absolute executable path", explicit)
	}
	if envBin := strings.TrimSpace(os.Getenv("SOMEWHERE_OPENVPN_BIN")); envBin != "" {
		cleaned := filepath.Clean(envBin)
		if isExecutableFile(cleaned) {
			return cleaned, nil
		}
		return "", fmt.Errorf("SOMEWHERE_OPENVPN_BIN %q must be an absolute executable path", envBin)
	}

	var bundled []string
	if exe, err := os.Executable(); err == nil {
		bundled = append(bundled, filepath.Join(filepath.Dir(exe), "sw-openvpn"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		bundled = append(bundled, filepath.Join(home, ".local", "bin", "sw-openvpn"))
	}
	bundled = append(bundled,
		"/usr/local/libexec/sw-vpn/sw-openvpn",
		"/opt/somewhere/bin/sw-openvpn",
	)
	for _, cand := range bundled {
		if isExecutableFile(cand) {
			return cand, nil
		}
	}
	if bin, err := exec.LookPath("sw-openvpn"); err == nil {
		return bin, nil
	}

	if isExecutableFile("/usr/local/libexec/sw-vpn/openvpn") {
		return "/usr/local/libexec/sw-vpn/openvpn", nil
	}
	if bin, err := exec.LookPath("openvpn"); err == nil {
		return bin, nil
	}
	candidates := []string{
		"/opt/homebrew/sbin/openvpn",
		"/opt/homebrew/bin/openvpn",
		"/usr/local/sbin/openvpn",
		"/usr/local/bin/openvpn",
		"/usr/sbin/openvpn",
		"/usr/bin/openvpn",
		"/sbin/openvpn",
	}
	for _, cand := range candidates {
		if isExecutableFile(cand) {
			return cand, nil
		}
	}
	if runtime.GOOS == "darwin" {
		return "", errors.New("sw-openvpn / openvpn binary not found (install bundled sw-openvpn or: brew install openvpn)")
	}
	return "", errors.New("sw-openvpn / openvpn binary not found on PATH or standard system paths")
}

func buildOpenVPNLaunchArgs(launchCfg, mgmtSock, routingMode string) []string {
	args := []string{
		"--config", launchCfg,
		"--management", mgmtSock, "unix",
		"--management-query-passwords",
		"--management-hold",
		"--auth-nocache",
		"--resolv-retry", "15",
		"--script-security", "1",
		"--verb", "3",
	}
	if routingMode != RoutingFullTunnel {
		// OpenVPN 2.7+ enables built-in `dns-updown` by default, which overrides macOS
		// SCDynamicStore (SearchOrder 5000) and Linux resolvconf/systemd-resolved with pushed
		// DNS servers, defeating Tailscale Split DNS (order 101800). Disable it in split/proxy
		// modes while remaining compatible with OpenVPN 2.6 via `ignore-unknown-option`.
		args = append(args, "--ignore-unknown-option", "dns-updown", "--dns-updown", "disable")
	}
	return args
}

func resolveManagedOpenVPNBinary(profile ProfileConfig) (string, error) {
	if profile.StrictRootMode || strings.TrimSpace(profile.PinnedOpenVPNBinary) != "" {
		bin := strings.TrimSpace(profile.PinnedOpenVPNBinary)
		if bin == "" {
			var err error
			bin, err = findOpenVPNBinary("")
			if err != nil {
				return "", err
			}
		}
		if !isExecutableFile(bin) {
			return "", fmt.Errorf("pinned openvpn binary %q is not an absolute executable file", bin)
		}
		if profile.StrictRootMode && strings.TrimSpace(profile.PinnedOpenVPNSHA256) == "" {
			return "", fmt.Errorf("%w: strict root mode requires a non-empty pinned openvpn sha256", ErrOpenVPNHashMismatch)
		}
		if err := VerifyFileSHA256(bin, profile.PinnedOpenVPNSHA256); err != nil {
			return "", err
		}
		return bin, nil
	}
	return findOpenVPNBinary(profile.OpenVPNBinary)
}

func chooseMgmtSocketPath(sockDir string) string {
	// Prefer a root-owned helper directory over /tmp whenever sun_path fits (~103 byte limit).
	name := fmt.Sprintf("m-%s.sock", randomHex6())
	if strings.TrimSpace(sockDir) != "" {
		cand := filepath.Join(sockDir, name)
		if len(cand) <= 96 {
			return cand
		}
	}
	for _, fallbackDir := range []string{"/var/run/somewhere/vpnd", "/run/somewhere/vpnd"} {
		if info, err := os.Stat(fallbackDir); err == nil && info.IsDir() {
			cand := filepath.Join(fallbackDir, name)
			if len(cand) <= 96 {
				return cand
			}
		}
	}
	mgmtSockDir := "/tmp"
	if info, statErr := os.Stat(mgmtSockDir); statErr != nil || !info.IsDir() {
		mgmtSockDir = os.TempDir()
	}
	return filepath.Join(mgmtSockDir, fmt.Sprintf("sw-ovpn-%s.sock", randomHex6()))
}

func startManagedOpenVPN(ctx context.Context, profile ProfileConfig) (Tunnel, error) {
	var rawOVPN string
	cfgPath := strings.TrimSpace(profile.ConfigFile)
	if strings.TrimSpace(profile.OVPN) != "" {
		rawOVPN = profile.OVPN
	} else if !profile.StrictRootMode && cfgPath != "" {
		rawBytes, err := os.ReadFile(cfgPath) // #nosec G304 -- user-mode explicit config path
		if err != nil {
			return nil, fmt.Errorf("vpn %q: openvpn config %s: %w", profile.ID, cfgPath, err)
		}
		rawOVPN = string(rawBytes)
	} else {
		return nil, fmt.Errorf("vpn %q: openvpn config content is required", profile.ID)
	}
	routingMode, err := NormalizeRoutingMode(profile.RoutingMode)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: %w", profile.ID, err)
	}
	bin, err := resolveManagedOpenVPNBinary(profile)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: %w", profile.ID, err)
	}

	sockDir := strings.TrimSpace(profile.StateDir)
	if sockDir == "" && cfgPath != "" {
		sockDir = filepath.Dir(cfgPath)
	}
	if sockDir == "" {
		sockDir = os.TempDir()
	}
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return nil, fmt.Errorf("vpn %q: create state dir: %w", profile.ID, err)
	}
	// Validate through the strict allowlist (always in root mode, and when inline OVPN is
	// supplied), resolve remote hostnames ahead of time, and enforce split-mode route isolation.
	launchCfg, runtimeCfg, err := prepareOpenVPNRuntimeConfigFromText(ctx, rawOVPN, sockDir, routingMode, true, resolveRemoteHost)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: prepare runtime config: %w", profile.ID, err)
	}
	mgmtSock := chooseMgmtSocketPath(sockDir)
	_ = os.Remove(mgmtSock)

	runCtx, cancel := context.WithCancel(context.Background())
	args := buildOpenVPNLaunchArgs(launchCfg, mgmtSock, routingMode)
	t := &OpenVPNTunnel{
		profile:           profile,
		mgmtSock:          mgmtSock,
		runtimeCfgPath:    runtimeCfg,
		claimedIfaceCheck: profile.ClaimedInterfaceCheck,
		cancel:            cancel,
		status: TunnelStatus{
			ID:              profile.ID,
			Driver:          DriverOpenVPN,
			State:           StateConnecting,
			RoutingMode:     routingMode,
			Endpoint:        profile.Remote,
			Domains:         append([]string(nil), profile.Domains...),
			Routes:          append([]string(nil), profile.Routes...),
			SyntheticPrefix: profile.SyntheticPrefix,
			SocksAddr:       profile.SocksListen,
			MFAMode:         profile.MFAMode,
			UpdatedAt:       time.Now().UTC(),
		},
	}

	var errBuf strings.Builder
	outCapture := &cappedWriter{
		b:      &errBuf,
		limit:  32768,
		onLine: t.observeOpenedInterface,
	}
	procDone := make(chan error, 1)
	go func() {
		_, runErr := (runner.ExecRunner{}).Run(runCtx, runner.Command{
			Name:   bin,
			Args:   args,
			Stdout: outCapture,
			Stderr: outCapture,
		})
		procDone <- runErr
	}()

	conn, err := dialOpenVPNMgmt(ctx, mgmtSock)
	if err != nil {
		cancel()
		_ = os.Remove(t.mgmtSock)
		if t.runtimeCfgPath != "" {
			if root, rErr := os.OpenRoot(filepath.Dir(t.runtimeCfgPath)); rErr == nil {
				_ = root.Remove(filepath.Base(t.runtimeCfgPath))
				_ = root.Close()
			}
		}
		detail := formatOpenVPNFailure(outCapture.String(), err.Error(), bin)
		return nil, fmt.Errorf("vpn %q: openvpn management socket failed (%s): %w", profile.ID, detail, err)
	}
	t.mgmtConn = conn
	go t.runManagementLoop(conn)
	go t.waitProcess(procDone, outCapture, bin)
	return t, nil
}

// resolveRemoteHost resolves an OpenVPN server hostname using the host resolver first
// (short timeout), falling back to direct public DNS (1.1.1.1, 9.9.9.9, 8.8.8.8) if
// the host's split-DNS resolver times out or is unreachable.
func resolveRemoteHost(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	sysCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	addrs, err := net.DefaultResolver.LookupHost(sysCtx, host)
	cancel()
	if err == nil && len(addrs) > 0 {
		return pickIPv4First(addrs), nil
	}
	for _, server := range []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"} {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, network, server)
			},
		}
		fbCtx, fbCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		addrs, err = r.LookupHost(fbCtx, host)
		fbCancel()
		if err == nil && len(addrs) > 0 {
			return pickIPv4First(addrs), nil
		}
	}
	return "", fmt.Errorf("resolve %q: %w", host, err)
}

func pickIPv4First(addrs []string) string {
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
			return a
		}
	}
	return addrs[0]
}

// prepareOpenVPNRuntimeConfig rewrites `remote <hostname>` directives to resolved IP
// literals when the host resolver fails (e.g. circular split-DNS), ensures OpenVPN 2.6+
// accepts legacy `--cipher` algorithms during NCP negotiation, and enforces split-mode
// route isolation (stripping `redirect-gateway`/`redirect-private`/`block-outside-dns`
// and filtering server-pushed default routes unless `routingMode == RoutingFullTunnel`).
// Returns (pathToUse, tempPathToClean).
func prepareOpenVPNRuntimeConfig(
	ctx context.Context,
	cfgPath, stateDir, routingMode string,
	resolve func(context.Context, string) (string, error),
) (string, string, error) {
	rawBytes, err := os.ReadFile(cfgPath) // #nosec G304 -- caller supplies local config path
	if err != nil {
		return "", "", err
	}
	return prepareOpenVPNRuntimeConfigFromText(ctx, string(rawBytes), stateDir, routingMode, true, resolve)
}

func prepareOpenVPNRuntimeConfigFromText(
	ctx context.Context,
	rawText, stateDir, routingMode string,
	enforcePolicy bool,
	resolve func(context.Context, string) (string, error),
) (string, string, error) {
	mode, err := NormalizeRoutingMode(routingMode)
	if err != nil {
		return "", "", err
	}
	text := rawText
	if enforcePolicy {
		res, pErr := ValidateAndNormalizeOVPN(rawText, mode)
		if pErr != nil {
			return "", "", pErr
		}
		text = res.Normalized
	}
	lines := strings.Split(text, "\n")
	hasDataCiphers := false
	remote, nobind, proto := -1, -1, ""
	hasRouteNoPull := false
	existingPullFilters := map[string]bool{}
	inBlock := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "<") && !strings.HasPrefix(trimmed, "</") && strings.HasSuffix(trimmed, ">") {
			inBlock = true
			continue
		}
		if strings.HasPrefix(trimmed, "</") {
			inBlock = false
			continue
		}
		if inBlock || trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "proto":
			if len(fields) > 1 {
				proto = fields[1]
			}
		case "nobind":
			nobind = i
		case "remote":
			if remote == -1 {
				remote = i
			} else {
				remote = -2
			}
			if len(fields) >= 2 && net.ParseIP(fields[1]) == nil {
				if ip, resErr := resolve(ctx, fields[1]); resErr == nil && ip != "" && ip != fields[1] {
					fields[1] = ip
					lines[i] = strings.Join(fields, " ")
				}
			}
		case "data-ciphers":
			hasDataCiphers = true
		case "route-nopull":
			hasRouteNoPull = true
		case "pull-filter":
			if mode != RoutingFullTunnel {
				// Strip user pull-filters in split/proxy modes so first-match-wins cannot bypass our ignore rules.
				lines[i] = "# stripped by somewhere (" + mode + "): " + trimmed
				continue
			}
			if len(fields) >= 3 && strings.EqualFold(fields[1], "ignore") {
				target := strings.Trim(fields[2], `"'`)
				existingPullFilters[strings.ToLower(target)] = true
			}
		case "redirect-gateway", "redirect-private", "block-outside-dns":
			if mode != RoutingFullTunnel {
				lines[i] = "# stripped by somewhere (" + mode + "): " + trimmed
			}
		}
	}
	if runtime.GOOS == "darwin" && mode != RoutingFullTunnel {
		bindVPNSource(lines, remote, nobind, proto, func(ip netip.Addr) netip.Addr { return darwinVPNSource(ctx, ip) })
	}
	if !hasDataCiphers {
		lines = append(lines, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
	}
	for _, ignored := range []string{"compress", "comp-lzo"} {
		if !existingPullFilters[ignored] {
			lines = append(lines, fmt.Sprintf(`pull-filter ignore %q`, ignored))
		}
	}
	if mode != RoutingFullTunnel {
		for _, ignored := range []string{
			"redirect-gateway",
			"redirect-private",
			"route-ipv6",
			"ifconfig-ipv6",
			"route 0.0.0.0 0.0.0.0",
			"route 0.0.0.0 128.0.0.0",
			"route 128.0.0.0 128.0.0.0",
			"route 100.64.0.0",
			"route 198.18.0.0",
		} {
			if !existingPullFilters[ignored] {
				lines = append(lines, fmt.Sprintf(`pull-filter ignore %q`, ignored))
			}
		}
		if mode == RoutingProxyOnly && !hasRouteNoPull {
			lines = append(lines, "route-nopull")
		}
	}
	f, err := os.CreateTemp(stateDir, "runtime-*.ovpn")
	if err != nil {
		return "", "", err
	}
	runtimePath := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(runtimePath)
		return "", "", err
	}
	if _, err := f.WriteString(strings.Join(lines, "\n")); err != nil {
		_ = f.Close()
		_ = os.Remove(runtimePath)
		return "", "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(runtimePath)
		return "", "", err
	}
	return runtimePath, runtimePath, nil
}

func dialOpenVPNMgmt(ctx context.Context, sockPath string) (net.Conn, error) {
	deadline := time.Now().Add(8 * time.Second)
	var d net.Dialer
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := d.DialContext(ctx, "unix", sockPath)
		if err == nil {
			return conn, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("timed out waiting for %s", sockPath)
}

func (o *OpenVPNTunnel) sendMgmtLine(line string) error {
	o.mgmtWriteMu.Lock()
	defer o.mgmtWriteMu.Unlock()
	if o.mgmtConn == nil {
		return errors.New("openvpn management socket is not connected")
	}
	_, err := fmt.Fprintf(o.mgmtConn, "%s\r\n", line)
	return err
}

func (o *OpenVPNTunnel) runManagementLoop(conn net.Conn) {
	scanner := bufio.NewScanner(conn)
	buf := make([]byte, 0, 16*1024)
	scanner.Buffer(buf, 64*1024)
	_ = o.sendMgmtLine("state on")
	_ = o.sendMgmtLine("log on all")
	for scanner.Scan() {
		o.handleMgmtLine(strings.TrimSpace(scanner.Text()))
	}
}

func (o *OpenVPNTunnel) handleMgmtLine(line string) {
	switch {
	case strings.HasPrefix(line, ">HOLD:"):
		_ = o.sendMgmtLine("hold release")
	case strings.HasPrefix(line, ">STATE:"):
		o.handleStateLine(line)
	case strings.HasPrefix(line, ">LOG:"):
		o.handleLogLine(line)
	case strings.HasPrefix(line, ">PASSWORD:Need 'Auth'"):
		o.handleAuthPrompt(line)
	case strings.HasPrefix(line, ">PASSWORD:Need 'Private Key'"):
		o.handlePrivateKeyPrompt()
	case strings.HasPrefix(line, ">FATAL:"):
		detail := strings.TrimSpace(strings.TrimPrefix(line, ">FATAL:"))
		o.mu.Lock()
		if !o.closed && o.status.State != StateAuthFailed && detail != "" {
			o.status.Problem = detail
			o.status.UpdatedAt = time.Now().UTC()
		}
		o.mu.Unlock()
	case strings.HasPrefix(line, ">PASSWORD:Verification Failed"):
		o.mu.Lock()
		o.connGen++
		o.openedIface = ""
		o.tunnelIface = ""
		o.status.Interface = ""
		o.status.State = StateAuthFailed
		o.status.AttemptID = ""
		o.status.ChallengePrompt = ""
		o.status.Problem = "OpenVPN authentication failed — check credentials, enter a fresh 2FA code, or switch 2FA mode in Edit"
		o.status.UpdatedAt = time.Now().UTC()
		o.mu.Unlock()
	}
}

func (o *OpenVPNTunnel) handleStateLine(line string) {
	// Format: >STATE:timestamp,state_name,description,local_ip,remote_ip,...
	parts := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
	if len(parts) < 2 {
		return
	}
	o.mu.Lock()
	var connectedIP string
	var connectedGen uint64
	profileID := o.profile.ID
	emitReconnect := false
	switch parts[1] {
	case "CONNECTED":
		// Advance connection generation and invalidate any previous interface binding
		// immediately; keep Problem/routeErr intact until configureTunnelInterfaceForGen
		// verifies the new binding for this exact generation.
		wasConnected := o.everConnected || o.status.State == StateConnected
		o.everConnected = true
		o.connGen++
		connectedGen = o.connGen
		o.exiting = false
		o.tunnelIface = ""
		o.status.Interface = ""
		o.status.State = StateConnected
		o.status.AttemptID = ""
		o.status.ChallengePrompt = ""
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
			connectedIP = strings.TrimSpace(parts[3])
			o.status.Addresses = []string{connectedIP}
		} else {
			o.status.Addresses = nil
			msg := "no assigned tunnel IP reported on CONNECTED"
			o.routeErr = msg
			o.status.Problem = fmt.Sprintf("%s: %s", ErrUnboundTunnelInterface.Error(), msg)
		}
		if len(parts) >= 5 && strings.TrimSpace(parts[4]) != "" && o.status.Endpoint == "" {
			o.status.Endpoint = strings.TrimSpace(parts[4])
		}
		if wasConnected && !o.closed {
			emitReconnect = true
		}
	case "CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "RECONNECTING":
		o.connGen++
		o.exiting = false
		o.openedIface = ""
		o.tunnelIface = ""
		o.status.Interface = ""
		o.pushedDNS = nil
		o.pushPending = nil
		o.status.PushedDNS = nil
		if o.status.State != StateNeedsCode {
			o.status.State = StateConnecting
		}
		if parts[1] == "RECONNECTING" {
			o.everConnected = true
			if !o.closed {
				emitReconnect = true
			}
		}
	case "ASSIGN_IP", "ADD_ROUTES":
		o.connGen++
		o.exiting = false
		o.tunnelIface = ""
		o.status.Interface = ""
		if o.status.State != StateNeedsCode {
			o.status.State = StateConnecting
		}
	case "EXITING":
		o.connGen++
		o.exiting = true
		o.openedIface = ""
		o.tunnelIface = ""
		o.status.Interface = ""
		o.status.Addresses = nil
		// Defer terminal failed/disconnected classification to waitProcess so
		// stdout/stderr diagnostics (e.g. utun permission errors) are captured first.
		if o.closed {
			o.status.State = StateDisconnected
		}
	}
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
	if connectedIP != "" {
		if _, err := o.configureTunnelInterfaceForGen(connectedIP, connectedGen); err != nil && !errors.Is(err, errStaleConnGen) {
			o.ensureBindFailureRecordedForGen(connectedGen, err)
		}
	}
	if emitReconnect {
		o.emitMonitorEvent(MonitorEvent{Kind: MonitorEventReconnect, ProfileID: profileID})
	}
}

func (o *OpenVPNTunnel) handleAuthPrompt(line string) {
	// Check for OpenVPN Challenge-Response (CRV1:flags:state_id:base64_user:prompt).
	if idx := strings.Index(line, "CRV1:"); idx >= 0 {
		crv := strings.Trim(line[idx:], "'\" ")
		stateID, prompt := parseCRV1Challenge(crv)
		o.mu.Lock()
		o.pendingChallenge = stateID
		o.pendingKind = "crv1"
		o.status.State = StateNeedsCode
		o.status.AttemptID = "ovpn-" + randomHex6()
		o.status.ChallengePrompt = prompt
		o.status.Problem = ""
		o.status.UpdatedAt = time.Now().UTC()
		o.mu.Unlock()
		return
	}

	auth := o.loadAuth()
	mfa := strings.ToLower(strings.TrimSpace(o.profile.MFAMode))
	// Prompt for a one-shot 2FA/OTP code when explicitly configured, OR in auto mode
	// when a username is saved with no static password (common for OTP-as-password VPNs).
	needsOTP := mfa == "otp_prompt" || mfa == "static_challenge" ||
		((mfa == "" || mfa == "auto") && auth.Username != "" && auth.Password == "")
	if needsOTP {
		if auth.Username == "" {
			o.mu.Lock()
			o.status.State = StateAuthFailed
			o.status.Problem = "OpenVPN requires a username — click Edit on this profile to save your VPN username"
			o.status.UpdatedAt = time.Now().UTC()
			o.mu.Unlock()
			return
		}
		o.mu.Lock()
		o.pendingKind = "auth_otp"
		o.status.State = StateNeedsCode
		o.status.AttemptID = "ovpn-" + randomHex6()
		o.status.ChallengePrompt = "Enter your 2FA verification code for " + o.profile.ID
		o.status.Problem = ""
		o.status.UpdatedAt = time.Now().UTC()
		o.mu.Unlock()
		return
	}

	if auth.Username != "" {
		_ = o.sendMgmtLine(fmt.Sprintf("username \"Auth\" %q", auth.Username))
		_ = o.sendMgmtLine(fmt.Sprintf("password \"Auth\" %q", auth.Password))
		return
	}

	o.mu.Lock()
	o.status.State = StateAuthFailed
	o.status.Problem = "OpenVPN requires a username — click Edit on this profile to save your VPN username"
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
}

func (o *OpenVPNTunnel) handlePrivateKeyPrompt() {
	auth := o.loadAuth()
	if auth.Passphrase != "" {
		_ = o.sendMgmtLine(fmt.Sprintf("password \"Private Key\" %q", auth.Passphrase))
		return
	}
	o.mu.Lock()
	o.pendingKind = "private_key"
	o.status.State = StateNeedsCode
	o.status.AttemptID = "ovpn-" + randomHex6()
	o.status.ChallengePrompt = "Enter private key passphrase for " + o.profile.ID
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
}

// SubmitCode satisfies InteractiveTunnel: delivers a one-shot 2FA code or passphrase
// to OpenVPN's local management socket without persisting or logging the secret.
func (o *OpenVPNTunnel) SubmitCode(attemptID, code string) error {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return errors.New("verification code must not be empty")
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return fmt.Errorf("vpn %q is closed", o.profile.ID)
	}
	if o.status.State != StateNeedsCode {
		o.mu.Unlock()
		return fmt.Errorf("vpn %q is not waiting for a code (state: %s)", o.profile.ID, o.status.State)
	}
	if attemptID != "" && o.status.AttemptID != "" && attemptID != o.status.AttemptID {
		o.mu.Unlock()
		return fmt.Errorf("stale code attempt %q (current: %q)", attemptID, o.status.AttemptID)
	}
	kind := o.pendingKind
	stateID := o.pendingChallenge
	o.status.State = StateConnecting
	o.status.AttemptID = ""
	o.status.ChallengePrompt = ""
	o.pendingKind = ""
	o.pendingChallenge = ""
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()

	auth := o.loadAuth()
	switch kind {
	case "crv1":
		if auth.Username != "" {
			_ = o.sendMgmtLine(fmt.Sprintf("username \"Auth\" %q", auth.Username))
		}
		resp := fmt.Sprintf("CRV1::%s::%s", stateID, trimmed)
		return o.sendMgmtLine(fmt.Sprintf("password \"Auth\" %q", resp))
	case "private_key":
		return o.sendMgmtLine(fmt.Sprintf("password \"Private Key\" %q", trimmed))
	default:
		if auth.Username != "" {
			_ = o.sendMgmtLine(fmt.Sprintf("username \"Auth\" %q", auth.Username))
		}
		if strings.EqualFold(o.profile.MFAMode, "static_challenge") {
			// OpenVPN static-challenge encodes password + OTP as SCRV1:<b64(pass)>:<b64(code)>.
			p64 := base64.StdEncoding.EncodeToString([]byte(auth.Password))
			c64 := base64.StdEncoding.EncodeToString([]byte(trimmed))
			return o.sendMgmtLine(fmt.Sprintf("password \"Auth\" %q", "SCRV1:"+p64+":"+c64))
		}
		return o.sendMgmtLine(fmt.Sprintf("password \"Auth\" %q", auth.Password+trimmed))
	}
}

func (o *OpenVPNTunnel) loadAuth() openvpnAuth {
	var out openvpnAuth
	if !o.profile.StrictRootMode {
		if path := strings.TrimSpace(o.profile.AuthFile); path != "" {
			if raw, err := os.ReadFile(path); err == nil {
				_ = json.Unmarshal(raw, &out)
			}
		}
	}
	if u := strings.TrimSpace(o.profile.Username); u != "" {
		out.Username = u
	}
	if o.profile.RuntimePassword != "" {
		out.Password = o.profile.RuntimePassword
	}
	if o.profile.RuntimePassphrase != "" {
		out.Passphrase = o.profile.RuntimePassphrase
	}
	return out
}

// parseOpenedTUNDevice extracts the local TUN/utun device name logged by OpenVPN
// on macOS ("Opened utun device utunX") or Linux ("TUN/TAP device tunX opened").
// PUSH_REPLY lines are ignored so remote server strings cannot spoof a local device name.
func parseOpenedTUNDevice(line string) string {
	if strings.Contains(line, "PUSH_REPLY,") {
		return ""
	}
	lower := strings.ToLower(line)
	if idx := strings.Index(lower, "opened utun device "); idx >= 0 {
		rest := strings.TrimSpace(line[idx+len("opened utun device "):])
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			cand := strings.Trim(fields[0], ",'\"`.;:()")
			if isValidIfaceName(cand) {
				return cand
			}
		}
	}
	if idx := strings.Index(lower, "tun/tap device "); idx >= 0 {
		rest := strings.TrimSpace(line[idx+len("tun/tap device "):])
		fields := strings.Fields(rest)
		if len(fields) >= 2 && strings.HasPrefix(strings.ToLower(fields[1]), "opened") {
			cand := strings.Trim(fields[0], ",'\"`.;:()")
			if isValidIfaceName(cand) {
				return cand
			}
		}
	}
	return ""
}

func isValidIfaceName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func (o *OpenVPNTunnel) observeOpenedInterface(line string) {
	dev := parseOpenedTUNDevice(line)
	if dev == "" {
		return
	}
	o.mu.Lock()
	if !o.closed {
		o.openedIface = dev
	}
	o.mu.Unlock()
}

// handleLogLine parses server-pushed DNS options from OpenVPN PUSH_REPLY log events
// (supporting multi-part `push-continuation 2`, `dhcp-option DNS <ip>`, and OpenVPN 2.6
// `dns server <n> address <ip>`), and captures the opened TUN/utun device name.
// Raw PUSH_REPLY lines are NEVER logged or stored because they may contain `auth-token` secrets.
func (o *OpenVPNTunnel) handleLogLine(line string) {
	o.observeOpenedInterface(line)
	idx := strings.Index(line, "PUSH_REPLY,")
	if idx < 0 {
		return
	}
	payload := line[idx+len("PUSH_REPLY,"):]
	if end := strings.Index(payload, "'"); end >= 0 {
		payload = payload[:end]
	}
	var servers []string
	continued := false
	for _, rawOpt := range strings.Split(payload, ",") {
		opt := strings.TrimSpace(rawOpt)
		if opt == "" {
			continue
		}
		fields := strings.Fields(opt)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "push-continuation":
			if len(fields) >= 2 && fields[1] == "2" {
				continued = true
			}
		case "dhcp-option":
			if len(fields) >= 3 && strings.EqualFold(fields[1], "DNS") {
				if addr, err := netip.ParseAddr(fields[2]); err == nil && addr.Is4() {
					servers = append(servers, addr.String())
				}
			}
		case "dns":
			// OpenVPN 2.6: `dns server <priority> address <ip> [ip2 ...]`
			for i := 0; i < len(fields)-1; i++ {
				if strings.EqualFold(fields[i], "address") {
					for _, cand := range fields[i+1:] {
						if addr, err := netip.ParseAddr(cand); err == nil && addr.Is4() {
							servers = append(servers, addr.String())
						} else {
							break
						}
					}
					break
				}
			}
		}
	}
	o.mu.Lock()
	o.pushPending = appendUniqueStrings(o.pushPending, servers)
	dnsChanged := false
	profileID := o.profile.ID
	if !continued {
		var nextDNS []string
		if len(o.pushPending) > 0 {
			nextDNS = append([]string(nil), o.pushPending...)
		}
		dnsChanged = !slices.Equal(o.pushedDNS, nextDNS) && !o.closed
		o.pushedDNS = nextDNS
		if len(nextDNS) > 0 {
			o.status.PushedDNS = append([]string(nil), nextDNS...)
		} else {
			o.status.PushedDNS = nil
		}
		o.pushPending = nil
	}
	o.mu.Unlock()
	if dnsChanged {
		o.emitMonitorEvent(MonitorEvent{Kind: MonitorEventPushedDNS, ProfileID: profileID})
	}
}

func appendUniqueStrings(base, extra []string) []string {
	seen := make(map[string]bool, len(base))
	for _, s := range base {
		seen[s] = true
	}
	for _, s := range extra {
		if !seen[s] {
			seen[s] = true
			base = append(base, s)
		}
	}
	return base
}

func (o *OpenVPNTunnel) waitProcess(done <-chan error, out *cappedWriter, bin string) {
	err := <-done
	o.mu.Lock()
	o.connGen++
	o.openedIface = ""
	o.tunnelIface = ""
	o.status.Interface = ""
	if !o.closed {
		if err != nil && o.status.State != StateAuthFailed {
			o.status.State = StateFailed
			o.status.AttemptID = ""
			o.status.ChallengePrompt = ""
			o.status.Problem = formatOpenVPNFailure(out.String(), err.Error(), bin)
		} else if o.status.State != StateAuthFailed {
			raw := out.String()
			if problem := detectOpenVPNLogProblem(raw, bin); problem != "" {
				o.status.State = StateFailed
				o.status.Problem = problem
			} else {
				o.status.State = StateDisconnected
			}
		}
		o.status.UpdatedAt = time.Now().UTC()
	}
	o.mu.Unlock()
	if o.mgmtSock != "" {
		_ = os.Remove(o.mgmtSock)
	}
	if o.runtimeCfgPath != "" {
		_ = os.Remove(o.runtimeCfgPath)
	}
}

func detectOpenVPNLogProblem(raw, bin string) string {
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "cannot open tun/tap") ||
		strings.Contains(lower, "opening utun") && strings.Contains(lower, "failed") ||
		strings.Contains(lower, "cannot allocate tun/tap") {
		if runtime.GOOS == "darwin" {
			return "OpenVPN needs root privileges to open a macOS utun device. Run once in Terminal: sudo sw admin vpn multi-helper install"
		}
		if bin == "" {
			bin = "openvpn"
		}
		return fmt.Sprintf("OpenVPN needs CAP_NET_ADMIN or root to open /dev/net/tun. Run once: sudo sw admin vpn multi-helper install (or sudo setcap cap_net_admin+ep %s)", bin)
	}
	if strings.Contains(lower, "tls key negotiation failed") ||
		strings.Contains(lower, "tls handshake failed") {
		return "OpenVPN TLS handshake timed out — verify network connectivity, UDP/TCP port reachability, and server firewall rules"
	}
	if strings.Contains(lower, "resolve: cannot resolve host address") {
		return "OpenVPN could not resolve the VPN server hostname — check host DNS or stale Tailscale Split DNS routes"
	}
	if strings.Contains(lower, "auth_failed") {
		return "OpenVPN authentication failed — verify username, password/password_binding, and 2FA code/otp_binding"
	}
	return ""
}

func formatOpenVPNFailure(raw, fallback, bin string) string {
	if specific := detectOpenVPNLogProblem(raw, bin); specific != "" {
		return specific
	}
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "error") ||
			strings.Contains(lower, "failed") ||
			strings.Contains(lower, "fatal") ||
			strings.Contains(lower, "auth_failed") ||
			strings.Contains(lower, "exiting due to") {
			return line
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			return line
		}
	}
	return strings.TrimSpace(fallback)
}

func parseCRV1Challenge(crv string) (stateID, prompt string) {
	// CRV1:flags:state_id:base64_username:challenge_text
	parts := strings.SplitN(crv, ":", 5)
	if len(parts) >= 3 {
		stateID = parts[2]
	}
	if len(parts) >= 5 && strings.TrimSpace(parts[4]) != "" {
		prompt = strings.TrimSpace(parts[4])
	} else {
		prompt = "Enter your 2FA verification code"
	}
	return stateID, prompt
}

func probeOpenVPNSocket(ctx context.Context, socketPath string) (bool, string) {
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", socketPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/health", http.NoBody)
	if err != nil {
		return false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("health status %d", resp.StatusCode)
	}
	var payload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	return true, ""
}

// SetClaimedInterfaceCheck registers a predicate reporting whether a local interface
// is already claimed by another active tunnel on the same manager.
func (o *OpenVPNTunnel) SetClaimedInterfaceCheck(fn func(string) bool) {
	o.mu.Lock()
	o.claimedIfaceCheck = fn
	o.mu.Unlock()
}

// SetMonitorEventCallback registers a non-blocking callback invoked on tunnel
// lifecycle changes (reconnects, pushed DNS changes, and tunnel interface changes).
func (o *OpenVPNTunnel) SetMonitorEventCallback(fn func(MonitorEvent)) {
	o.mu.Lock()
	o.onMonitorEvent = fn
	o.mu.Unlock()
}

func (o *OpenVPNTunnel) emitMonitorEvent(ev MonitorEvent) {
	o.mu.RLock()
	if o.closed {
		o.mu.RUnlock()
		return
	}
	cb := o.onMonitorEvent
	o.mu.RUnlock()
	if cb != nil {
		cb(ev)
	}
}

func (o *OpenVPNTunnel) claimedInterface() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.tunnelIface != "" {
		return o.tunnelIface
	}
	return o.openedIface
}

// SetDNS hot-updates the profile's configured DNS servers on a live tunnel.
func (o *OpenVPNTunnel) SetDNS(servers []string) {
	o.mu.Lock()
	o.profile.DNS = append([]string(nil), servers...)
	o.status.DNS = append([]string(nil), servers...)
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
}

func (o *OpenVPNTunnel) dialBoundFunc(iface string) func(context.Context, string, string) (net.Conn, error) {
	o.mu.RLock()
	factory := o.boundDialFactory
	o.mu.RUnlock()
	if factory != nil {
		return factory(iface)
	}
	return netenv.BoundDialer(iface)
}

// DialContext forwards connections through the cross-netns Unix dial bridge when
// DialBridgeSocket is configured (Linux local-linux isolation), through profile.SocksListen
// when configured, or bound strictly to the resolved tunnel interface when a direct
// OpenVPN tunnel is connected. It fails closed with ErrUnboundTunnelInterface rather
// than falling back to unbound host egress or host DNS resolution.
func (o *OpenVPNTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	o.mu.RLock()
	closed := o.closed
	exiting := o.exiting
	state := o.status.State
	gen := o.connGen
	bridgeSock := strings.TrimSpace(o.profile.DialBridgeSocket)
	socksAddr := o.profile.SocksListen
	hasConfig := strings.TrimSpace(o.profile.OVPN) != "" || strings.TrimSpace(o.profile.ConfigFile) != ""
	iface := o.tunnelIface
	routeErr := o.routeErr
	profileDNS := append([]string(nil), o.profile.DNS...)
	pushedDNS := append([]string(nil), o.status.PushedDNS...)
	var firstAddr string
	if len(o.status.Addresses) > 0 {
		firstAddr = o.status.Addresses[0]
	}
	o.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", o.profile.ID)
	}
	if exiting {
		return nil, fmt.Errorf("vpn %q is exiting", o.profile.ID)
	}
	if bridgeSock != "" {
		dialBridge := o.profile.DialBridge
		if dialBridge == nil {
			if ptr := defaultBridgeDialer.Load(); ptr != nil {
				dialBridge = *ptr
			}
		}
		if dialBridge == nil {
			return nil, fmt.Errorf("vpn %q: dial_bridge_socket %q set without a registered bridge dialer", o.profile.ID, bridgeSock)
		}
		return dialBridge(ctx, bridgeSock, network, address)
	}
	if socksAddr != "" {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("vpn %q: openvpn forwarder supports TCP only, not %q", o.profile.ID, network)
		}
		return dialViaSOCKS5(ctx, socksAddr, address)
	}
	if hasConfig {
		if exiting || state != StateConnected {
			return nil, fmt.Errorf("vpn %q is not connected (state=%s)", o.profile.ID, state)
		}
		if iface == "" && firstAddr != "" {
			var cfgErr error
			iface, cfgErr = o.configureTunnelInterfaceForGen(firstAddr, gen)
			if cfgErr != nil {
				if errors.Is(cfgErr, errStaleConnGen) {
					return nil, fmt.Errorf("vpn %q: %w: tunnel state changed during interface verification", o.profile.ID, ErrUnboundTunnelInterface)
				}
				return nil, fmt.Errorf("vpn %q: %w", o.profile.ID, cfgErr)
			}
			o.mu.RLock()
			if o.closed || o.exiting || o.connGen != gen {
				o.mu.RUnlock()
				return nil, fmt.Errorf("vpn %q: %w: tunnel state changed after interface verification", o.profile.ID, ErrUnboundTunnelInterface)
			}
			routeErr = o.routeErr
			o.mu.RUnlock()
		}
		if routeErr != "" {
			return nil, fmt.Errorf("vpn %q: %w: %s", o.profile.ID, ErrUnboundTunnelInterface, routeErr)
		}
		if iface == "" {
			return nil, fmt.Errorf("vpn %q: %w: no tunnel interface resolved for %q", o.profile.ID, ErrUnboundTunnelInterface, firstAddr)
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("vpn %q: invalid dial address %q: %w", o.profile.ID, address, err)
		}
		boundDial := o.dialBoundFunc(iface)
		if net.ParseIP(host) == nil {
			dnsServers := safeTunnelDNSServers(profileDNS, pushedDNS)
			if len(dnsServers) == 0 {
				return nil, fmt.Errorf("vpn %q: %w: no profile/pushed DNS server to resolve protected hostname %q without leaking to host DNS", o.profile.ID, ErrUnboundTunnelInterface, host)
			}
			resolvedIPs, resolveErr := resolveHostViaBoundDNS(ctx, boundDial, network, host, dnsServers)
			if resolveErr != nil {
				return nil, fmt.Errorf("vpn %q: resolve %q via tunnel DNS: %w", o.profile.ID, host, resolveErr)
			}
			var lastDialErr error
			for _, resolvedIP := range resolvedIPs {
				conn, dialErr := boundDial(ctx, network, net.JoinHostPort(resolvedIP, port))
				if dialErr == nil {
					return conn, nil
				}
				lastDialErr = dialErr
			}
			return nil, fmt.Errorf("vpn %q: dial %q via tunnel %s: %w", o.profile.ID, address, iface, lastDialErr)
		}
		return boundDial(ctx, network, address)
	}
	return nil, fmt.Errorf("vpn %q: openvpn profile has no local socks_listen forwarder configured", o.profile.ID)
}

var (
	tunnelDNSReservedCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	tunnelDNSReservedSynthetic  = netip.MustParsePrefix("198.18.0.0/15")
	tunnelDNSReservedTailscale6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func safeTunnelDNSServers(profileDNS, pushedDNS []string) []string {
	var out []string
	seen := make(map[string]bool)
	addList := func(list []string) {
		for _, raw := range list {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			host := trimmed
			port := "53"
			if h, p, err := net.SplitHostPort(trimmed); err == nil {
				host = strings.TrimSpace(h)
				if strings.TrimSpace(p) != "" {
					port = strings.TrimSpace(p)
				}
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || addr.Zone() != "" {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() ||
				addr.IsUnspecified() ||
				tunnelDNSReservedCGNAT.Contains(addr) ||
				tunnelDNSReservedSynthetic.Contains(addr) ||
				tunnelDNSReservedTailscale6.Contains(addr) {
				continue
			}
			server := net.JoinHostPort(addr.String(), port)
			if !seen[server] {
				seen[server] = true
				out = append(out, server)
			}
		}
	}
	addList(profileDNS)
	addList(pushedDNS)
	return out
}

func dnsQueryTypesForNetwork(network string) ([]dnsmessage.Type, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp4", "udp4":
		return []dnsmessage.Type{dnsmessage.TypeA}, nil
	case "tcp6", "udp6":
		return []dnsmessage.Type{dnsmessage.TypeAAAA}, nil
	case "tcp", "udp", "":
		return []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}, nil
	default:
		return nil, fmt.Errorf("unsupported dial network %q", network)
	}
}

// resolveHostViaBoundDNS performs direct DNS wire queries over boundDial (UDP with TCP
// fallback when the TC truncated bit is set), completely bypassing /etc/hosts and the
// host OS resolver, and returning only IP addresses compatible with network.
func resolveHostViaBoundDNS(
	ctx context.Context,
	boundDial func(context.Context, string, string) (net.Conn, error),
	network string,
	host string,
	servers []string,
) ([]string, error) {
	qtypes, err := dnsQueryTypesForNetwork(network)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return nil, errors.New("empty hostname")
	}
	fqdn, err := dnsmessage.NewName(strings.TrimSuffix(trimmed, ".") + ".")
	if err != nil {
		return nil, fmt.Errorf("invalid hostname %q: %w", host, err)
	}

	var lastErr error
	for _, rawServer := range servers {
		server := rawServer
		if _, _, splitErr := net.SplitHostPort(server); splitErr != nil {
			server = net.JoinHostPort(server, "53")
		}
		var ips []string
		seen := make(map[string]bool)
		for _, qtype := range qtypes {
			answers, qErr := queryBoundDNS(ctx, boundDial, server, fqdn, qtype)
			if qErr != nil {
				lastErr = qErr
				continue
			}
			for _, ip := range answers {
				if !seen[ip] {
					seen[ip] = true
					ips = append(ips, ip)
				}
			}
		}
		if len(ips) > 0 {
			return ips, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS answers returned")
	}
	return nil, lastErr
}

func queryBoundDNS(
	ctx context.Context,
	boundDial func(context.Context, string, string) (net.Conn, error),
	server string,
	fqdn dnsmessage.Name,
	qtype dnsmessage.Type,
) ([]string, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("generate DNS query id: %w", err)
	}
	txID := binary.BigEndian.Uint16(idBytes[:])
	question := dnsmessage.Question{
		Name:  fqdn,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}
	query, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               txID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{question},
	}).Pack()
	if err != nil {
		return nil, fmt.Errorf("pack DNS query: %w", err)
	}

	qCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		qCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}

	reply, err := exchangeBoundDNS(qCtx, boundDial, "udp", server, query)
	if err == nil && reply.Truncated {
		reply, err = exchangeBoundDNS(qCtx, boundDial, "tcp", server, query)
	}
	if err != nil {
		return nil, err
	}
	if reply.ID != txID ||
		!reply.Response ||
		len(reply.Questions) != 1 ||
		!strings.EqualFold(reply.Questions[0].Name.String(), fqdn.String()) ||
		reply.Questions[0].Type != qtype {
		return nil, errors.New("bound DNS reply does not match query")
	}
	if reply.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS server %s returned %v", server, reply.RCode)
	}

	var ips []string
	for _, ans := range reply.Answers {
		switch qtype {
		case dnsmessage.TypeA:
			if rec, ok := ans.Body.(*dnsmessage.AResource); ok {
				ips = append(ips, netip.AddrFrom4(rec.A).String())
			}
		case dnsmessage.TypeAAAA:
			if rec, ok := ans.Body.(*dnsmessage.AAAAResource); ok {
				ips = append(ips, netip.AddrFrom16(rec.AAAA).String())
			}
		default:
		}
	}
	return ips, nil
}

func exchangeBoundDNS(
	ctx context.Context,
	boundDial func(context.Context, string, string) (net.Conn, error),
	transport string,
	server string,
	query []byte,
) (*dnsmessage.Message, error) {
	conn, err := boundDial(ctx, transport, server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var raw []byte
	if transport == "tcp" {
		n := len(query)
		if n > math.MaxUint16 {
			return nil, errors.New("DNS query too large for TCP framing")
		}
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(n)), query...)
		if _, err := conn.Write(frame); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		raw = make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, err
		}
	} else {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		raw = buf[:n]
	}

	var reply dnsmessage.Message
	if err := reply.Unpack(raw); err != nil {
		return nil, err
	}
	return &reply, nil
}

func (o *OpenVPNTunnel) ensureBindFailureRecordedForGen(expectedGen uint64, err error) {
	if err == nil || errors.Is(err, errStaleConnGen) {
		return
	}
	o.mu.Lock()
	if o.closed || o.exiting || o.connGen != expectedGen {
		o.mu.Unlock()
		return
	}
	o.tunnelIface = ""
	o.status.Interface = ""
	if o.routeErr == "" {
		o.routeErr = err.Error()
	}
	if strings.TrimSpace(o.status.Problem) == "" {
		o.status.Problem = err.Error()
	}
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
}

func (o *OpenVPNTunnel) shouldApplyDarwinRoute() bool {
	o.mu.RLock()
	override := o.useDarwinRoute
	o.mu.RUnlock()
	if override != nil {
		return override()
	}
	return runtime.GOOS == "darwin" && os.Geteuid() == 0
}

func (o *OpenVPNTunnel) effectiveRouteRunner() runner.Runner {
	o.mu.RLock()
	r := o.routeRunner
	o.mu.RUnlock()
	if r != nil {
		return r
	}
	return runner.ExecRunner{}
}

func (o *OpenVPNTunnel) configureTunnelInterfaceForGen(assignedIP string, expectedGen uint64) (string, error) {
	o.mu.RLock()
	if o.closed || o.exiting || o.connGen != expectedGen {
		o.mu.RUnlock()
		return "", errStaleConnGen
	}
	openedIface := o.openedIface
	claimedCheck := o.claimedIfaceCheck
	prev := o.lastBoundIface
	if prev == "" {
		prev = o.tunnelIface
	}
	o.mu.RUnlock()

	iface, resolveMsg := o.resolveTunnelInterface(assignedIP, openedIface, claimedCheck)
	if iface == "" {
		o.mu.Lock()
		if o.closed || o.exiting || o.connGen != expectedGen {
			o.mu.Unlock()
			return "", errStaleConnGen
		}
		o.tunnelIface = ""
		o.status.Interface = ""
		o.routeErr = resolveMsg
		o.status.Problem = fmt.Sprintf("%s: %s", ErrUnboundTunnelInterface.Error(), resolveMsg)
		o.status.UpdatedAt = time.Now().UTC()
		o.mu.Unlock()
		return "", fmt.Errorf("%w: %s", ErrUnboundTunnelInterface, resolveMsg)
	}
	if o.shouldApplyDarwinRoute() {
		if err := o.applyDarwinScopedRouteForGen(o.effectiveRouteRunner(), iface, prev, expectedGen); err != nil {
			if errors.Is(err, errStaleConnGen) {
				return "", errStaleConnGen
			}
			o.mu.Lock()
			if !o.closed && !o.exiting && o.connGen == expectedGen {
				o.tunnelIface = ""
				o.status.Interface = ""
				o.status.UpdatedAt = time.Now().UTC()
			}
			o.mu.Unlock()
			return "", err
		}
	}
	o.mu.Lock()
	if o.closed || o.exiting || o.connGen != expectedGen {
		o.mu.Unlock()
		return "", errStaleConnGen
	}
	prevIface := o.lastBoundIface
	if prevIface == "" {
		prevIface = o.tunnelIface
	}
	ifaceChanged := prevIface != "" && prevIface != iface
	profileID := o.profile.ID
	o.tunnelIface = iface
	o.lastBoundIface = iface
	o.status.Interface = iface
	o.routeErr = ""
	o.status.Problem = ""
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
	if ifaceChanged {
		o.emitMonitorEvent(MonitorEvent{Kind: MonitorEventInterfaceChange, ProfileID: profileID})
	}
	return iface, nil
}

func hasDarwinRouteErrorText(lower string) bool {
	for _, needle := range []string{
		"writing to routing socket",
		"bad address",
		"not in table",
		"network is unreachable",
		"invalid argument",
		"operation not permitted",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func darwinRouteGetMatchesDefaultScopedInterface(stdout, iface string) bool {
	var hasIface, hasDest, hasMask bool
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "interface:"); ok {
			if strings.TrimSpace(rest) == iface {
				hasIface = true
			}
		} else if rest, ok := strings.CutPrefix(trimmed, "destination:"); ok {
			val := strings.TrimSpace(rest)
			if val == "default" || val == "0.0.0.0" {
				hasDest = true
			}
		} else if rest, ok := strings.CutPrefix(trimmed, "mask:"); ok {
			val := strings.TrimSpace(rest)
			if val == "default" || val == "0.0.0.0" {
				hasMask = true
			}
		}
	}
	return hasIface && hasDest && hasMask
}

// applyDarwinScopedRoute installs and verifies the macOS interface-scoped default route
// for iface using the tunnel's current connection generation.
func (o *OpenVPNTunnel) applyDarwinScopedRoute(r runner.Runner, iface, prev string) error {
	o.mu.RLock()
	gen := o.connGen
	o.mu.RUnlock()
	return o.applyDarwinScopedRouteForGen(r, iface, prev, gen)
}

// applyDarwinScopedRouteForGen installs and verifies the macOS interface-scoped default
// route for iface, inspecting output even when /sbin/route exits 0 and verifying with
// `route -n get -ifscope <iface> 0.0.0.0` (checking both error text and default route
// destination/mask + interface). State mutations are gated on o.connGen == expectedGen
// so stale checks never overwrite a newer reconnect's state or error.
func (o *OpenVPNTunnel) applyDarwinScopedRouteForGen(r runner.Runner, iface, prev string, expectedGen uint64) error {
	o.routeMu.Lock()
	defer o.routeMu.Unlock()

	o.mu.RLock()
	stale := o.closed || o.exiting || o.connGen != expectedGen
	o.mu.RUnlock()
	if stale {
		return errStaleConnGen
	}

	// Always re-apply the macOS interface-scoped default route on every CONNECTED
	// transition (even if the utun device kept its name across reconnect/sleep-wake),
	// and clean up any previous interface route if the utun index changed.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if prev != "" && prev != iface {
		_, _ = r.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "delete", "-net", "0.0.0.0/0", "-interface", prev, "-ifscope", prev}})
	}
	_, _ = r.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "delete", "-net", "0.0.0.0/0", "-interface", iface, "-ifscope", iface}})

	o.mu.RLock()
	stale = o.closed || o.exiting || o.connGen != expectedGen
	o.mu.RUnlock()
	if stale {
		return errStaleConnGen
	}

	res, err := r.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "add", "-net", "0.0.0.0/0", "-interface", iface, "-ifscope", iface}})
	combined := strings.TrimSpace(strings.TrimSpace(string(res.Stderr)) + " " + strings.TrimSpace(string(res.Stdout)))
	lower := strings.ToLower(combined)
	isFileExists := strings.Contains(lower, "file exists") || (err != nil && strings.Contains(strings.ToLower(err.Error()), "file exists"))
	if !isFileExists && (err != nil || hasDarwinRouteErrorText(lower)) {
		detail := combined
		if detail == "" && err != nil {
			detail = err.Error()
		}
		msg := fmt.Sprintf("macOS scoped route add failed for %s: %s", iface, detail)
		o.mu.Lock()
		if o.closed || o.exiting || o.connGen != expectedGen {
			o.mu.Unlock()
			return errStaleConnGen
		}
		o.tunnelIface = ""
		o.status.Interface = ""
		o.routeErr = msg
		o.status.Problem = fmt.Sprintf("%s: %s", ErrUnboundTunnelInterface.Error(), msg)
		o.status.UpdatedAt = time.Now().UTC()
		o.mu.Unlock()
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrUnboundTunnelInterface, msg, err)
		}
		return fmt.Errorf("%w: %s", ErrUnboundTunnelInterface, msg)
	}

	o.mu.RLock()
	stale = o.closed || o.exiting || o.connGen != expectedGen
	o.mu.RUnlock()
	if stale {
		// Clean up the route we just added with a fresh timeout if the generation invalidated mid-add.
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = r.Run(cleanCtx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "delete", "-net", "0.0.0.0/0", "-interface", iface, "-ifscope", iface}})
		cleanCancel()
		return errStaleConnGen
	}

	verifyRes, verifyErr := r.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "get", "-ifscope", iface, "0.0.0.0"}})
	verifyCombined := strings.TrimSpace(strings.TrimSpace(string(verifyRes.Stderr)) + " " + strings.TrimSpace(string(verifyRes.Stdout)))
	verifyLower := strings.ToLower(verifyCombined)
	if verifyErr != nil || hasDarwinRouteErrorText(verifyLower) || !darwinRouteGetMatchesDefaultScopedInterface(string(verifyRes.Stdout), iface) {
		detail := verifyCombined
		if detail == "" && verifyErr != nil {
			detail = verifyErr.Error()
		}
		if detail == "" {
			detail = "missing default scoped route for interface: " + iface
		}
		msg := fmt.Sprintf("macOS scoped route verification failed for %s: %s", iface, detail)
		o.mu.Lock()
		if o.closed || o.exiting || o.connGen != expectedGen {
			o.mu.Unlock()
			return errStaleConnGen
		}
		o.tunnelIface = ""
		o.status.Interface = ""
		o.routeErr = msg
		o.status.Problem = fmt.Sprintf("%s: %s", ErrUnboundTunnelInterface.Error(), msg)
		o.status.UpdatedAt = time.Now().UTC()
		o.mu.Unlock()
		if verifyErr != nil {
			return fmt.Errorf("%w: %s: %w", ErrUnboundTunnelInterface, msg, verifyErr)
		}
		return fmt.Errorf("%w: %s", ErrUnboundTunnelInterface, msg)
	}

	o.mu.Lock()
	if o.closed || o.exiting || o.connGen != expectedGen {
		o.mu.Unlock()
		return errStaleConnGen
	}
	if o.routeErr != "" {
		prevProblem := fmt.Sprintf("%s: %s", ErrUnboundTunnelInterface.Error(), o.routeErr)
		if o.status.Problem == prevProblem || o.status.Problem == o.routeErr {
			o.status.Problem = ""
		}
		o.routeErr = ""
		o.status.UpdatedAt = time.Now().UTC()
	}
	o.mu.Unlock()
	return nil
}

// TunnelInterface returns the resolved local tunnel interface name (e.g. utun4, tun0).
func (o *OpenVPNTunnel) TunnelInterface() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.tunnelIface
}

// RouteError returns the last macOS interface-scoped route error, if any.
func (o *OpenVPNTunnel) RouteError() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.routeErr
}

func systemLocalInterfaces() ([]localInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]localInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		var ips []net.IP
		for _, addr := range addrs {
			switch v := addr.(type) {
			case *net.IPNet:
				if v.IP != nil {
					ips = append(ips, v.IP)
				}
			case *net.IPAddr:
				if v.IP != nil {
					ips = append(ips, v.IP)
				}
			}
		}
		out = append(out, localInterface{Name: iface.Name, Addrs: ips})
	}
	return out, nil
}

func (o *OpenVPNTunnel) resolveTunnelInterface(assignedIP, openedIface string, claimedCheck func(string) bool) (string, string) {
	o.mu.RLock()
	lister := o.listInterfaces
	o.mu.RUnlock()
	if lister == nil {
		lister = systemLocalInterfaces
	}
	ifaces, err := lister()
	if err != nil {
		return "", fmt.Sprintf("list local interfaces: %v", err)
	}

	target := net.ParseIP(strings.TrimSpace(assignedIP))
	hasIP := func(iface localInterface, ip net.IP) bool {
		for _, cand := range iface.Addrs {
			if cand != nil && cand.Equal(ip) {
				return true
			}
		}
		return false
	}

	// Prefer the exact TUN/utun device logged by OpenVPN on open, verifying it exists
	// and carries the assigned IP (if reported) so overlapping tunnel IPs across VPNs
	// can never bind to another tunnel's interface.
	if openedIface != "" {
		for _, iface := range ifaces {
			if iface.Name != openedIface {
				continue
			}
			if strings.TrimSpace(assignedIP) != "" {
				if target == nil || !hasIP(iface, target) {
					return "", fmt.Sprintf("opened tunnel interface %q does not carry assigned tunnel IP %q", openedIface, assignedIP)
				}
			}
			return iface.Name, ""
		}
		return "", fmt.Sprintf("opened tunnel interface %q not found on host", openedIface)
	}

	if target == nil {
		return "", fmt.Sprintf("no local interface found for assigned tunnel IP %q", assignedIP)
	}
	var matches []string
	for _, iface := range ifaces {
		if !hasIP(iface, target) {
			continue
		}
		if claimedCheck != nil && claimedCheck(iface.Name) {
			continue
		}
		matches = append(matches, iface.Name)
	}
	switch len(matches) {
	case 0:
		return "", fmt.Sprintf("no local interface found for assigned tunnel IP %q", assignedIP)
	case 1:
		return matches[0], ""
	default:
		return "", fmt.Sprintf("ambiguous tunnel IP %q matches multiple local interfaces (%s) without opened device identity", assignedIP, strings.Join(matches, ", "))
	}
}

// LookupHost returns the host string for remote resolution.
func (o *OpenVPNTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

// Status returns the OpenVPN profile's current snapshot.
func (o *OpenVPNTunnel) Status() TunnelStatus {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.status
}

// ReapplyInterfaceRoute re-installs the macOS interface-scoped default route for this
// tunnel after host sleep/wake if the tunnel is currently connected.
func (o *OpenVPNTunnel) ReapplyInterfaceRoute() error {
	_, err := o.reapplyInterfaceRouteChecked()
	return err
}

func (o *OpenVPNTunnel) reapplyInterfaceRouteChecked() (bool, error) {
	o.mu.RLock()
	connected := !o.closed && !o.exiting && o.status.State == StateConnected
	gen := o.connGen
	var assignedIP string
	if len(o.status.Addresses) > 0 {
		assignedIP = o.status.Addresses[0]
	}
	o.mu.RUnlock()
	if !connected || assignedIP == "" {
		return false, nil
	}
	_, err := o.configureTunnelInterfaceForGen(assignedIP, gen)
	if errors.Is(err, errStaleConnGen) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Close shuts down the managed OpenVPN process (if any) and marks the tunnel closed.
func (o *OpenVPNTunnel) Close() error {
	o.mu.Lock()
	o.closed = true
	o.connGen++
	o.openedIface = ""
	o.onMonitorEvent = nil
	o.status.State = StateDisconnected
	o.status.AttemptID = ""
	o.status.ChallengePrompt = ""
	o.status.Interface = ""
	o.status.UpdatedAt = time.Now().UTC()
	cancel := o.cancel
	conn := o.mgmtConn
	sock := o.mgmtSock
	rtCfg := o.runtimeCfgPath
	iface := o.tunnelIface
	if iface == "" {
		iface = o.lastBoundIface
	}
	o.tunnelIface = ""
	o.lastBoundIface = ""
	o.routeErr = ""
	o.mu.Unlock()

	if runtime.GOOS == "darwin" && os.Geteuid() == 0 && iface != "" {
		o.routeMu.Lock()
		ctx, c := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "delete", "-net", "0.0.0.0/0", "-interface", iface, "-ifscope", iface}})
		c()
		o.routeMu.Unlock()
	}

	if conn != nil {
		_ = o.sendMgmtLine("signal SIGTERM")
		_ = conn.Close()
	}
	if cancel != nil {
		cancel()
	}
	if sock != "" {
		_ = os.Remove(sock)
	}
	if rtCfg != "" {
		_ = os.Remove(rtCfg)
	}
	return nil
}

type cappedWriter struct {
	mu      sync.Mutex
	b       *strings.Builder
	limit   int
	partial string
	onLine  func(string)
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.b.Len() < c.limit {
		rem := c.limit - c.b.Len()
		if len(p) > rem {
			c.b.Write(p[:rem])
		} else {
			c.b.Write(p)
		}
	}
	var lines []string
	cb := c.onLine
	if cb != nil && len(p) > 0 {
		chunk := c.partial + string(p)
		for {
			nl := strings.IndexByte(chunk, '\n')
			if nl < 0 {
				break
			}
			lines = append(lines, strings.TrimRight(chunk[:nl], "\r"))
			chunk = chunk[nl+1:]
		}
		if len(chunk) > 4096 {
			chunk = chunk[len(chunk)-1024:]
		}
		c.partial = chunk
	}
	c.mu.Unlock()
	for _, line := range lines {
		cb(line)
	}
	return len(p), nil
}

func (c *cappedWriter) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

func randomHex6() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
