package multivpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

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
	profile     ProfileConfig
	status      TunnelStatus
	closed      bool
	mgmtSock    string
	mgmtConn    net.Conn
	mgmtWriteMu sync.Mutex
	// pendingChallenge stores server CRV1 state_id when answering a dynamic 2FA challenge.
	pendingChallenge string
	pendingKind      string // "auth_otp", "crv1", or "private_key"
	runtimeCfgPath   string
	cancel           context.CancelFunc
}

// StartOpenVPN constructs a direct OpenVPN tunnel when ConfigFile is set, or
// bridges an existing gateway control socket / SOCKS5 forwarder otherwise.
func StartOpenVPN(ctx context.Context, profile ProfileConfig) (Tunnel, error) {
	if strings.TrimSpace(profile.ConfigFile) != "" {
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
		profile: profile,
		status:  st,
	}, nil
}

// findOpenVPNBinary resolves the openvpn executable from PATH and common Homebrew/system
// directories (macOS launchd agents do not inherit /opt/homebrew/sbin on PATH).
func findOpenVPNBinary() (string, error) {
	if bin, err := exec.LookPath("openvpn"); err == nil {
		return bin, nil
	}
	candidates := []string{
		"/opt/homebrew/sbin/openvpn",
		"/opt/homebrew/bin/openvpn",
		"/usr/local/sbin/openvpn",
		"/usr/local/bin/openvpn",
		"/usr/local/libexec/sw-vpn/openvpn",
		"/usr/sbin/openvpn",
		"/usr/bin/openvpn",
		"/sbin/openvpn",
	}
	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	if runtime.GOOS == "darwin" {
		return "", errors.New("openvpn binary not found (install with: brew install openvpn)")
	}
	return "", errors.New("openvpn binary not found on PATH or standard system paths (install openvpn)")
}

func startManagedOpenVPN(ctx context.Context, profile ProfileConfig) (Tunnel, error) {
	cfgPath := strings.TrimSpace(profile.ConfigFile)
	if _, err := os.Stat(cfgPath); err != nil {
		return nil, fmt.Errorf("vpn %q: openvpn config %s: %w", profile.ID, cfgPath, err)
	}
	bin, err := findOpenVPNBinary()
	if err != nil {
		return nil, fmt.Errorf("vpn %q: %w", profile.ID, err)
	}

	sockDir := profile.StateDir
	if strings.TrimSpace(sockDir) == "" {
		sockDir = filepath.Dir(cfgPath)
	}
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return nil, fmt.Errorf("vpn %q: create state dir: %w", profile.ID, err)
	}
	// Resolve remote hostnames ahead of time with a public-DNS fallback so a circular
	// or stale split-DNS rule (e.g. Tailscale routing the VPN's own domain into a dead
	// gateway) never traps OpenVPN in an infinite RESOLVE loop.
	launchCfg, runtimeCfg, err := prepareOpenVPNRuntimeConfig(ctx, cfgPath, sockDir, resolveRemoteHost)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: prepare runtime config: %w", profile.ID, err)
	}
	// Keep Unix socket path well under macOS/Linux sun_path limits (~104 bytes);
	// macOS os.TempDir() (/var/folders/...) is already ~50 bytes long.
	mgmtSockDir := "/tmp"
	if info, statErr := os.Stat(mgmtSockDir); statErr != nil || !info.IsDir() {
		mgmtSockDir = os.TempDir()
	}
	mgmtSock := filepath.Join(mgmtSockDir, fmt.Sprintf("sw-ovpn-%s.sock", randomHex6()))
	_ = os.Remove(mgmtSock)

	runCtx, cancel := context.WithCancel(context.Background())
	args := []string{
		"--config", launchCfg,
		"--management", mgmtSock, "unix",
		"--management-query-passwords",
		"--management-hold",
		"--auth-nocache",
		"--resolv-retry", "15",
		"--verb", "3",
	}
	var errBuf strings.Builder
	outCapture := &cappedWriter{b: &errBuf, limit: 32768}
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

	t := &OpenVPNTunnel{
		profile:        profile,
		mgmtSock:       mgmtSock,
		runtimeCfgPath: runtimeCfg,
		cancel:         cancel,
		status: TunnelStatus{
			ID:              profile.ID,
			Driver:          DriverOpenVPN,
			State:           StateConnecting,
			Endpoint:        profile.Remote,
			Domains:         append([]string(nil), profile.Domains...),
			Routes:          append([]string(nil), profile.Routes...),
			SyntheticPrefix: profile.SyntheticPrefix,
			SocksAddr:       profile.SocksListen,
			MFAMode:         profile.MFAMode,
			UpdatedAt:       time.Now().UTC(),
		},
	}

	conn, err := dialOpenVPNMgmt(ctx, mgmtSock)
	if err != nil {
		cancel()
		_ = os.Remove(mgmtSock)
		if runtimeCfg != "" {
			_ = os.Remove(runtimeCfg)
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
// literals when the host resolver fails (e.g. circular split-DNS), and ensures OpenVPN 2.6+
// accepts legacy `--cipher` algorithms during NCP negotiation. Returns (pathToUse, tempPathToClean).
func prepareOpenVPNRuntimeConfig(
	ctx context.Context,
	cfgPath, stateDir string,
	resolve func(context.Context, string) (string, error),
) (string, string, error) {
	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(string(rawBytes), "\n")
	changed := false
	hasDataCiphers := false
	legacyCipher := ""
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
		case "remote":
			if len(fields) >= 2 && net.ParseIP(fields[1]) == nil {
				if ip, resErr := resolve(ctx, fields[1]); resErr == nil && ip != "" && ip != fields[1] {
					fields[1] = ip
					lines[i] = strings.Join(fields, " ")
					changed = true
				}
			}
		case "data-ciphers":
			hasDataCiphers = true
		case "cipher":
			if len(fields) >= 2 {
				legacyCipher = fields[1]
			}
		}
	}
	if legacyCipher != "" && !hasDataCiphers {
		lines = append(lines, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:"+legacyCipher)
		changed = true
	}
	if !changed {
		return cfgPath, "", nil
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
	defer o.mu.Unlock()
	switch parts[1] {
	case "CONNECTED":
		o.status.State = StateConnected
		o.status.AttemptID = ""
		o.status.ChallengePrompt = ""
		o.status.Problem = ""
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
			o.status.Addresses = []string{strings.TrimSpace(parts[3])}
		}
		if len(parts) >= 5 && strings.TrimSpace(parts[4]) != "" && o.status.Endpoint == "" {
			o.status.Endpoint = strings.TrimSpace(parts[4])
		}
	case "CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES", "RECONNECTING":
		if o.status.State != StateNeedsCode {
			o.status.State = StateConnecting
		}
	case "EXITING":
		// Defer terminal failed/disconnected classification to waitProcess so
		// stdout/stderr diagnostics (e.g. utun permission errors) are captured first.
		if o.closed {
			o.status.State = StateDisconnected
		}
	}
	o.status.UpdatedAt = time.Now().UTC()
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
	path := strings.TrimSpace(o.profile.AuthFile)
	if path == "" {
		return openvpnAuth{}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return openvpnAuth{}
	}
	var out openvpnAuth
	_ = json.Unmarshal(raw, &out)
	return out
}

func (o *OpenVPNTunnel) waitProcess(done <-chan error, out *cappedWriter, bin string) {
	err := <-done
	o.mu.Lock()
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

// DialContext forwards TCP connections through profile.SocksListen when configured,
// or dials directly via OS routing when a direct OpenVPN tunnel is connected.
func (o *OpenVPNTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	o.mu.RLock()
	closed := o.closed
	socksAddr := o.profile.SocksListen
	hasConfig := strings.TrimSpace(o.profile.ConfigFile) != ""
	o.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", o.profile.ID)
	}
	if socksAddr != "" {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("vpn %q: openvpn forwarder supports TCP only, not %q", o.profile.ID, network)
		}
		return dialViaSOCKS5(ctx, socksAddr, address)
	}
	if hasConfig {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	return nil, fmt.Errorf("vpn %q: openvpn profile has no local socks_listen forwarder configured", o.profile.ID)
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

// Close shuts down the managed OpenVPN process (if any) and marks the tunnel closed.
func (o *OpenVPNTunnel) Close() error {
	o.mu.Lock()
	o.closed = true
	o.status.State = StateDisconnected
	o.status.AttemptID = ""
	o.status.ChallengePrompt = ""
	o.status.UpdatedAt = time.Now().UTC()
	cancel := o.cancel
	conn := o.mgmtConn
	sock := o.mgmtSock
	rtCfg := o.runtimeCfgPath
	o.mu.Unlock()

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
	mu    sync.Mutex
	b     *strings.Builder
	limit int
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.b.Len() < c.limit {
		rem := c.limit - c.b.Len()
		if len(p) > rem {
			c.b.Write(p[:rem])
		} else {
			c.b.Write(p)
		}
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
