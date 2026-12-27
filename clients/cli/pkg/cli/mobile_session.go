package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	mobileSessionsPath      = "/v1/mobile/sessions"
	mobileSessionDefaultTTL = 15 * time.Minute
	mobileSessionMaxTTL     = 24 * time.Hour
	mobileLocalProbeTimeout = 10 * time.Second
	maxLocalSerialLen       = 128
)

var mobileSessionAllowedCaps = []string{"observe", "control", "app_lifecycle", "open_action"}

type mobileManagedOpenResult struct {
	SessionID     string   `json:"session_id" yaml:"session_id"`
	SocketPath    string   `json:"socket_path" yaml:"socket_path"`
	LeaseID       string   `json:"lease_id" yaml:"lease_id"`
	Fence         uint64   `json:"fence" yaml:"fence"`
	BootID        string   `json:"boot_id" yaml:"boot_id"`
	ExpiresAt     string   `json:"expires_at" yaml:"expires_at"`
	DeviceID      string   `json:"device_id" yaml:"device_id"`
	Serial        string   `json:"serial" yaml:"serial"`
	Target        string   `json:"target" yaml:"target"`
	TargetKind    string   `json:"target_kind,omitempty" yaml:"target_kind,omitempty"`
	Capabilities  []string `json:"capabilities" yaml:"capabilities"`
	CradleCommand string   `json:"cradle_command" yaml:"cradle_command"`
}

type mobileManagedSessionSummary struct {
	SessionID        string  `json:"session_id" yaml:"session_id"`
	DeviceID         string  `json:"device_id" yaml:"device_id"`
	Serial           string  `json:"serial" yaml:"serial"`
	BootID           string  `json:"boot_id" yaml:"boot_id"`
	TargetKind       string  `json:"target_kind,omitempty" yaml:"target_kind,omitempty"`
	LeaseID          string  `json:"lease_id" yaml:"lease_id"`
	Fence            uint64  `json:"fence" yaml:"fence"`
	Phase            string  `json:"phase" yaml:"phase"`
	SocketPath       *string `json:"socket_path,omitempty" yaml:"socket_path,omitempty"`
	ExpiresAt        string  `json:"expires_at" yaml:"expires_at"`
	InFlight         uint64  `json:"in_flight" yaml:"in_flight"`
	LastBackendError *string `json:"last_backend_error,omitempty" yaml:"last_backend_error,omitempty"`
}

type mobileManagedSessionsSnapshot struct {
	Sessions        []mobileManagedSessionSummary `json:"sessions" yaml:"sessions"`
	PendingCleanups map[string]string             `json:"pending_cleanups" yaml:"pending_cleanups"`
	FenceCounts     map[string]int                `json:"fence_counts" yaml:"fence_counts"`
	TotalFences     int                           `json:"total_fences" yaml:"total_fences"`
}

type mobileManagedRevokeOutcome struct {
	SessionID       string  `json:"session_id" yaml:"session_id"`
	Revoked         bool    `json:"revoked" yaml:"revoked"`
	CleanupOK       bool    `json:"cleanup_ok" yaml:"cleanup_ok"`
	LeaseReleased   bool    `json:"lease_released" yaml:"lease_released"`
	AbortedInFlight int     `json:"aborted_in_flight" yaml:"aborted_in_flight"`
	Error           *string `json:"error,omitempty" yaml:"error,omitempty"`
}

func (m mobileCLI) addSessionCommands(parent *cobra.Command) {
	session := &cobra.Command{
		Use:         "session",
		Short:       "Open, list, and revoke swd-managed mobile custody sockets for cradle mcp",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
	}
	session.AddCommand(
		m.sessionOpenCommand(),
		m.sessionListCommand(),
		m.sessionRevokeCommand(),
	)
	parent.AddCommand(session)
}

func (m mobileCLI) sessionOpenCommand() *cobra.Command {
	var target, localSerial, deviceID, name, capsRaw string
	var allowPhysical bool
	var ttl time.Duration
	var allowedPackages, allowedOpenPrefixes []string

	cmd := &cobra.Command{
		Use:   "open",
		Short: "Open an exclusive swd-managed mobile session socket for cradle mcp",
		Example: `  # Boat / VM sandbox (omit --target when a single sandbox is bound)
  sw mobile session open --target <instance>/<machine>

  # Local Android emulator (observe-only default; skips Boat)
  sw mobile session open --local emulator-5554

  # Scoped control with package and URL allowlists
  sw mobile session open --local emulator-5554 \
    --caps observe,control,app_lifecycle,open_action \
    --allow-package com.example.app \
    --allow-open-prefix https://app.example.test/

  # Scripting: print only the managed socket path
  sw mobile session open --local emulator-5554 -o quiet`,
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			localMode := cmd.Flags().Changed("local")
			targetMode := cmd.Flags().Changed("target")
			if localMode && targetMode {
				return clierror.New("SW_USAGE", "--local and --target are mutually exclusive")
			}
			if allowPhysical && !localMode {
				return clierror.New("SW_USAGE", "--allow-physical requires --local")
			}
			caps, err := parseMobileSessionCaps(capsRaw)
			if err != nil {
				return err
			}
			if ttl < time.Second || ttl > mobileSessionMaxTTL {
				return clierror.New("SW_USAGE", "--ttl must be between 1s and 24h")
			}

			var serial, bootID, targetLabel, guest, targetKind string
			if localMode {
				if err := validateLocalSerial(localSerial); err != nil {
					return err
				}
				canonical := fmt.Sprintf("local:%s", localSerial)
				if deviceID != "" && deviceID != canonical {
					return clierror.New("SW_USAGE", fmt.Sprintf("local session --device-id must equal %q", canonical))
				}
				bootID, err = m.probeLocalAndroidDevice(cmd.Context(), localSerial)
				if err != nil {
					return err
				}
				serial = localSerial
				targetKind = "local"
				targetLabel = fmt.Sprintf("local/%s", serial)
				deviceID = canonical
				if name == "" {
					name = fmt.Sprintf("Managed Local Android (%s)", serial)
				}
			} else {
				selected, err := m.selectBoundAndroidSession(cmd, target)
				if err != nil {
					return err
				}
				report, err := m.androidReport(cmd, selected, "liveness", nil)
				if err != nil {
					return err
				}
				if report.TransportOK == nil || !*report.TransportOK || report.BootOK == nil || !*report.BootOK {
					return clierror.New("SW_MOBILE_NOT_READY", "Android emulator liveness is not ready (transport_ok/boot_ok false)")
				}
				if report.Serial == "" || report.BootID == "" {
					return clierror.New("SW_MOBILE_NOT_READY", "Android emulator liveness omitted serial or boot_id")
				}
				serial = report.Serial
				bootID = report.BootID
				guest = selected.Target
				targetLabel = selected.Target
				if deviceID == "" {
					deviceID = defaultMobileDeviceID(selected.Target, serial)
				}
				if name == "" {
					name = fmt.Sprintf("Managed Android (%s)", serial)
				}
			}

			reqBody := map[string]any{
				"device_id":             deviceID,
				"serial":                serial,
				"name":                  name,
				"platform":              "android",
				"boot_id":               bootID,
				"capabilities":          caps,
				"allowed_packages":      nonNilStrings(allowedPackages),
				"allowed_open_prefixes": nonNilStrings(allowedOpenPrefixes),
				"ttl_seconds":           int64(ttl / time.Second),
			}
			if targetKind != "" {
				// Omit "guest" for local sessions so an older swd without target_kind rejects it
				// instead of treating "local" as a Guest machine name.
				reqBody["target_kind"] = targetKind
				reqBody["allow_physical"] = allowPhysical
			} else {
				reqBody["guest"] = guest
			}
			var opened struct {
				SessionID  string `json:"session_id"`
				SocketPath string `json:"socket_path"`
				LeaseID    string `json:"lease_id"`
				Fence      uint64 `json:"fence"`
				BootID     string `json:"boot_id"`
				ExpiresAt  string `json:"expires_at"`
			}
			if err := m.mobileDaemonJSON(cmd, http.MethodPost, mobileSessionsPath, reqBody, &opened); err != nil {
				return err
			}

			cradleCmd := formatCradleManagedCommand(opened.SocketPath, caps)
			res := mobileManagedOpenResult{
				SessionID:     opened.SessionID,
				SocketPath:    opened.SocketPath,
				LeaseID:       opened.LeaseID,
				Fence:         opened.Fence,
				BootID:        opened.BootID,
				ExpiresAt:     opened.ExpiresAt,
				DeviceID:      deviceID,
				Serial:        serial,
				Target:        targetLabel,
				TargetKind:    targetKind,
				Capabilities:  caps,
				CradleCommand: cradleCmd,
			}
			if encodedData(m.options.format) {
				return encodeOutput(cmd.OutOrStdout(), m.options.format, res)
			}
			if m.options.format == output.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), res.SocketPath)
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"session_id=%s device_id=%s serial=%s boot_id=%s fence=%d expires_at=%s\nsocket_path=%s\ncradle=%s\n",
				res.SessionID, res.DeviceID, res.Serial, res.BootID, res.Fence, res.ExpiresAt, res.SocketPath, res.CradleCommand,
			)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Select a bound <instance>/<machine>")
	cmd.Flags().StringVar(&localSerial, "local", "", "Open a managed session directly against a local adb serial (skips Boat binding)")
	cmd.Flags().BoolVar(&allowPhysical, "allow-physical", false, "Allow mutating capabilities on a local physical Android handset (requires --local)")
	cmd.Flags().StringVar(&deviceID, "device-id", "", "Explicit device ID for the exclusive Device lease")
	cmd.Flags().StringVar(&name, "name", "", "Display name advertised over session_info")
	cmd.Flags().DurationVar(&ttl, "ttl", mobileSessionDefaultTTL, "Exclusive lease TTL (1s..24h)")
	cmd.Flags().StringVar(&capsRaw, "caps", "observe", "Comma-separated capabilities: observe,control,app_lifecycle,open_action")
	cmd.Flags().StringSliceVar(&allowedPackages, "allow-package", nil, "Allowlisted Android package for launch_app (repeatable)")
	cmd.Flags().StringSliceVar(&allowedOpenPrefixes, "allow-open-prefix", nil, "Allowlisted URL prefix for open_url (repeatable)")
	return cmd
}

func (m mobileCLI) sessionListCommand() *cobra.Command {
	return &cobra.Command{
		Use:         "list",
		Short:       "List active and pending swd-managed mobile sessions",
		Args:        cobra.NoArgs,
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var snap mobileManagedSessionsSnapshot
			if err := m.mobileDaemonJSON(cmd, http.MethodGet, mobileSessionsPath, nil, &snap); err != nil {
				return err
			}
			if snap.Sessions == nil {
				snap.Sessions = []mobileManagedSessionSummary{}
			}
			if encodedData(m.options.format) {
				return encodeOutput(cmd.OutOrStdout(), m.options.format, snap)
			}
			if m.options.format == output.Quiet {
				for _, s := range snap.Sessions {
					if _, err := fmt.Fprintln(cmd.OutOrStdout(), s.SessionID); err != nil {
						return err
					}
				}
				return nil
			}
			if len(snap.Sessions) == 0 && len(snap.PendingCleanups) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No active managed mobile sessions.")
				return err
			}
			w := cmd.OutOrStdout()
			if len(snap.Sessions) > 0 {
				if _, err := fmt.Fprintf(w, "%-16s %-20s %-14s %-6s %-16s %s\n", "SESSION", "DEVICE", "SERIAL", "FENCE", "PHASE", "SOCKET"); err != nil {
					return err
				}
				for _, s := range snap.Sessions {
					sock := "-"
					if s.SocketPath != nil && *s.SocketPath != "" {
						sock = *s.SocketPath
					}
					if _, err := fmt.Fprintf(w, "%-16s %-20s %-14s %-6d %-16s %s\n", s.SessionID, s.DeviceID, s.Serial, s.Fence, s.Phase, sock); err != nil {
						return err
					}
				}
			}
			for dev, reason := range snap.PendingCleanups {
				if _, err := fmt.Fprintf(w, "pending_cleanup device=%s reason=%s\n", dev, reason); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func (m mobileCLI) sessionRevokeCommand() *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:         "revoke <session-id>",
		Short:       "Revoke a managed mobile session, abort viewers/routes, and release its Device lease",
		Args:        cobra.ExactArgs(1),
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			sessionID := strings.TrimSpace(args[0])
			if sessionID == "" || strings.ContainsAny(sessionID, "/\\ \t\r\n") || sessionID == "." || sessionID == ".." {
				return clierror.New("SW_USAGE", "invalid session ID")
			}
			path := mobileSessionsPath + "/" + url.PathEscape(sessionID) + "/revoke"
			var outcome mobileManagedRevokeOutcome
			if err := m.mobileDaemonJSON(cmd, http.MethodPost, path, map[string]any{"reason": reason}, &outcome); err != nil {
				return err
			}
			if encodedData(m.options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), m.options.format, outcome); err != nil {
					return err
				}
			} else if m.options.format != output.Quiet {
				errMsg := ""
				if outcome.Error != nil && *outcome.Error != "" {
					errMsg = " error=" + *outcome.Error
				}
				if _, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"session_id=%s revoked=%t cleanup_ok=%t lease_released=%t aborted_in_flight=%d%s\n",
					outcome.SessionID, outcome.Revoked, outcome.CleanupOK, outcome.LeaseReleased, outcome.AbortedInFlight, errMsg,
				); err != nil {
					return err
				}
			}
			if !outcome.CleanupOK {
				detail := "guest cleanup did not complete; fenced Device lease retained"
				if outcome.Error != nil && *outcome.Error != "" {
					detail = *outcome.Error
				}
				return clierror.New("SW_MOBILE_REVOKE_INCOMPLETE", detail)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "cli revoke", "Audit reason recorded for session revocation")
	return cmd
}

func (m mobileCLI) selectBoundAndroidSession(cmd *cobra.Command, target string) (mobileSession, error) {
	root, file, _, err := m.resolveMobileContext(cmd.Context())
	if err != nil {
		return mobileSession{}, err
	}
	unlock, err := flockPath(file + ".lock")
	if err != nil {
		return mobileSession{}, err
	}
	defer unlock()
	st, err := loadMobileManifest(file, root)
	if err != nil {
		return mobileSession{}, err
	}
	var selected []mobileSession
	for _, s := range st.Sessions {
		if s.Platform == "android" && (target == "" || target == s.Target) {
			selected = append(selected, s)
		}
	}
	if len(selected) != 1 {
		return mobileSession{}, clierror.New("SW_MOBILE_UNBOUND", "select a single bound Android sandbox with --target")
	}
	return selected[0], nil
}

func (m mobileCLI) mobileDaemonJSON(cmd *cobra.Command, method, path string, body any, dst any) error {
	client := m.daemon.clientForCmd(cmd).withErrOut(cmd.ErrOrStderr())
	var raw []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = encoded
	}
	if _, err := client.do(cmd.Context(), method, path, raw, dst); err != nil {
		return refusedAt(err)
	}
	return nil
}

func parseMobileSessionCaps(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		c := strings.TrimSpace(part)
		if c == "" {
			continue
		}
		if !slices.Contains(mobileSessionAllowedCaps, c) {
			return nil, clierror.New("SW_USAGE", fmt.Sprintf("unknown capability %q (expected observe, control, app_lifecycle, or open_action)", c))
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, clierror.New("SW_USAGE", "--caps must specify at least one capability")
	}
	return out, nil
}

func defaultMobileDeviceID(target, serial string) string {
	_, machine := splitTargetProvider(target)
	if machine != "" {
		return machine
	}
	return serial
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func formatCradleManagedCommand(socketPath string, caps []string) string {
	needsControl := slices.Contains(caps, "control") ||
		slices.Contains(caps, "app_lifecycle") ||
		slices.Contains(caps, "open_action")
	if needsControl {
		return fmt.Sprintf("cradle mcp --allow-control --sw-session-socket %q", socketPath)
	}
	return fmt.Sprintf("cradle mcp --sw-session-socket %q", socketPath)
}

func validateLocalSerial(serial string) error {
	if serial == "" {
		return clierror.New("SW_USAGE", "local serial must be non-empty")
	}
	if len(serial) > maxLocalSerialLen {
		return clierror.New("SW_USAGE", fmt.Sprintf("local serial must be at most %d bytes", maxLocalSerialLen))
	}
	if strings.HasPrefix(serial, "-") {
		return clierror.New("SW_USAGE", "local serial must not start with '-'")
	}
	for i := 0; i < len(serial); i++ {
		if serial[i] < 0x21 || serial[i] > 0x7e {
			return clierror.New("SW_USAGE", "local serial must contain only printable non-whitespace ASCII characters")
		}
	}
	return nil
}

func resolveLocalADB() string {
	for _, envVar := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if root := strings.TrimSpace(os.Getenv(envVar)); root != "" && filepath.IsAbs(root) {
			candidate := filepath.Join(filepath.Clean(root), "platform-tools", "adb")
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() { // #nosec G703 -- operator-configured absolute Android SDK path
				return candidate
			}
		}
	}
	return "adb"
}

func isValidBootID(bootID string) bool {
	if bootID == "" {
		return false
	}
	for i := 0; i < len(bootID); i++ {
		c := bootID[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if isLower || isUpper || isDigit || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func adbCommandDetail(res runner.Result, err error) string {
	if stderr := strings.TrimSpace(string(res.Stderr)); stderr != "" {
		return stderr
	}
	if stdout := strings.TrimSpace(string(res.Stdout)); stdout != "" {
		return stdout
	}
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("exit %d", res.ExitCode)
}

func (m mobileCLI) probeLocalAndroidDevice(ctx context.Context, serial string) (string, error) {
	adb := resolveLocalADB()
	probeCtx, cancel := context.WithTimeout(ctx, mobileLocalProbeTimeout)
	defer cancel()

	stateRes, err := m.runner.Run(probeCtx, runner.Command{
		Name: adb,
		Args: []string{"-s", serial, "get-state"},
	})
	if err != nil || stateRes.ExitCode != 0 {
		return "", clierror.New("SW_MOBILE_NOT_READY", fmt.Sprintf("local Android device %s is not ready: %s", serial, adbCommandDetail(stateRes, err))).
			WithHint("Check 'adb devices' to confirm the emulator or handset is online.")
	}
	state := strings.TrimSpace(string(stateRes.Stdout))
	if state != "device" {
		return "", clierror.New("SW_MOBILE_NOT_READY", fmt.Sprintf("local Android device %s state is %q (expected \"device\")", serial, state)).
			WithHint("Check 'adb devices' to confirm the emulator or handset is online.")
	}

	var bootID string
	propRes, propErr := m.runner.Run(probeCtx, runner.Command{
		Name: adb,
		Args: []string{"-s", serial, "shell", "getprop", "sys.boot_id"},
	})
	if propErr == nil && propRes.ExitCode == 0 {
		bootID = strings.TrimSpace(string(propRes.Stdout))
	}
	if bootID == "" {
		procRes, procErr := m.runner.Run(probeCtx, runner.Command{
			Name: adb,
			Args: []string{"-s", serial, "shell", "cat", "/proc/sys/kernel/random/boot_id"},
		})
		if procErr != nil || procRes.ExitCode != 0 {
			return "", clierror.New("SW_MOBILE_NOT_READY", fmt.Sprintf("failed reading boot_id for %s: %s", serial, adbCommandDetail(procRes, procErr))).
				WithHint("Check 'adb devices' to confirm the emulator or handset is online.")
		}
		bootID = strings.TrimSpace(string(procRes.Stdout))
	}
	if !isValidBootID(bootID) {
		return "", clierror.New("SW_MOBILE_NOT_READY", fmt.Sprintf("local Android device %s returned invalid or empty boot_id: %q", serial, bootID)).
			WithHint("Check 'adb devices' to confirm the emulator or handset is online.")
	}
	return bootID, nil
}
