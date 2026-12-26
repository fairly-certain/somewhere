package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type mobileRoute struct {
	RemotePort     int       `json:"remote_port" yaml:"remote_port"`
	LocalPort      int       `json:"local_port" yaml:"local_port"`
	RelayPort      int       `json:"relay_port,omitempty" yaml:"relay_port,omitempty"`
	AbortedStreams *int      `json:"aborted_streams,omitempty" yaml:"aborted_streams,omitempty"`
	BootID         string    `json:"boot_id" yaml:"boot_id"`
	Owner          string    `json:"owner" yaml:"owner"`
	UpdatedAt      time.Time `json:"updated_at" yaml:"updated_at"`
	Active         bool      `json:"active" yaml:"active"`
	Status         string    `json:"status" yaml:"status"`
	Conflict       string    `json:"conflict,omitempty" yaml:"conflict,omitempty"`
	Reason         string    `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// Missing probes differ from failed ones. Route commands only return identity
// and the affected mapping. Recovery also reports the bridge outcome.
type mobileAndroidReport struct {
	Target             string        `json:"target" yaml:"target"`
	Serial             string        `json:"serial" yaml:"serial"`
	BootID             string        `json:"boot_id" yaml:"boot_id"`
	Routes             []mobileRoute `json:"routes" yaml:"routes"`
	AbortedViewers     *int          `json:"aborted_viewers,omitempty" yaml:"aborted_viewers,omitempty"`
	AbortedStreams     *int          `json:"aborted_streams,omitempty" yaml:"aborted_streams,omitempty"`
	BridgeRunning      *bool         `json:"bridge_running,omitempty" yaml:"bridge_running,omitempty"`
	BridgeRestarted    *bool         `json:"bridge_restarted,omitempty" yaml:"bridge_restarted,omitempty"`
	State              string        `json:"state,omitempty" yaml:"state,omitempty"`
	Controller         string        `json:"controller,omitempty" yaml:"controller,omitempty"`
	CheckedAt          time.Time     `json:"checked_at,omitzero" yaml:"checked_at,omitempty"`
	TransportOK        *bool         `json:"transport_ok,omitempty" yaml:"transport_ok,omitempty"`
	BootOK             *bool         `json:"boot_ok,omitempty" yaml:"boot_ok,omitempty"`
	InputProbeOK       *bool         `json:"input_probe_ok,omitempty" yaml:"input_probe_ok,omitempty"`
	ForegroundActivity *string       `json:"foreground_activity,omitempty" yaml:"foreground_activity,omitempty"`
	ScreenSHA256       *string       `json:"screen_sha256,omitempty" yaml:"screen_sha256,omitempty"`
}

type mobileAndroidResult struct {
	Action   string                `json:"action" yaml:"action"`
	Sessions []mobileAndroidReport `json:"sessions" yaml:"sessions"`
}

func (m mobileCLI) addResilienceCommands(parent *cobra.Command) {
	route := &cobra.Command{Use: "route", Short: "Manage owned Android ADB reverse mappings", Args: cobra.NoArgs, Annotations: devCommandAnnotations()}
	parent.AddCommand(route)
	add := func(group *cobra.Command, use, short, action string, ports int) {
		var target string
		cmd := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(ports), Annotations: devCommandAnnotations(),
			RunE: func(cmd *cobra.Command, args []string) error {
				for _, arg := range args {
					port, err := strconv.ParseUint(arg, 10, 16)
					if err != nil || port == 0 || arg[0] == '0' {
						return clierror.New("SW_USAGE", "expected a decimal TCP port between 1 and 65535")
					}
				}
				return m.runAndroid(cmd, action, target, args)
			}}
		cmd.Flags().StringVar(&target, "target", "", "Select a bound <instance>/<machine>")
		group.AddCommand(cmd)
	}
	add(parent, "liveness", "Probe Android transport, boot, input, display and routes without taking control", "liveness", 0)
	add(parent, "recover", "Restore missing Android reverse mappings and restart an exited bridge", "recover", 0)
	add(parent, "revoke", "Revoke active viewers, human control sessions and owned reverse routes", "revoke", 0)
	add(route, "add <remote-port> <local-port>", "Forward a device port to a sandbox port", "route-add", 2)
	add(route, "remove <remote-port>", "Remove an owned reverse mapping", "route-remove", 1)
}

func (m mobileCLI) runAndroid(cmd *cobra.Command, action, target string, ports []string) error {
	root, file, _, err := m.resolveMobileContext(cmd.Context())
	if err != nil {
		return err
	}
	unlock, err := flockPath(file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	st, err := loadMobileManifest(file, root)
	if err != nil {
		return err
	}
	var selected []mobileSession
	for _, s := range st.Sessions {
		if s.Platform == "android" && (target == "" || target == s.Target) {
			selected = append(selected, s)
		}
	}
	if len(selected) == 0 || (len(ports) != 0 && len(selected) != 1) {
		return clierror.New("SW_MOBILE_UNBOUND", "select a bound Android sandbox with --target")
	}
	res := mobileAndroidResult{Action: action}
	for _, s := range selected {
		report, err := m.androidReport(cmd, s, action, ports)
		if err != nil {
			return err
		}
		res.Sessions = append(res.Sessions, report)
	}
	if structured(m.options.format) {
		return encodeOutput(cmd.OutOrStdout(), m.options.format, res)
	}
	if m.options.format == output.Quiet {
		return nil
	}
	return res.table(cmd)
}

func (m mobileCLI) androidReport(cmd *cobra.Command, s mobileSession, action string, ports []string) (mobileAndroidReport, error) {
	var report mobileAndroidReport
	if err := m.checkBinding(cmd, s); err != nil {
		return report, err
	}
	device := s.Emulators[0]
	argv := append([]string{mobileHelper, action}, ports...)
	if action != "liveness" {
		if device.BootID == "" {
			return report, clierror.New("SW_MOBILE_BINDING", "no bound Android boot for "+s.Target)
		}
		argv = append(argv, device.BootID)
		if action == "route-add" {
			argv = append(argv, s.Target)
		}
	}
	out, err := m.exec(cmd, s.Target, argv...)
	if err != nil {
		return report, err
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil || report.Serial != "emulator-5554" || report.Serial != device.Serial || report.Routes == nil {
		return report, clierror.New("SW_MOBILE_GUEST", "invalid Android report on "+s.Target)
	}
	if action != "liveness" && report.BootID != device.BootID {
		return report, clierror.New("SW_MOBILE_BINDING", s.Target+" Android boot changed")
	}
	if action == "liveness" && (report.CheckedAt.IsZero() || report.State == "" || report.Controller == "" || report.BridgeRunning == nil ||
		report.TransportOK == nil || report.BootOK == nil || report.InputProbeOK == nil || report.ForegroundActivity == nil || report.ScreenSHA256 == nil) {
		return report, clierror.New("SW_MOBILE_GUEST", "incomplete Android liveness probes on "+s.Target)
	}
	report.Target = s.Target
	return report, nil
}

func (res mobileAndroidResult) table(cmd *cobra.Command) error {
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
	for _, s := range res.Sessions {
		var b strings.Builder
		fmt.Fprintf(&b, "TARGET\t%s\nSERIAL\t%s\nBOOT ID\t%s\n", s.Target, s.Serial, s.BootID)
		if res.Action == "liveness" {
			fmt.Fprintf(&b, "CHECKED\t%s\nSTATE\t%s\nCONTROLLER\t%s\nTRANSPORT OK\t%t\nBOOT OK\t%t\nINPUT PROBE OK\t%t\nFOREGROUND\t%s\nSCREEN SHA256\t%s\n",
				s.CheckedAt.Format(time.RFC3339), s.State, s.Controller, *s.TransportOK, *s.BootOK, *s.InputProbeOK, *s.ForegroundActivity, *s.ScreenSHA256)
		}
		if s.Controller != "" && res.Action != "liveness" {
			fmt.Fprintf(&b, "CONTROLLER\t%s\n", s.Controller)
		}
		if s.AbortedViewers != nil {
			fmt.Fprintf(&b, "ABORTED VIEWERS\t%d\n", *s.AbortedViewers)
		}
		if s.AbortedStreams != nil {
			fmt.Fprintf(&b, "ABORTED STREAMS\t%d\n", *s.AbortedStreams)
		}
		if s.BridgeRunning != nil {
			fmt.Fprintf(&b, "BRIDGE RUNNING\t%t\n", *s.BridgeRunning)
		}
		if s.BridgeRestarted != nil {
			fmt.Fprintf(&b, "BRIDGE RESTARTED\t%t\n", *s.BridgeRestarted)
		}
		for _, route := range s.Routes {
			dest := fmt.Sprintf("tcp:%d", route.LocalPort)
			if route.RelayPort != 0 {
				dest = fmt.Sprintf("tcp:%d (relay tcp:%d)", route.LocalPort, route.RelayPort)
			}
			detail := cmpOr(route.Reason, route.Conflict)
			if route.AbortedStreams != nil {
				aborted := fmt.Sprintf("aborted_streams=%d", *route.AbortedStreams)
				if detail != "" {
					detail += " " + aborted
				} else {
					detail = aborted
				}
			}
			fmt.Fprintf(&b, "ROUTE\ttcp:%d -> %s  %s  %s\n", route.RemotePort, dest, route.Status, detail)
		}
		if _, err := tw.Write([]byte(b.String())); err != nil {
			return err
		}
	}
	return tw.Flush()
}
