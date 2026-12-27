package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

// newDaemonCommand is forge daemon: install, status and uninstall of forged under the
// init system, as daemon.go describes, and the enrollment of daemons (daemon_peers.go).
func newDaemonCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "daemon", Short: "Install and inspect swd, the Somewhere daemon, and enroll the daemons it knows", Args: cobra.NoArgs}
	command.AddCommand(newDaemonInstallCommand(options), newDaemonStatusCommand(options), newDaemonUninstallCommand(options),
		newDaemonRepairCommand(options),
		newDaemonCompactCommand(options),
		newDaemonEnrollCommand(options, daemon), newDaemonPeersCommand(options, daemon), newDaemonRevokeCommand(options, daemon))
	return command
}

func newDaemonInstallCommand(options *globalOptions) *cobra.Command {
	var build string
	command := &cobra.Command{
		Use:   "install",
		Short: "Install swd behind its socket, repoint the build symlink and ask a running daemon to give way",
		Long: `Install the swd beside this sw, or --build PATH, under ~/.local/share/somewhere/daemons,
point ~/.local/bin/swd at it, and make the init system start it on the first connection: the
systemd user socket swd.socket on Linux, the launchd agent dev.fairlycertain.somewhere.swd on macOS. A running newer release is kept. A build that cannot read the store's schema is refused.
A running older daemon gives way, and the next connection starts the new build.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			setup, err := newDaemonSetup()
			if err != nil {
				return err
			}
			result, err := setup.install(cmd.Context(), build)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			return writeDaemonInstall(cmd.OutOrStdout(), result)
		},
	}
	command.Flags().StringVar(&build, "build", "", "A local swd build to install instead of the one beside sw: a development override")
	return command
}

func newDaemonStatusCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Show the swd build symlink, its units or agent, the running daemon and the saved approvals", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			setup, err := newDaemonSetup()
			if err != nil {
				return err
			}
			status, err := setup.status(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, status)
			}
			return writeDaemonStatus(cmd.OutOrStdout(), status)
		},
	}
}

func newDaemonUninstallCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "uninstall", Short: "Stop swd and remove its systemd units or launchd agent, keeping its store, log and saved approvals", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			setup, err := newDaemonSetup()
			if err != nil {
				return err
			}
			setup.warn = cmd.ErrOrStderr()
			removed, err := setup.uninstall(cmd.Context())
			if err != nil {
				return err
			}
			result := map[string]any{"removed": removed, "kept": []string{setup.store(), setup.logPath(), setup.approvalsPath(), setup.link(), setup.builds()}}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Stopped swd and removed %s.\n", orNone(removed))
			_, err = fmt.Fprintf(out, "Uninstall deletes no data: the store %s, the log %s, the saved approvals %s, the symlink %s and the builds under %s stay.\n",
				setup.store(), setup.logPath(), setup.approvalsPath(), setup.link(), setup.builds())
			return err
		},
	}
}

func orNone(items []string) string {
	if len(items) == 0 {
		return "nothing (nothing was installed)"
	}
	return strings.Join(items, " and ")
}

func writeDaemonInstall(out io.Writer, r DaemonInstall) error {
	lines := []string{"Offered " + r.Build + " from " + r.Offered + "."}
	if r.Before != nil {
		lines = append(lines, fmt.Sprintf("Running before: %s at epoch %d (%s).", r.Before.Build, r.Before.Epoch, r.Before.Daemon))
	}
	if r.Kept {
		lines = append(lines, r.Notes...)
		_, err := io.WriteString(out, strings.Join(lines, "\n")+"\n")
		return err
	}
	lines = append(lines, "Installed "+r.Installed+"; "+r.Link+" points at it.")
	if len(r.Units) > 0 && r.InitSystem == "launchd" {
		lines = append(lines, "Agent: "+strings.Join(r.Units, ", ")+"; launchd holds the socket.")
	} else if len(r.Units) > 0 {
		lines = append(lines, "Units: "+strings.Join(r.Units, ", ")+"; swd.socket is enabled and listening.")
	}
	if r.Approvals != "" {
		lines = append(lines, "Wrote the saved approvals "+r.Approvals+": you wake and sleep machines without being asked. Edit it to change that.")
	}
	if r.BootstrappedProvider != "" {
		lines = append(lines, "Configured local compute provider "+r.BootstrappedProvider+".")
	}
	if r.GaveWay {
		lines = append(lines, "The running daemon was asked to give way.")
	}
	if r.After != nil {
		lines = append(lines, fmt.Sprintf("Answering now: %s at epoch %d (%s).", r.After.Build, r.After.Epoch, r.After.Daemon))
	}
	lines = append(lines, r.Notes...)
	_, err := io.WriteString(out, strings.Join(lines, "\n")+"\n")
	return err
}

func writeDaemonStatus(out io.Writer, s DaemonStatus) error {
	target := s.Target
	if target == "" {
		target = "not installed"
	} else if s.Version != "" {
		target += " (" + s.Version + ")"
	}
	lines := []string{"Build:     " + s.Link + " -> " + target}
	if s.InitSystem == "launchd" {
		lines = append(lines, "Agent:     "+DaemonAgentLabel+" "+s.Enabled+", "+s.Service, "Socket:    launchd "+s.Socket)
	} else {
		lines = append(lines, "Socket:    swd.socket "+s.Socket+", "+s.Enabled, "Service:   swd.service "+s.Service)
	}
	if s.Running != nil {
		lines = append(lines, fmt.Sprintf("Daemon:    %s %s at epoch %d, serving epoch %d, last seen %s", s.Running.Daemon, s.Running.Build, s.Running.Epoch, s.Running.Serving, s.Running.LastSeen.Format("2006-01-02 15:04:05Z07:00")))
	} else {
		lines = append(lines, "Daemon:    not answering: "+s.Unreachable)
	}
	approvals := "absent"
	if s.ApprovalsFile {
		approvals = "present"
	}
	log := s.Log
	if !s.LogFile {
		log += " absent: swd has written no log there"
	}
	lines = append(lines, "Approvals: "+s.Approvals+" "+approvals, "Log:       "+log)
	_, err := io.WriteString(out, strings.Join(lines, "\n")+"\n")
	return err
}
