package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/spf13/cobra"
)

func newMachineWorkspace(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "workspace <machine>",
		Short: "Export a VS Code multi-root workspace through swd",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			view, err := access.machines(cmd.Context())
			if err != nil {
				return err
			}
			row, err := view.resolve(args[0], "", localHost)
			if err != nil {
				return err
			}
			execRes, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:   row.Machine,
				Argv:      []string{"sh", "-c", guestDetailProbeScript},
				LocalHost: localHost,
			})
			if err != nil {
				return err
			}
			if execRes.Status != 0 {
				return clierror.New("SW_WORKSPACE_UNAVAILABLE", "guest workspace probe failed: "+strings.TrimSpace(execRes.Stderr))
			}
			var guest guestinfo.Detail
			if err := json.Unmarshal([]byte(execRes.Stdout), &guest); err != nil {
				return clierror.New("SW_WORKSPACE_UNAVAILABLE", "guest workspace probe returned invalid JSON").WithCause(err)
			}

			ticketOnly := !all
			host := machineSSHHost(row.Fleet.Provider, row.Fleet.Name)
			ws := cliWorkspace{Folders: []cliWorkspaceFolder{}}
			for _, repo := range guest.Repositories {
				if !repo.Present {
					continue
				}
				if ticketOnly && repo.Changed == 0 && !strings.HasPrefix(repo.Branch, "INT-") && repo.Path != "services/api" && repo.Path != "frontends/frontend" {
					continue
				}
				guestPath := "/home/dev/stack/" + strings.TrimPrefix(repo.Path, "/")
				ws.Folders = append(ws.Folders, cliWorkspaceFolder{
					Name: repo.Path,
					URI:  "vscode-remote://ssh-remote+dev@" + host + (&url.URL{Path: guestPath}).EscapedPath(),
				})
			}
			if len(ws.Folders) == 0 {
				return clierror.New("SW_WORKSPACE_EMPTY", "no present repositories match the workspace")
			}
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			dir := filepath.Join(home, ".config", "somewhere", "workspaces")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			data, err := json.MarshalIndent(ws, "", "  ")
			if err != nil {
				return err
			}
			outPath := filepath.Join(dir, row.Fleet.Name+".code-workspace")
			if err := atomicfile.Write(outPath, data, 0o600, 0o700); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), outPath)
			return err
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Include every present repository")
	return cmd
}
