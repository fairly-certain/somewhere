package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

func newDesktopCommand() *cobra.Command {
	var install bool
	command := &cobra.Command{Use: "desktop", Short: "Preview or install a user-level Somewhere dashboard desktop launcher", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if runtime.GOOS != "linux" {
			return clierror.New("SW_HOST_DESKTOP_UNSUPPORTED", "desktop launchers are only supported on Linux, and this is "+runtime.GOOS)
		}
		home, err := hostHome()
		if err != nil {
			return err
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		if strings.ContainsAny(executable, "\r\n") {
			return clierror.New("SW_HOST_DESKTOP_PATH_INVALID", "desktop launcher paths cannot contain newlines")
		}
		quoted := strings.NewReplacer("%", "%%", "\\", "\\\\", "\"", "\\\"", "`", "\\`", "$", "\\$").Replace(executable)
		content := "[Desktop Entry]\nType=Application\nName=Somewhere Workbench\nComment=Development machines, services and logs\nExec=\"" + quoted + "\" dashboard\nTerminal=false\nIcon=utilities-terminal\nCategories=Development;\n"
		if !install {
			_, err = fmt.Fprint(cmd.OutOrStdout(), content)
			return err
		}
		dir := filepath.Join(home, ".local", "share", "applications")
		if err = os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		path := filepath.Join(dir, "somewhere-dashboard.desktop")
		if err = atomicfile.Write(path, []byte(content), 0o600, 0o700); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), path)
		return err
	}}
	command.Flags().BoolVar(&install, "install", false, "Approve writing a launcher under your own application directory")
	return command
}
