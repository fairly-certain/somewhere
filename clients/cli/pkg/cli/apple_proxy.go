package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/routes"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// appleProxyResult is what the machine.proxy.* capabilities return: forged
// serves the web proxy itself, on 127.0.0.1, at the ports the local machines
// declare in their routes files.
type appleProxyResult struct {
	Installed   bool            `json:"installed" yaml:"installed"`
	Running     bool            `json:"running" yaml:"running"`
	Removed     bool            `json:"removed,omitempty" yaml:"removed,omitempty"`
	Message     string          `json:"message,omitempty" yaml:"message,omitempty"`
	Serving     bool            `json:"serving,omitempty" yaml:"serving,omitempty"`
	Ports       []int           `json:"ports,omitempty" yaml:"ports,omitempty"`
	MuxPort     int             `json:"mux_port,omitempty" yaml:"mux_port,omitempty"`
	MuxConflict string          `json:"mux_conflict,omitempty" yaml:"mux_conflict,omitempty"`
	Conflicts   []proxyConflict `json:"conflicts,omitempty" yaml:"conflicts,omitempty"`
	Machines    []proxyMachine  `json:"machines,omitempty" yaml:"machines,omitempty"`
}

// proxyConflict is a declared port another process holds.
type proxyConflict struct {
	Port  int    `json:"port" yaml:"port"`
	Error string `json:"error" yaml:"error"`
}

// proxyRoute is one "<service> <port>" line of a machine's routes file.
type proxyRoute struct {
	Name string `json:"name" yaml:"name"`
	Port int    `json:"port" yaml:"port"`
}

// proxyMachine is one local machine as the proxy sees it.
type proxyMachine struct {
	Name     string       `json:"name" yaml:"name"`
	State    string       `json:"state" yaml:"state"`
	Routes   []proxyRoute `json:"routes" yaml:"routes"`
	Read     bool         `json:"read" yaml:"read"`
	Problems []string     `json:"problems,omitempty" yaml:"problems,omitempty"`
	Error    string       `json:"error,omitempty" yaml:"error,omitempty"`
}

func newAppleProxyCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "proxy", Short: "Report the loopback web proxy that serves http://<machine>.sw.localhost:<port>/"}
	run := func(use, short, capName string, arguments map[string]any, render func(io.Writer, appleProxyResult) error) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := submitSimpleOperation[appleProxyResult](cmd, daemon, capName, arguments)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			return render(cmd.OutOrStdout(), result)
		}}
	}
	message := func(w io.Writer, result appleProxyResult) error {
		_, err := fmt.Fprintln(w, result.Message)
		return err
	}
	command.AddCommand(
		run("install", "Remove the old Apple proxy LaunchAgent; swd serves the web proxy itself", capability.MachineProxyInstallV1, map[string]any{}, message),
		// status reads every running machine's routes file again, so a route
		// just added inside a machine shows at once.
		run("status", "Read the machines' routes again and report the ports served and any port in use", capability.MachineProxyStatusV1, map[string]any{"reread": true}, renderProxyStatus),
		run("uninstall", "Remove the old Apple proxy LaunchAgent", capability.MachineProxyUninstallV1, map[string]any{}, message),
		newProxyWriteRoutes(options, daemon),
	)
	return command
}

// renderProxyStatus prints the summary, the ports, each conflict and each
// machine's routes and problems.
func renderProxyStatus(w io.Writer, result appleProxyResult) error {
	var out strings.Builder
	if result.Message != "" {
		out.WriteString(result.Message + "\n")
	}
	ports := make([]string, 0, len(result.Ports))
	for _, port := range result.Ports {
		ports = append(ports, strconv.Itoa(port))
	}
	fmt.Fprintf(&out, "installed=%t running=%t ports=%s", result.Installed, result.Running, orDash(strings.Join(ports, ",")))
	if result.MuxPort > 0 {
		fmt.Fprintf(&out, " mux=%d", result.MuxPort)
	}
	out.WriteString("\n")
	if result.MuxConflict != "" {
		fmt.Fprintf(&out, "mux conflict: %s\n", result.MuxConflict)
	}
	for _, conflict := range result.Conflicts {
		fmt.Fprintf(&out, "conflict 127.0.0.1:%d: %s; stop the process that holds it\n", conflict.Port, conflict.Error)
	}
	for _, item := range result.Machines {
		routes := make([]string, 0, len(item.Routes))
		for _, route := range item.Routes {
			routes = append(routes, fmt.Sprintf("%s %d", route.Name, route.Port))
		}
		line := fmt.Sprintf("%s %s: %s", item.Name, item.State, orDash(strings.Join(routes, ", ")))
		if !item.Read && item.State == "running" {
			line += " (routes not read yet)"
		}
		for _, problem := range item.Problems {
			line += "; " + problem
		}
		if item.Error != "" {
			line += "; " + item.Error
		}
		out.WriteString(line + "\n")
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// routesMarker separates the selected services from the routes file in the
// read that newProxyWriteRoutes runs in the machine.
const routesMarker = "--- forge routes file ---"

// newProxyWriteRoutes writes the default web routes into a running machine
// with plain shell over machine.exec.v1, so a machine whose guest forge
// predates forge stack web-routes gets them too, then asks forged to read
// them. It keeps the person's own lines, as forge stack web-routes does.
func newProxyWriteRoutes(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "write-routes <machine>",
		Short: "Write the default web routes into a running machine and serve them at <machine>.sw.localhost",
		Long: `Writes the managed routes block of ~/.config/somewhere/routes inside a running machine for the configured web,
background workers and companion services. Lines outside the block stay. It needs no specific guest companion version, so it gives
a machine its http://<machine>.sw.localhost:<port>/ links. swd then reads the file.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			ctx, localHost := cmd.Context(), localHostName(options.config)
			read, err := runDaemonExec(ctx, access, daemonExecRequest{Machine: args[0], LocalHost: localHost, Argv: []string{"bash", "-c", readRoutesScript()}})
			if err != nil {
				return err
			}
			if read.Status != 0 {
				return clierror.New("SW_PROXY_ROUTES_READ", fmt.Sprintf("cannot read the routes file in %s: %s", read.Machine, strings.TrimSpace(read.Stderr)))
			}
			selected, existing := splitRoutesRead(read.Stdout)
			declaredRoutes := routes.DefaultWebRoutes(options.config.Ports.Frontend, 0, func(service string) bool { return selected[service] })
			written, err := runDaemonExec(ctx, access, daemonExecRequest{Machine: read.Machine, LocalHost: localHost, Argv: []string{"bash", "-c", writeRoutesScript},
				Stdin: string(routes.MergeWebRoutes([]byte(existing), declaredRoutes))})
			if err != nil {
				return err
			}
			if written.Status != 0 {
				return clierror.New("SW_PROXY_ROUTES_WRITE", fmt.Sprintf("cannot write the routes file in %s: %s", read.Machine, strings.TrimSpace(written.Stderr)))
			}
			status, err := submitSimpleOperation[appleProxyResult](cmd, daemon, capability.MachineProxyStatusV1, map[string]any{"reread": true})
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{"machine": read.Machine, "routes": declaredRoutes, "proxy": status})
			}
			declared := make([]string, 0, len(declaredRoutes))
			for _, route := range declaredRoutes {
				declared = append(declared, fmt.Sprintf("%s %d", route.Name, route.Port))
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "wrote %s to %s's routes file\n", strings.Join(declared, ", "), read.Machine); err != nil {
				return err
			}
			return renderProxyStatus(cmd.OutOrStdout(), status)
		},
	}
}

// readRoutesScript prints each Browser service selected in the machine, the
// marker, then the routes file. ~ resolves from the password database when
// the exec sets no HOME.
func readRoutesScript() string {
	var script strings.Builder
	script.WriteString("h=~\nstack=\"${STACK_DIR:-$h/stack}\"\n")
	for _, service := range routes.BrowserServices() {
		marker := strings.TrimPrefix(routes.SelectedServicePath("STACK", service), "STACK")
		fmt.Fprintf(&script, "[ -e \"$stack\"%s ] && echo %s\n", shellQuote(marker), shellQuote("selected "+service))
	}
	fmt.Fprintf(&script, "echo %s\nif [ -f \"$h/.config/somewhere/routes\" ]; then head -c 16384 \"$h/.config/somewhere/routes\"; fi\nexit 0\n", shellQuote(routesMarker))
	return script.String()
}

// writeRoutesScript replaces the neutral routes file atomically with its stdin.
const writeRoutesScript = `set -eu
h=~
d="$h/.config/somewhere"
mkdir -p "$d"
chmod 700 "$d"
t="$(mktemp "$d/.routes.XXXXXX")"
cat > "$t"
chmod 644 "$t"
mv -f "$t" "$d/routes"
`

// splitRoutesRead parses readRoutesScript's output.
func splitRoutesRead(stdout string) (map[string]bool, string) {
	head, file, _ := strings.Cut(stdout, routesMarker+"\n")
	selected := map[string]bool{}
	for _, line := range strings.Split(head, "\n") {
		if service, ok := strings.CutPrefix(strings.TrimSpace(line), "selected "); ok {
			selected[service] = true
		}
	}
	return selected, file
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'" }
