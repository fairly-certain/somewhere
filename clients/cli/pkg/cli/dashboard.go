package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/spf13/cobra"
)

// DashboardListener lets tests replace the network listener.
type DashboardListener func(network, address string) (net.Listener, error)

// TailnetOptions configure a tailnet listener injected by callers or tests.
type TailnetOptions struct {
	StateDir string
	Hostname string
	UserLog  io.Writer
	Timeout  time.Duration
}

// TailnetListenResult is a tailnet listener plus the URL that reaches it.
type TailnetListenResult struct {
	net.Listener
	URL   string
	HTTPS bool
	Node  string
}

// TailnetListener lets callers or tests inject a tailnet listener without
// linking tsnet into the thin CLI binary.
type TailnetListener func(ctx context.Context, options TailnetOptions) (*TailnetListenResult, error)

// dashboardDeps are the host integrations the dashboard command reaches for.
type dashboardDeps struct {
	listen  DashboardListener
	open    BrowserOpener
	tailnet TailnetListener
}

// dashboardStart is what the command reports once it is listening.
type dashboardStart struct {
	URL        string `json:"url" yaml:"url"`
	Listen     string `json:"listen" yaml:"listen"`
	Refresh    string `json:"refresh" yaml:"refresh"`
	TailnetURL string `json:"tailnet_url,omitempty" yaml:"tailnet_url,omitempty"`
	Opened     bool   `json:"browser_opened" yaml:"browser_opened"`
	Demo       bool   `json:"demo,omitempty" yaml:"demo,omitempty"`
}

func newDashboardCommand(options *globalOptions, factory FleetFactory, daemon daemonPaths, info version.Info, deps dashboardDeps) *cobra.Command {
	var listenFlag, refreshFlag, tailnetHostname string
	var local, once, useTailnet, demo bool
	var openBrowser, noOpen bool
	command := &cobra.Command{
		Use:   "dashboard",
		Short: "Serve a web page of every machine across the fleet, with wake and sleep actions",
		Long: `Serves the fleet as HTML at / (auto-refreshing), an HTML fragment at /fragment/fleet, and JSON at /api/fleet, read from swd's machines and hosts Views, with in-guest stack health for running machines and wake and sleep buttons that send swd the same Intents as sw fleet wake and sleep. Snapshots are cached for the refresh interval, so many viewers cost one read of the daemon's Views per interval.

The default browser opens when one is available (dashboard.open, --open/--no-open). Bind to loopback (the default) and reach it from other devices with --tailnet, which joins your Tailscale network with tsnet as dashboard.tailnet_hostname; set TS_AUTHKEY to skip the interactive login on first use.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			address := listenFlag
			if address == "" {
				address = options.config.Dashboard.Listen
			}
			if address == "" {
				address = dashboard.DefaultListen
			}
			listenHost, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return clierror.New("SW_DASHBOARD_LISTEN_INVALID", "--listen must be host:port such as 127.0.0.1:7070")
			}
			// An explicit --refresh wins without reading the configured value, so a
			// bad dashboard.refresh can be worked around from the command line.
			var refresh time.Duration
			var err error
			if refreshFlag != "" {
				if refresh, err = time.ParseDuration(refreshFlag); err != nil || refresh <= 0 {
					return clierror.New("SW_DASHBOARD_REFRESH_INVALID", "--refresh must be a positive duration such as 10s")
				}
			} else if refresh, err = options.config.Dashboard.RefreshDuration(); err != nil {
				return err
			}
			if openBrowser && noOpen {
				return clierror.New("SW_DASHBOARD_OPEN_CONFLICT", "--open and --no-open are mutually exclusive")
			}
			if demo && local {
				return clierror.New("SW_DASHBOARD_DEMO_CONFLICT", "--demo and --local are mutually exclusive")
			}
			shouldOpen := options.config.Dashboard.Open
			if openBrowser {
				shouldOpen = true
			}
			if noOpen || once {
				shouldOpen = false
			}
			joinTailnet := useTailnet || options.config.Dashboard.Tailnet
			if tailnetHostname == "" {
				tailnetHostname = options.config.Dashboard.TailnetHostname
			}

			var allowedHosts []string
			if listenHost != "" && listenHost != "0.0.0.0" && listenHost != "::" {
				allowedHosts = append(allowedHosts, listenHost)
			}
			if joinTailnet && tailnetHostname != "" {
				allowedHosts = append(allowedHosts, tailnetHostname)
			}

			var serverOpts dashboard.Options
			if demo {
				serverOpts = dashboard.Options{
					Context:      cmd.Context(),
					Fleet:        dashboard.NewDemoSnapshotter(info.Version, time.Now),
					Refresh:      refresh,
					Version:      info.Version,
					AllowedHosts: allowedHosts,
					Demo:         true,
				}
			} else {
				// The page reads the fleet from the daemon's catalogue Views (dashboardFleet),
				// wakes/sleeps/kills through swd (dashboardActions), and serves the
				// workbench directly over swd (daemonWorkbench). When a test injects a
				// FleetFactory, its Actor handles kill actions.
				var killActor dashboard.Actor
				if factory != nil {
					service, err := factory(options.config)
					if err != nil {
						return err
					}
					killActor = service
				}
				localName := localHostName(options.config)
				explicitCtx := hasExplicitContextFlag(cmd, daemon)
				resolvedCtx := daemon.resolveContextAtDir(cmd, commandWorkingDir(cmd))
				actions := dashboardActions{daemon: daemon, report: cmd.ErrOrStderr(), localName: localName, defaultContext: resolvedCtx, kill: killActor}
				reads := dashboardFleet{daemon: daemon, report: cmd.ErrOrStderr(), localName: localName, version: info.Version, localOnly: local, allContexts: !explicitCtx, contextName: resolvedCtx, now: time.Now}
				workbench := daemonWorkbench{daemon: daemon, report: cmd.ErrOrStderr(), localName: localName, options: options}
				serverOpts = dashboard.Options{Context: cmd.Context(), Fleet: reads, Actions: actions, Refresh: refresh, Version: info.Version, Workbench: workbench, AllowedHosts: allowedHosts}
			}
			server, err := dashboard.New(serverOpts)
			if err != nil {
				return clierror.New("SW_DASHBOARD_INTERNAL", "cannot build the dashboard").WithCause(err)
			}
			listener, err := deps.listen("tcp", address)
			if err != nil {
				return clierror.New("SW_DASHBOARD_LISTEN_FAILED", fmt.Sprintf("cannot listen on %s", address)).WithCause(err).
					WithHint("Pick another --listen address or stop the process using the port")
			}
			start := dashboardStart{URL: "http://" + listener.Addr().String() + "/", Listen: listener.Addr().String(), Refresh: server.Refresh().String(), Demo: demo}
			listeners := []net.Listener{listener}
			if joinTailnet && !once {
				if deps.tailnet == nil {
					_ = listener.Close()
					return clierror.New("SW_DASHBOARD_TAILNET_UNAVAILABLE", "tailnet listener is not built into the thin CLI").
						WithHint("Bind locally with --listen 127.0.0.1:7070 and expose it with `tailscale serve`.")
				}
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: joining the tailnet as %s (first use prints a login URL; set TS_AUTHKEY to skip it)\n", tailnetHostname)
				tailnetListener, err := deps.tailnet(cmd.Context(), TailnetOptions{Hostname: tailnetHostname, UserLog: cmd.ErrOrStderr()})
				if err != nil {
					_ = listener.Close()
					return clierror.New("SW_DASHBOARD_TAILNET_FAILED", "cannot listen on the tailnet").WithCause(err).
						WithHint("Log in with the printed URL, or export TS_AUTHKEY from the Tailscale admin console")
				}
				if tailnetListener.Node != "" {
					server.AllowHosts(tailnetListener.Node)
				}
				if parsed, parseErr := url.Parse(tailnetListener.URL); parseErr == nil && parsed.Hostname() != "" {
					server.AllowHosts(parsed.Hostname())
				}
				start.TailnetURL = tailnetListener.URL
				listeners = append(listeners, tailnetListener)
			}
			if shouldOpen && deps.open != nil {
				opened, openErr := deps.open(cmd.Context(), start.URL)
				start.Opened = opened && openErr == nil
				if openErr != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: could not open a browser: %v\n", openErr)
				}
			}
			if err := renderDashboardStart(cmd.OutOrStdout(), options.format, start, listener.Addr()); err != nil {
				closeAll(listeners)
				return err
			}
			if once {
				closeAll(listeners)
				return nil
			}
			return serveAll(cmd.Context(), server, listeners)
		},
	}
	command.Flags().StringVar(&listenFlag, "listen", "", "host:port to bind (default: dashboard.listen, 127.0.0.1:7070)")
	command.Flags().StringVar(&refreshFlag, "refresh", "", "Browser poll interval and snapshot cache TTL (default: dashboard.refresh, 10s)")
	command.Flags().BoolVar(&local, "local", false, "Show only this host")
	command.Flags().BoolVar(&once, "check", false, "Bind, print the URL, and exit without serving")
	command.Flags().BoolVar(&openBrowser, "open", false, "Open the default browser (default: dashboard.open)")
	command.Flags().BoolVar(&noOpen, "no-open", false, "Do not open a browser")
	command.Flags().BoolVar(&useTailnet, "tailnet", false, "Also listen on the Tailscale network with tsnet (default: dashboard.tailnet)")
	command.Flags().StringVar(&tailnetHostname, "tailnet-hostname", "", "MagicDNS name on the tailnet (default: dashboard.tailnet_hostname)")
	command.Flags().BoolVar(&demo, "demo", false, "Serve deterministic fictional fleet data without connecting to swd (read-only)")
	return command
}
