package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/spf13/cobra"
)

func (v *vpnOptions) rulesCommand(options *globalOptions) *cobra.Command {
	var refresh bool
	command := &cobra.Command{Use: "rules [add|remove RULE | exclude|unexclude NAME]", Short: "List or change hostname rules that send names through the work VPN", Long: `A rule such as corp.example.com covers that name and every subdomain. An exception
(exclude) keeps a name and its subdomains direct, resolved publicly. The work VPN
server name is always kept direct when a rule covers it.

Without arguments it reads swd's rules View; --refresh asks swd to read now. A change
is a vpn.rule.change.v1 Operation in swd.`, Args: func(_ *cobra.Command, args []string) error {
		if len(args) == 0 || (len(args) == 2 && slices.Contains([]string{"add", "remove", "exclude", "unexclude"}, args[0])) {
			return nil
		}
		return errors.New("use no arguments to list, add|remove RULE, or exclude|unexclude NAME")
	}, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			view, rules, err := v.rulesView(cmd, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, vpnRulesToContract(rules))
			}
			if err := printRules(cmd.OutOrStdout(), rules); err != nil {
				return err
			}
			return printCoverage(cmd.OutOrStdout(), view.Coverage)
		}
		rules, summary, err := v.changeRule(cmd, args[0], args[1])
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, rules)
		}
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), summary); err != nil {
			return err
		}
		if err := printRules(cmd.OutOrStdout(), vpnRulesFromContract(rules)); err != nil {
			return err
		}
		if rules.NextStep != nil {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), *rules.NextStep)
		}
		return err
	}}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to read the gateway's rules now and wait for that read")
	command.AddCommand(v.rulesSyncCommand(options))
	return command
}

func (v *vpnOptions) rulesView(cmd *cobra.Command, refresh bool) (observedView, vpnRules, error) {
	if err := v.validatePlacement(); err != nil {
		return observedView{}, vpnRules{}, err
	}
	view, err := observe(cmd, v.daemon, viewRules, refresh)
	if err != nil {
		return view, vpnRules{}, err
	}
	rows, err := values[contract.HostnameRuleRow](view)
	if err != nil {
		return view, vpnRules{}, err
	}
	if len(rows) == 0 {
		message := "swd has not read the gateway's rules yet"
		for _, c := range view.Coverage {
			if c.Detail != nil && *c.Detail != "" {
				message = fmt.Sprintf("swd could not read the gateway's rules: %s", *c.Detail)
			}
		}
		return view, vpnRules{}, clierror.New("SW_VPN_RULES_UNREAD", message).
			WithHint("Check the gateway with sw vpn status, then run sw vpn rules --refresh.")
	}
	return view, vpnRulesFromRows(rows), nil
}

func printRules(w io.Writer, rules vpnRules) error {
	_, err := fmt.Fprintf(w, "hostname rules (DNS %s, addresses %s): %s\ndirect exceptions (via %s): %s\nDNS only: %s\nIP routes: %s\n", rules.DNSAddress, rules.SyntheticPrefix, list(rules.ProxyDomains), rules.DirectDNSServer, list(rules.DirectDomains), list(rules.DNSDomains), list(rules.Routes))
	return err
}

const defaultRulesFile = "vpn-rules.yaml"

func (v *vpnOptions) rulesSyncCommand(options *globalOptions) *cobra.Command {
	var file string
	var dryRun bool
	command := &cobra.Command{Use: "sync", Short: "Make the gateway's rules match the checked-in rules file", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		set, err := loadVPNRuleSet(file)
		if err != nil {
			return err
		}
		desired := set.desired()
		_, result, err := v.rulesView(cmd, !dryRun)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		changes := syncOrder(diffVPNRules(result, desired))
		w := cmd.OutOrStdout()
		applied := 0
		if !dryRun {
			for _, change := range changes {
				rules, _, err := v.changeRule(cmd, change.Action, change.Name)
				if err != nil {
					if !structured(options.format) {
						for _, done := range changes[:applied] {
							_, _ = fmt.Fprintf(w, "did %s %s\n", done.Action, done.Name)
						}
					}
					return printRefusal(cmd, options.format, err)
				}
				result = vpnRulesFromContract(rules)
				applied++
			}
		}
		missing := missingSplitDNS(cmd.Context(), desired.ProxyDomains, result.DNSAddress)
		report := struct {
			Changes         []vpnRuleChange `json:"changes"`
			Applied         bool            `json:"applied"`
			MissingSplitDNS []string        `json:"missing_split_dns"`
		}{Changes: changes, Applied: applied > 0, MissingSplitDNS: missing}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, report)
		}
		if len(changes) == 0 {
			_, _ = fmt.Fprintln(w, "Gateway rules already match", file)
		}
		for _, change := range changes {
			verb := "would"
			if report.Applied {
				verb = "did"
			}
			_, _ = fmt.Fprintf(w, "%s %s %s\n", verb, change.Action, change.Name)
		}
		for _, name := range missing {
			_, _ = fmt.Fprintf(w, "missing Tailscale split DNS: add %s as a restricted nameserver for %s\n", name, result.DNSAddress)
		}
		return nil
	}}
	command.Flags().StringVar(&file, "file", defaultRulesFile, "Rules file to apply")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Show the changes without applying them")
	return command
}

func syncOrder(changes []vpnRuleChange) []vpnRuleChange {
	removal := func(c vpnRuleChange) bool { return c.Action == "remove" || c.Action == "unexclude" }
	out := slices.Clone(changes)
	slices.SortStableFunc(out, func(a, b vpnRuleChange) int {
		switch {
		case removal(a) == removal(b):
			return 0
		case removal(a):
			return -1
		}
		return 1
	})
	return out
}

func (v *vpnOptions) changeRule(cmd *cobra.Command, action, name string) (contract.HostnameRules, string, error) {
	if err := v.validatePlacement(); err != nil {
		return contract.HostnameRules{}, "", err
	}
	access, err := v.daemon.open(cmd)
	if err != nil {
		return contract.HostnameRules{}, "", err
	}
	key, err := newIntentKey()
	if err != nil {
		return contract.HostnameRules{}, "", err
	}
	arguments := map[string]any{"action": action, "name": normalDNSName(name)}
	op, _, authority, err := access.submitRoot(cmd.Context(), capabilityRuleChange, key, false, arguments)
	if err != nil {
		return contract.HostnameRules{}, "", refusedAt(err)
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		return nil, clierror.New("SW_VPN_RULE_INTERACTION", capabilityRuleChange+" asked for "+interaction.Purpose)
	})
	if err != nil {
		return contract.HostnameRules{}, "", err
	}
	var rules contract.HostnameRules
	if err := settledResult(settled, &rules); err != nil {
		return contract.HostnameRules{}, "", err
	}
	summary, _ := (*settled.Result)["summary"].(string)
	return rules, summary, nil
}

func missingSplitDNS(ctx context.Context, rules []string, gateway string) []string {
	result, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"dns", "status", "--json"}})
	if err != nil || gateway == "" {
		return []string{"(could not read this computer's Tailscale DNS)"}
	}
	type resolver struct {
		Addr string `json:"Addr"`
	}
	var status struct {
		SplitDNSRoutes map[string][]resolver `json:"SplitDNSRoutes"`
	}
	if json.Unmarshal(result.Stdout, &status) != nil {
		return []string{"(could not read this computer's Tailscale DNS)"}
	}
	var missing []string
	for _, rule := range rules {
		routed := false
		for suffix, resolvers := range status.SplitDNSRoutes {
			suffix = strings.TrimSuffix(suffix, ".")
			if (rule == suffix || strings.HasSuffix(rule, "."+suffix)) && slices.ContainsFunc(resolvers, func(r resolver) bool { return r.Addr == gateway }) {
				routed = true
			}
		}
		if !routed {
			missing = append(missing, rule)
		}
	}
	return missing
}

func list(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

func (v *vpnOptions) upgradeCommand(options *globalOptions) *cobra.Command {
	var binary, manifestPath, signaturePath string
	var rollback, dryRun bool
	command := &cobra.Command{Use: "upgrade", Short: "Replace or roll back the cloud gateway's daemon through swd, keeping the work VPN up", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		var absBinary string
		if binary != "" {
			var err error
			absBinary, err = filepath.Abs(binary)
			if err != nil {
				return err
			}
		}
		var result contract.UpgradeResult
		var err error
		if dryRun {
			result, err = v.upgradeCheck(cmd, absBinary, manifestPath, signaturePath)
		} else {
			result, err = v.upgradeThroughDaemon(cmd, gatewayUpgradeArgs{
				binary:        absBinary,
				manifestPath:  manifestPath,
				signaturePath: signaturePath,
				rollback:      rollback,
			})
		}
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Reason)
		return err
	}}
	command.Flags().StringVar(&binary, "daemon-binary", "", "Linux amd64 sw-vpnd binary built by make vpn-build")
	command.Flags().StringVar(&manifestPath, "manifest", "", "Signed release-manifest.json describing the gateway release")
	command.Flags().StringVar(&signaturePath, "signature", "", "OpenSSH release-manifest.sig (sw-release) for --manifest")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Report whether the binary is newer than the daemon swd last read, replacing nothing")
	command.Flags().BoolVar(&rollback, "rollback", false, "Restore the daemon kept by the previous upgrade through swd")
	command.MarkFlagsOneRequired("daemon-binary", "manifest", "rollback")
	command.MarkFlagsMutuallyExclusive("daemon-binary", "rollback")
	command.MarkFlagsMutuallyExclusive("manifest", "rollback")
	command.MarkFlagsMutuallyExclusive("signature", "rollback")
	command.MarkFlagsMutuallyExclusive("dry-run", "rollback")
	command.MarkFlagsRequiredTogether("manifest", "signature")
	return command
}

type gatewayUpgradeArgs struct {
	binary        string
	manifestPath  string
	signaturePath string
	rollback      bool
}

func (v *vpnOptions) upgradeThroughDaemon(cmd *cobra.Command, req gatewayUpgradeArgs) (contract.UpgradeResult, error) {
	arguments := map[string]any{}
	if req.rollback {
		arguments["rollback"] = true
	} else {
		if req.binary != "" {
			arguments["binary"] = req.binary
		}
		if req.manifestPath != "" {
			manifestRaw, err := os.ReadFile(filepath.Clean(req.manifestPath))
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return contract.UpgradeResult{}, clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("missing release manifest %s", req.manifestPath)).WithCause(err)
				}
				return contract.UpgradeResult{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read release manifest %s", req.manifestPath)).WithCause(err)
			}
			sigRaw, err := os.ReadFile(filepath.Clean(req.signaturePath))
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return contract.UpgradeResult{}, clierror.New("SW_UPDATE_SIGNATURE_MISSING", fmt.Sprintf("missing release signature %s", req.signaturePath)).WithCause(err)
				}
				return contract.UpgradeResult{}, clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("cannot read release signature %s", req.signaturePath)).WithCause(err)
			}
			arguments["manifest_json"] = string(manifestRaw)
			arguments["manifest_sig"] = string(sigRaw)
		}
	}
	access, err := v.daemon.open(cmd)
	if err != nil {
		return contract.UpgradeResult{}, err
	}
	key, err := newIntentKey()
	if err != nil {
		return contract.UpgradeResult{}, err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capabilityGatewayUpgrade, key, false, arguments)
	if err != nil {
		return contract.UpgradeResult{}, refusedAt(err)
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		return nil, clierror.New("SW_VPN_UPGRADE_INTERACTION", capabilityGatewayUpgrade+" asked for "+interaction.Purpose)
	})
	if err != nil {
		return contract.UpgradeResult{}, err
	}
	var result contract.UpgradeResult
	return result, settledResult(settled, &result)
}

func (v *vpnOptions) upgradeCheck(cmd *cobra.Command, binary, manifestPath, signaturePath string) (contract.UpgradeResult, error) {
	result := contract.UpgradeResult{ContractVersion: contract.ContractVersionV9}
	if manifestPath != "" {
		manifestRaw, err := os.ReadFile(filepath.Clean(manifestPath))
		if err != nil {
			return result, clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("cannot read release manifest %s", manifestPath)).WithCause(err)
		}
		sigRaw, err := os.ReadFile(filepath.Clean(signaturePath))
		if err != nil {
			return result, clierror.New("SW_UPDATE_SIGNATURE_MISSING", fmt.Sprintf("cannot read release signature %s", signaturePath)).WithCause(err)
		}
		home, _ := os.UserHomeDir()
		verified, err := updater.VerifySignedManifest(manifestRaw, sigRaw, updater.VerifyManifestOptions{HomeDir: home})
		if err != nil {
			return result, err
		}
		if binary == "" {
			result.Reason = fmt.Sprintf("Signed gateway release %s verified (%s).", verified.Manifest.Version, verified.Digest)
			return result, nil
		}
	}
	if err := checkVPNDaemonBinary(binary); err != nil {
		return result, err
	}
	offered, err := version.FileBuild(binary)
	if err != nil {
		return result, fmt.Errorf("cannot tell whether %s is newer: %w", binary, err)
	}
	result.Offered = buildToContract(offered)
	rows, err := v.vpnView(cmd, false)
	if err != nil {
		return result, err
	}
	var running *version.Build
	if row, ok := rows[contract.VPNRowKindGateway]; ok && row.Gateway != nil && row.Gateway.Health != nil && row.Gateway.Health.Daemon != nil {
		build := buildFromContract(*row.Gateway.Health.Daemon)
		running = &build
		result.Running = row.Gateway.Health.Daemon
	}
	newer := offered.NewerThan(running)
	result.Newer = &newer
	result.Reason = "The running gateway daemon is the same build or newer, so it would be kept."
	if newer {
		result.Reason = "A newer gateway daemon is available."
	}
	return result, nil
}

func (v *vpnOptions) clientCommand(options *globalOptions) *cobra.Command {
	command := &cobra.Command{Use: "client", Short: "Check or configure this computer's use of hostname rules", Args: cobra.NoArgs}
	var host string
	check := &cobra.Command{Use: "check", Short: "Show whether this computer reaches a hostname through the gateway", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		report, err := v.checkHostname(cmd, host)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, report)
		}
		verdict := string(report.Verdict)
		if report.Reason != nil {
			verdict += ": " + *report.Reason
		}
		gateway := ""
		if report.Gateway != nil {
			gateway = *report.Gateway
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "host: %s\nverdict: %s\ngateway: %s\naddresses: %s\nroute interface: %s\nresolver guard: %s\nhttps: %s\n", report.Host, verdict, gateway, list(report.Addresses), report.RouteInterface, report.ResolverGuard, report.HTTPS)
		return err
	}}
	check.Flags().StringVar(&host, "host", "", "Hostname covered by a hostname rule, for example a QA tenant name")
	_ = check.MarkFlagRequired("host")
	var suffixes []string
	var remove bool
	guard := &cobra.Command{Use: "guard", Short: "Install macOS resolver files so rule names fail instead of resolving publicly when Tailscale is off", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		req := map[string]any{}
		if len(suffixes) > 0 {
			req["suffixes"] = suffixes
		}
		if remove {
			req["remove"] = true
		}
		if v.target != "" && v.target != defaultGatewayTarget {
			req["target"] = v.target
		}
		if v.nativeSettings != "" {
			req["native_settings"] = v.nativeSettings
		}
		if v.options != nil && v.options.configPath != "" {
			req["config_path"] = v.options.configPath
		}
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnClientGuardV1, req)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}
	guard.Flags().StringSliceVar(&suffixes, "suffix", nil, "Suffixes to guard (default: the gateway's hostname rules)")
	guard.Flags().BoolVar(&remove, "remove", false, "Remove Somewhere's resolver files instead")
	command.AddCommand(check, guard)
	return command
}

const hostnameCheckLimit = 45 * time.Second

func (v *vpnOptions) checkHostname(cmd *cobra.Command, host string) (contract.HostnameCheck, error) {
	host = normalDNSName(host)
	if !validDNSSuffix(host) {
		return contract.HostnameCheck{}, clierror.New("SW_VPN_CHECK_HOST", host+" is not a DNS name").
			WithHint("Name a host such as demo.app.staging-ns24.corp.example.com.")
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), hostnameCheckLimit)
	defer cancel()
	return v.clientCheck(ctx, host, v.observedRules(cmd)), nil
}

func (v *vpnOptions) observedRules(cmd *cobra.Command) *vpnRules {
	access, err := v.daemon.open(cmd)
	if err != nil {
		return nil
	}
	view, err := readPages(cmd.Context(), access.client, viewRules, nil)
	if err != nil || len(view.Rows) == 0 {
		return nil
	}
	documents := make([]json.RawMessage, 0, len(view.Rows))
	for _, raw := range view.Rows {
		var latest struct {
			Current json.RawMessage `json:"current"`
		}
		if json.Unmarshal(raw, &latest) == nil && latest.Current != nil {
			documents = append(documents, latest.Current)
		}
	}
	rules := vpnRulesFromRowDocuments(documents)
	return &rules
}

func (v *vpnOptions) gatewayAddress(ctx context.Context) (netip.Addr, error) {
	result, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"ip", "-4", v.target}})
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot find the gateway's Tailscale address; check that Tailscale is running: %w", err)
	}
	return netip.ParseAddr(strings.TrimSpace(string(result.Stdout)))
}

func (v *vpnOptions) clientCheck(ctx context.Context, host string, rules *vpnRules) contract.HostnameCheck {
	report := contract.HostnameCheck{
		ContractVersion: contract.ContractVersionV9,
		Host:            normalDNSName(host),
		Addresses:       []string{},
		ResolverGuard:   "not-applicable",
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var gateway netip.Addr
	if rules != nil {
		gateway, _ = netip.ParseAddr(rules.DNSAddress)
	}
	if !gateway.IsValid() {
		gateway, _ = v.gatewayAddress(ctx)
	}
	if gateway.IsValid() {
		gw := gateway.String()
		report.Gateway = &gw
	}
	if runtime.GOOS == "darwin" {
		report.ResolverGuard = guardState(report.Host, gateway)
	}
	facts := vpnPathFacts{Synthetic: netip.MustParsePrefix(defaultSyntheticPrefix)}
	if rules != nil {
		if p, err := netip.ParsePrefix(rules.SyntheticPrefix); err == nil {
			facts.Synthetic = p
		}
		for _, route := range rules.Routes {
			if p, err := netip.ParsePrefix(route); err == nil {
				facts.WorkRoutes = append(facts.WorkRoutes, p)
			}
		}
	}
	facts.Off = switchedOff()
	facts.Addresses, facts.LookupErr = net.DefaultResolver.LookupNetIP(ctx, "ip", report.Host)
	for _, addr := range facts.Addresses {
		report.Addresses = append(report.Addresses, addr.Unmap().String())
	}
	if len(facts.Addresses) > 0 {
		report.RouteInterface = routeInterface(ctx, facts.Addresses[0].Unmap())
		facts.Route = report.RouteInterface
	}
	verdict, reason := vpnPathVerdict(facts)
	report.Verdict = verdict
	if reason != "" {
		r := reason
		report.Reason = &r
	}
	if facts.LookupErr != nil {
		report.HTTPS = "not attempted"
		return report
	}
	report.HTTPS = httpsProbe(ctx, report.Host)
	return report
}

func routeInterface(ctx context.Context, addr netip.Addr) string {
	command := runner.Command{Name: "route", Args: []string{"-n", "get", addr.String()}}
	if runtime.GOOS == "linux" {
		command = runner.Command{Name: "ip", Args: []string{"route", "get", addr.String()}}
	}
	result, err := runner.ExecRunner{}.Run(ctx, command)
	if err != nil {
		return "unknown"
	}
	fields := strings.Fields(string(result.Stdout))
	for i, field := range fields {
		if (field == "interface:" || field == "dev") && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return "unknown"
}

func guardState(host string, gateway netip.Addr) string {
	entries, err := os.ReadDir("/etc/resolver")
	if err != nil {
		return "missing"
	}
	for _, entry := range entries {
		name := entry.Name()
		if host != name && !strings.HasSuffix(host, "."+name) {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/etc/resolver", name))
		if err != nil {
			return "unreadable"
		}
		if gateway.IsValid() && strings.Contains(string(data), "nameserver "+gateway.String()) {
			return "present (" + name + ")"
		}
		return "different (" + name + ")"
	}
	return "missing"
}

func httpsProbe(ctx context.Context, host string) string {
	var remote string
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
		if err == nil {
			remote = conn.RemoteAddr().String()
		}
		return conn, err
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		return "failed: " + err.Error()
	}
	response, err := (&http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(request)
	if err != nil {
		return "failed: " + err.Error()
	}
	_ = response.Body.Close()
	return fmt.Sprintf("HTTP %d from %s, certificate verified", response.StatusCode, remote)
}
