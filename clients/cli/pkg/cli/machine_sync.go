package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// resolveDaemonCompanion locates the Linux guest companion binary for `machine sync-cli`;
// tests may replace it to avoid requiring a versioned installation on disk.
var resolveDaemonCompanion = resolveGuestCompanion

func newMachineSyncCLI(options *globalOptions, daemon daemonPaths) *cobra.Command {
	all := false
	dryRun := false
	from := ""
	command := &cobra.Command{
		Use: "sync-cli [name]", Short: "Copy and verify the active Linux Somewhere companion through swd", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			syncOptions := cliSyncOptions{DryRun: dryRun, From: from}
			return syncOneOrAll(all, args,
				func(name string) (cliSyncResult, error) {
					return daemonSyncCLIOne(cmd.Context(), access, localHost, home, name, syncOptions)
				},
				func() ([]cliSyncResult, error) {
					return daemonSyncCLIAll(cmd.Context(), access, localHost, home, syncOptions)
				},
				func(results []cliSyncResult) error { return renderSyncResults(cmd, options.format, results) })
		},
	}
	command.Flags().BoolVar(&all, "all", false, "Synchronize base first, then every workspace machine")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Resolve and validate synchronization without copying or activating binaries")
	command.Flags().StringVar(&from, "from", "", "Install this Linux Somewhere build instead of the host's companion, to try it in one disposable machine (not base)")
	return command
}

func guestPlatformFromRow(row viewMachine) guestPlatform {
	osName, arch, ok := strings.Cut(row.Platform, "-")
	if !ok || osName == "" {
		osName = "linux"
	}
	if arch == "" {
		arch = runtime.GOARCH
	}
	return guestPlatform{OS: osName, Arch: arch}
}

func daemonSyncCLIAll(ctx context.Context, access daemonAccess, localHost, home string, opts cliSyncOptions) ([]cliSyncResult, error) {
	if opts.From != "" {
		return nil, clierror.New("SW_MACHINE_SYNC_FROM_BULK", "--from installs an unreleased build in one named machine, not every machine")
	}
	view, err := access.machines(ctx)
	if err != nil {
		return nil, err
	}
	var baseRow *viewMachine
	var tickets []viewMachine
	for i := range view.rows {
		row := view.rows[i]
		if replicated(row.Source) {
			continue
		}
		if row.Fleet.Name == "base" && baseRow == nil {
			r := row
			baseRow = &r
			continue
		}
		tickets = append(tickets, row)
	}
	if baseRow == nil {
		return nil, clierror.New("SW_MACHINE_BASE_REQUIRED", "base must exist before bulk Somewhere synchronization")
	}
	if _, _, err := resolveDaemonCompanion(home, guestPlatformFromRow(*baseRow), cliSyncOptions{}); err != nil {
		return nil, err
	}
	baseRes := cliSyncResult{
		Machine: baseRow.Fleet.Name, DryRun: opts.DryRun,
		Skipped: "base is a seed snapshot; rebuild it with sw machine refresh base",
		Outcome: syncOutcomeSkipped,
	}
	var baseErr error
	if baseRow.Observed != "snapshot" {
		baseRes, baseErr = daemonSyncCLIRow(ctx, access, localHost, home, *baseRow, opts)
	}
	baseRes.BaseFirst = true
	results := []cliSyncResult{baseRes}
	if baseErr != nil {
		for _, item := range tickets {
			results = append(results, cliSyncResult{
				Machine: item.Fleet.Name, DryRun: opts.DryRun,
				Outcome: syncOutcomeNotAttempted, Error: "base synchronization failed first",
			})
		}
		return results, clierror.New("SW_MACHINE_BASE_SYNC_FAILED", "base synchronization failed; ticket machines were not changed").WithCause(baseErr)
	}
	var failures []error
	for _, row := range tickets {
		if row.Observed != "running" {
			results = append(results, cliSyncResult{
				Machine: row.Fleet.Name, DryRun: opts.DryRun,
				Outcome: syncOutcomeSkipped, Skipped: row.Observed + "; sync it after waking",
			})
			continue
		}
		res, syncErr := daemonSyncCLIRow(ctx, access, localHost, home, row, opts)
		results = append(results, res)
		if syncErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", row.Fleet.Name, syncErr))
		}
	}
	if len(failures) > 0 {
		return results, clierror.New("SW_MACHINE_SYNC_PARTIAL", fmt.Sprintf("Somewhere synchronization failed in %d machine(s)", len(failures))).WithCause(errors.Join(failures...))
	}
	return results, nil
}

func daemonSyncCLIOne(ctx context.Context, access daemonAccess, localHost, home, target string, opts cliSyncOptions) (cliSyncResult, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return cliSyncResult{Machine: target, DryRun: opts.DryRun, Outcome: syncOutcomeFailed, Error: err.Error()}, err
	}
	row, err := view.resolve(target, "", localHost)
	if err != nil {
		return cliSyncResult{Machine: target, DryRun: opts.DryRun, Outcome: syncOutcomeFailed, Error: err.Error()}, err
	}
	return daemonSyncCLIRow(ctx, access, localHost, home, row, opts)
}

func daemonSyncCLIRow(ctx context.Context, access daemonAccess, localHost, home string, row viewMachine, opts cliSyncOptions) (cliSyncResult, error) {
	result := cliSyncResult{
		Machine:         row.Fleet.Name,
		PreviousVersion: row.Fleet.SwVersion,
		Destination:     "/home/dev/.local/bin/somewhere",
		DryRun:          opts.DryRun,
	}
	if opts.From != "" && row.Fleet.Name == "base" {
		err := clierror.New("SW_MACHINE_SYNC_FROM_BASE", "--from is refused for base: every new machine would inherit the unreleased build").
			WithHint("Sync a disposable workspace machine instead")
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	if row.Observed != "running" {
		err := clierror.New("SW_MACHINE_NOT_RUNNING", fmt.Sprintf("machine %q must be running to verify Somewhere", row.Fleet.Name))
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	guest := guestPlatformFromRow(row)
	source, releaseVersion, err := resolveDaemonCompanion(home, guest, opts)
	if err != nil {
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	result.Source, result.Version = source, releaseVersion
	checkScript := `set -e; home="$1"; dest="$2"; for p in "$home/.local" "$home/.local/bin"; do [ -e "$p" ] || break; [ -d "$p" ] && [ ! -L "$p" ] || { echo "unsafe path $p"; exit 3; }; done; [ ! -e "$dest" ] && { echo absent; exit 0; }; [ -f "$dest" ] && [ ! -L "$dest" ] && [ -x "$dest" ] || { echo "unrelated $dest"; exit 4; }; echo exists`
	checkRes, checkErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      []string{"sh", "-c", checkScript, "sw-sync-check", "/home/dev", result.Destination},
		LocalHost: localHost,
	})
	if checkErr != nil || checkRes.Status != 0 {
		err := clierror.New("SW_MACHINE_SYNC_COLLISION", fmt.Sprintf("refusing to install Somewhere in %s: %s", row.Fleet.Name, strings.TrimSpace(checkRes.Stdout))).WithCause(checkErr)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	if opts.DryRun {
		result.Outcome = syncOutcomeSucceeded
		return result, nil
	}
	var nonceBytes [8]byte
	_, _ = rand.Read(nonceBytes[:])
	label := cmpOr(releaseVersion, "from")
	staged := "/home/dev/.local/bin/.somewhere-sync-" + label + "." + hex.EncodeToString(nonceBytes[:])
	if err := pushFileViaDaemonExec(ctx, access, localHost, row.Machine, source, staged, 0o755); err != nil {
		err = clierror.New("SW_MACHINE_SYNC_FAILED", fmt.Sprintf("cannot install Somewhere in %s", row.Fleet.Name)).WithCause(err)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	discard := func() {
		_, _ = runDaemonExec(context.WithoutCancel(ctx), access, daemonExecRequest{
			Machine: row.Machine, Argv: []string{"rm", "-f", "--", staged}, LocalHost: localHost,
		})
	}
	verRes, verErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: row.Machine, Argv: []string{staged, "version", "--output", "json"}, LocalHost: localHost,
	})
	if verErr != nil || verRes.Status != 0 {
		discard()
		err := clierror.New("SW_MACHINE_SYNC_VERIFY_FAILED", fmt.Sprintf("staged Somewhere binary failed verification in %s", row.Fleet.Name)).WithCause(verErr)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	var info struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(verRes.Stdout), &info); err != nil || info.Version == "" {
		discard()
		err := clierror.New("SW_MACHINE_SYNC_VERIFY_FAILED", fmt.Sprintf("staged Somewhere binary returned unreadable version in %s", row.Fleet.Name))
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	if releaseVersion != "" && info.Version != releaseVersion {
		discard()
		err := clierror.New("SW_MACHINE_SYNC_VERIFY_FAILED", fmt.Sprintf("staged Somewhere version %s does not match expected %s", info.Version, releaseVersion))
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	result.Version = info.Version
	mvRes, mvErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: row.Machine, Argv: []string{"mv", "-f", "--", staged, result.Destination}, LocalHost: localHost,
	})
	if mvErr != nil || mvRes.Status != 0 {
		discard()
		err := clierror.New("SW_MACHINE_SYNC_ACTIVATE_FAILED", fmt.Sprintf("cannot activate verified Somewhere in %s: %s", row.Fleet.Name, strings.TrimSpace(mvRes.Stderr))).WithCause(mvErr)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	lnRes, lnErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: row.Machine, Argv: []string{"ln", "-sfn", "somewhere", "/home/dev/.local/bin/sw"}, LocalHost: localHost,
	})
	if lnErr != nil || lnRes.Status != 0 {
		err := clierror.New("SW_MACHINE_SYNC_ACTIVATE_FAILED", fmt.Sprintf("cannot link sw shim in %s: %s", row.Fleet.Name, strings.TrimSpace(lnRes.Stderr))).WithCause(lnErr)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	result.Verified = true
	result.Outcome = syncOutcomeSucceeded
	return result, nil
}

func newMachineSyncDocs(options *globalOptions, daemon daemonPaths) *cobra.Command {
	all := false
	dryRun := false
	command := &cobra.Command{
		Use: "sync-docs [name]", Short: "Refresh the agent brief (AGENTS.md) and agent skills inside machines through swd", Args: cobra.MaximumNArgs(1),
		Long: "Provisioning copies the agent brief once, so a machine keeps the revision it was built with. " +
			"This rewrites it from the embedded provisioning bundle through swd and relinks CLAUDE.md to it with a relative " +
			"target. It then installs the embedded agent skills (~/.agents/skills, linked from ~/.claude/skills and ~/.codex/skills) in the same machine.",
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			return syncOneOrAll(all, args,
				func(name string) (cliDocsSyncResult, error) {
					return daemonSyncDocsOne(cmd.Context(), access, localHost, name, dryRun)
				},
				func() ([]cliDocsSyncResult, error) {
					return daemonSyncDocsAll(cmd.Context(), access, localHost, dryRun)
				},
				func(results []cliDocsSyncResult) error {
					return renderDocsSyncResults(cmd, options.format, results)
				})
		},
	}
	command.Flags().BoolVar(&all, "all", false, "Refresh base first, then every ticket machine")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Report which machines are stale without writing anything")
	return command
}

func daemonSyncDocsAll(ctx context.Context, access daemonAccess, localHost string, dryRun bool) ([]cliDocsSyncResult, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return nil, err
	}
	var baseRow *viewMachine
	var tickets []viewMachine
	for i := range view.rows {
		row := view.rows[i]
		if replicated(row.Source) {
			continue
		}
		if row.Fleet.Name == "base" && baseRow == nil {
			r := row
			baseRow = &r
			continue
		}
		tickets = append(tickets, row)
	}
	var results []cliDocsSyncResult
	var failures []error
	if baseRow != nil {
		baseRes := cliDocsSyncResult{
			Machine: baseRow.Fleet.Name, DryRun: dryRun,
			Skipped: "base is a seed snapshot; rebuild it with sw machine refresh base",
			Outcome: syncOutcomeSkipped,
		}
		var baseErr error
		if baseRow.Observed != "snapshot" {
			baseRes, baseErr = daemonSyncDocsRow(ctx, access, localHost, *baseRow, dryRun)
		}
		baseRes.BaseFirst = true
		results = append(results, baseRes)
		if baseErr != nil {
			for _, item := range tickets {
				results = append(results, cliDocsSyncResult{
					Machine: item.Fleet.Name, DryRun: dryRun,
					Outcome: syncOutcomeNotAttempted, Error: "base documentation synchronization failed first",
				})
			}
			return results, clierror.New("SW_MACHINE_DOCS_FAILED", "base documentation synchronization failed").WithCause(baseErr)
		}
	}
	for _, row := range tickets {
		if row.Observed != "running" {
			results = append(results, cliDocsSyncResult{
				Machine: row.Fleet.Name, DryRun: dryRun,
				Outcome: syncOutcomeSkipped, Skipped: row.Observed + "; refresh it after waking",
			})
			continue
		}
		one, syncErr := daemonSyncDocsRow(ctx, access, localHost, row, dryRun)
		results = append(results, one)
		if syncErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", row.Fleet.Name, syncErr))
		}
	}
	if len(failures) > 0 {
		messages := make([]string, 0, len(failures))
		for _, f := range failures {
			messages = append(messages, f.Error())
		}
		return results, clierror.New("SW_MACHINE_DOCS_FAILED", "documentation synchronization failed for "+strings.Join(messages, "; "))
	}
	return results, nil
}

func daemonSyncDocsOne(ctx context.Context, access daemonAccess, localHost, target string, dryRun bool) (cliDocsSyncResult, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return cliDocsSyncResult{Machine: target, DryRun: dryRun, Outcome: syncOutcomeFailed, Error: err.Error()}, err
	}
	row, err := view.resolve(target, "", localHost)
	if err != nil {
		return cliDocsSyncResult{Machine: target, DryRun: dryRun, Outcome: syncOutcomeFailed, Error: err.Error()}, err
	}
	return daemonSyncDocsRow(ctx, access, localHost, row, dryRun)
}

func daemonSyncDocsRow(ctx context.Context, access daemonAccess, localHost string, row viewMachine, dryRun bool) (cliDocsSyncResult, error) {
	result := cliDocsSyncResult{Machine: row.Fleet.Name, DryRun: dryRun}
	document, err := assets.ProvisionBundle.ReadFile("provision/guest/guest-AGENTS.md")
	if err != nil {
		err = clierror.New("SW_MACHINE_DOCS_MISSING", "the provisioning bundle has no agent brief").WithCause(err)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	result.Bytes = len(document)
	if row.Observed != "running" {
		err = clierror.New("SW_MACHINE_NOT_RUNNING", "machine must be running to install task guides")
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	guidesUpdated, err := daemonSyncGuides(ctx, access, localHost, row, dryRun)
	if err != nil {
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	result.Updated = guidesUpdated
	stackDir := "/home/dev/stack"
	destination := stackDir + "/AGENTS.md"
	alias := stackDir + "/CLAUDE.md"
	result.Destination = destination

	curRes, curErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: row.Machine, Argv: []string{"cat", "--", destination}, LocalHost: localHost,
	})
	if curErr != nil || curRes.Status != 0 || !bytes.Equal(bytes.TrimRight([]byte(curRes.Stdout), "\n"), bytes.TrimRight(document, "\n")) {
		result.Updated = true
	}
	linkRes, linkErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: row.Machine, Argv: []string{"readlink", "--", alias}, LocalHost: localHost,
	})
	result.AliasFixed = linkErr != nil || linkRes.Status != 0 || strings.TrimSpace(linkRes.Stdout) != "AGENTS.md"
	if dryRun {
		result.Skills = "dry-run: installed by guest somewhere when not current"
		result.Outcome = syncOutcomeSucceeded
		return result, nil
	}
	writeScript := `set -e; dest="$1"; alias="$2"; [ ! -L "$dest" ] || { echo "refusing to replace symlink $dest" >&2; exit 3; }; tmp="${dest}.sw-sync.$$"; cat > "$tmp"; mv -f -- "$tmp" "$dest"; ln -sfn "AGENTS.md" "$alias"`
	writeRes, writeErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      []string{"sh", "-c", writeScript, "sw-docs-sync", destination, alias},
		Stdin:     string(document),
		LocalHost: localHost,
	})
	if writeErr != nil || writeRes.Status != 0 {
		err = clierror.New("SW_MACHINE_DOCS_FAILED", fmt.Sprintf("cannot activate the agent brief in %s", row.Fleet.Name)).WithCause(writeErr)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	skillsRes, skillsErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: row.Machine,
		Argv: []string{
			"sh", "-c",
			`if [ -x /home/dev/.local/bin/somewhere ]; then exec /home/dev/.local/bin/somewhere skills install --output quiet; fi; exec somewhere skills install --output quiet`,
		},
		LocalHost: localHost,
	})
	if skillsErr != nil || skillsRes.Status != 0 {
		result.Skills = "skipped: guest somewhere skills install failed (" + strings.TrimSpace(skillsRes.Stdout+skillsRes.Stderr) + ")"
	} else if stale := strings.TrimSpace(skillsRes.Stdout); stale != "" {
		result.Skills = "not current: " + strings.Join(strings.Fields(stale), ", ")
	} else {
		result.Skills = "installed by guest somewhere"
	}
	result.Outcome = syncOutcomeSucceeded
	return result, nil
}

func daemonSyncGuides(ctx context.Context, access daemonAccess, localHost string, row viewMachine, dryRun bool) (bool, error) {
	entries, err := assets.ProvisionBundle.ReadDir("provision/docs/somewhere")
	if err != nil {
		return false, err
	}
	documents := make(map[string]string, len(entries))
	for _, entry := range entries {
		data, readErr := assets.ProvisionBundle.ReadFile("provision/docs/somewhere/" + entry.Name())
		if readErr != nil {
			return false, readErr
		}
		documents[entry.Name()] = string(data)
	}
	payload, err := json.Marshal(documents)
	if err != nil {
		return false, err
	}
	script, err := assets.ProvisionBundle.ReadFile("provision/guest/sync-guides.py")
	if err != nil {
		return false, err
	}
	argv := []string{"python3", "-c", string(script), "/home/dev/stack/docs/somewhere"}
	if dryRun {
		argv = append(argv, "--dry-run")
	}
	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      argv,
		Stdin:     string(payload),
		LocalHost: localHost,
	})
	if err != nil || res.Status != 0 {
		return false, clierror.New("SW_MACHINE_DOCS_FAILED", fmt.Sprintf("cannot install task guides in %s", row.Fleet.Name)).WithCause(err).WithHint(strings.TrimSpace(res.Stderr))
	}
	var state struct {
		Updated bool `json:"updated"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &state); err != nil {
		return false, clierror.New("SW_MACHINE_DOCS_FAILED", "cannot read task guide installation result").WithCause(err)
	}
	return state.Updated, nil
}

func syncOneOrAll[T any](all bool, args []string, one func(string) (T, error), every func() ([]T, error), render func([]T) error) error {
	if all == (len(args) == 1) {
		return clierror.New("SW_MACHINE_SYNC_TARGET_INVALID", "provide exactly one machine name or --all")
	}
	var results []T
	var err error
	if all {
		results, err = every()
	} else {
		var result T
		result, err = one(args[0])
		results = []T{result}
	}
	if renderErr := render(results); renderErr != nil {
		return renderErr
	}
	return err
}

func renderSyncResults(cmd *cobra.Command, format output.Format, results []cliSyncResult) error {
	if structured(format) {
		return output.Encode(cmd.OutOrStdout(), format, results)
	}
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "MACHINE\tOUTCOME\tVERSION\tVERIFIED\tDESTINATION")
	for _, result := range results {
		outcome := result.Outcome
		if result.BaseFirst && result.Base != "" {
			outcome += " (base " + result.Base + ")"
		}
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%t\t%s\n", result.Machine, orDash(outcome), orDash(result.Version), result.Verified, skippedOr(result.Skipped, failedOr(result.Error, result.Destination)))
	}
	return writer.Flush()
}

func renderDocsSyncResults(cmd *cobra.Command, format output.Format, results []cliDocsSyncResult) error {
	if structured(format) {
		return output.Encode(cmd.OutOrStdout(), format, results)
	}
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "MACHINE\tOUTCOME\tUPDATED\tALIAS\tBYTES\tSKILLS\tDESTINATION")
	for _, result := range results {
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%t\t%t\t%d\t%s\t%s\n", result.Machine, orDash(result.Outcome), result.Updated, result.AliasFixed, result.Bytes, orDash(result.Skills), skippedOr(result.Skipped, failedOr(result.Error, result.Destination)))
	}
	return writer.Flush()
}

func failedOr(failure, destination string) string {
	if failure != "" {
		return failure
	}
	return destination
}

func skippedOr(skipped, destination string) string {
	if skipped != "" {
		return "skipped: " + skipped
	}
	return destination
}
