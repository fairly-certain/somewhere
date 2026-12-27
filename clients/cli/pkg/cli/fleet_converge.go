package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	viewUpdates   = "updates"
	viewDecisions = "decisions"
)

type fleetProviderRow struct {
	Instance     string   `json:"instance"`
	Kind         string   `json:"kind"`
	Capabilities []string `json:"capabilities"`
	Isolation    string   `json:"isolation"`
	Constraints  *struct {
		Isolation string `json:"isolation"`
	} `json:"constraints,omitempty"`
}

func isNonVMKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "docker", "podman", "hostdir", "container", "process", "lxc", "runc":
		return true
	default:
		return false
	}
}

func isManagedVMKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "firecracker", "fc", "apple", "vz", "qemu", "kvm", "vm", "microvm":
		return true
	default:
		return false
	}
}

func matchFleetProviderRow(instance, prefix string, providers []fleetProviderRow) (fleetProviderRow, bool) {
	if instance != "" {
		for _, p := range providers {
			if p.Instance == instance {
				return p, true
			}
		}
	}
	if prefix != "" {
		for _, p := range providers {
			if p.Instance == prefix || strings.EqualFold(p.Kind, prefix) {
				return p, true
			}
		}
	}
	return fleetProviderRow{}, false
}

func readRequiredView(ctx context.Context, client daemonClient, name string) (viewRead, error) {
	read, err := client.view(ctx, name)
	if err != nil {
		return viewRead{}, refusedAt(err)
	}
	return read, nil
}

func discoverEligibleSandboxes(ctx context.Context, client daemonClient, requireMachines bool) ([]string, error) {
	var (
		machinesRead viewRead
		err          error
	)
	if requireMachines {
		machinesRead, err = readRequiredView(ctx, client, viewMachines)
	} else {
		machinesRead, err = readOptionalView(ctx, client, viewMachines)
	}
	if err != nil {
		return nil, err
	}
	if len(machinesRead.Rows) == 0 {
		return nil, nil
	}
	providersRead, err := readOptionalView(ctx, client, viewProviders)
	if err != nil {
		return nil, err
	}
	localDaemonID, _ := client.authority(ctx)
	localDaemonID = strings.TrimSpace(localDaemonID)
	if localDaemonID == "" {
		if peersRead, pErr := readOptionalView(ctx, client, viewPeers); pErr == nil {
			for _, raw := range peersRead.Rows {
				var p struct {
					Self   bool   `json:"self"`
					Daemon string `json:"daemon"`
					Peer   struct {
						Self   bool   `json:"self"`
						Daemon string `json:"daemon"`
					} `json:"peer"`
				}
				if json.Unmarshal(unwrapViewRow(raw), &p) == nil {
					if p.Self && strings.TrimSpace(p.Daemon) != "" {
						localDaemonID = strings.TrimSpace(p.Daemon)
						break
					}
					if p.Peer.Self && strings.TrimSpace(p.Peer.Daemon) != "" {
						localDaemonID = strings.TrimSpace(p.Peer.Daemon)
						break
					}
				}
			}
		}
	}
	var providers []fleetProviderRow
	for _, raw := range providersRead.Rows {
		var p fleetProviderRow
		if json.Unmarshal(unwrapViewRow(raw), &p) == nil && (p.Instance != "" || p.Kind != "") {
			providers = append(providers, p)
		}
	}
	type sandboxKey struct {
		owner   string
		inst    string
		machine string
	}
	seen := make(map[sandboxKey]bool)
	var entries []sandboxKey
	for _, raw := range machinesRead.Rows {
		var env struct {
			Owner string `json:"owner"`
		}
		_ = json.Unmarshal(raw, &env)
		var row struct {
			Owner                string  `json:"owner"`
			Machine              string  `json:"machine"`
			ProviderInstance     string  `json:"provider_instance"`
			Provider             string  `json:"provider"`
			Isolation            string  `json:"isolation"`
			Observed             string  `json:"observed"`
			State                string  `json:"state"`
			GuestdVersion        *string `json:"guestd_version"`
			GuestControlProtocol *int64  `json:"guest_control_protocol"`
			Resource             struct {
				State string `json:"state"`
			} `json:"resource"`
			Fleet struct {
				Provider string `json:"provider"`
			} `json:"fleet"`
		}
		if json.Unmarshal(unwrapViewRow(raw), &row) != nil || strings.TrimSpace(row.Machine) == "" {
			continue
		}
		machine := strings.TrimSpace(row.Machine)
		prefix, _, _ := strings.Cut(machine, "/")
		inst := strings.TrimSpace(cmpOr(row.ProviderInstance, row.Fleet.Provider))
		owner := strings.TrimSpace(cmpOr(row.Owner, env.Owner))
		power := strings.ToLower(strings.TrimSpace(cmpOr(row.Observed, cmpOr(row.State, row.Resource.State))))
		isPeer := owner != "" && (localDaemonID == "" || !strings.EqualFold(owner, localDaemonID))
		isSleeping := slices.Contains([]string{"stopped", "sleeping", "suspended", "hibernated", "paused"}, power)
		// Match daemon auto-discovery: never submit already-running (or non-sleeping) peer VMs
		// as explicit Wave 3 targets, which would refuse and halt before sleeping sweeps run.
		if isPeer && !isSleeping {
			continue
		}
		provName := cmpOr(row.Provider, row.Fleet.Provider)
		rowIso := strings.ToLower(strings.TrimSpace(row.Isolation))
		if rowIso == "container" || rowIso == "process" || isNonVMKind(prefix) || isNonVMKind(provName) {
			continue
		}
		var eligible bool
		if p, ok := matchFleetProviderRow(inst, prefix, providers); ok {
			pIso := strings.ToLower(strings.TrimSpace(p.Isolation))
			if pIso == "" && p.Constraints != nil {
				pIso = strings.ToLower(strings.TrimSpace(p.Constraints.Isolation))
			}
			if isNonVMKind(p.Kind) || pIso == "container" || pIso == "process" {
				continue
			}
			eligible = slices.Contains(p.Capabilities, capability.GuestUpgradeV1) ||
				pIso == "vm" || pIso == "microvm" || isManagedVMKind(p.Kind)
		} else {
			eligible = isManagedVMKind(prefix) || isManagedVMKind(provName) ||
				rowIso == "vm" || rowIso == "microvm" ||
				row.GuestdVersion != nil || row.GuestControlProtocol != nil
		}
		if !eligible {
			continue
		}
		key := sandboxKey{owner: owner, inst: inst, machine: machine}
		if !seen[key] {
			seen[key] = true
			entries = append(entries, key)
		}
	}
	nameCounts := make(map[string]int, len(entries))
	for _, e := range entries {
		nameCounts[strings.ToLower(e.machine)]++
	}
	outSet := make(map[string]bool, len(entries))
	var out []string
	for _, e := range entries {
		name := e.machine
		if nameCounts[strings.ToLower(e.machine)] > 1 && e.inst != "" {
			name = e.inst + "::" + e.machine
		}
		if !outSet[name] {
			outSet[name] = true
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

type fleetQuarantineRow struct {
	Key            string  `json:"key"`
	Kind           string  `json:"kind"`
	Version        string  `json:"version"`
	ManifestDigest *string `json:"manifest_digest,omitempty"`
	Quarantined    bool    `json:"quarantined"`
	Reason         string  `json:"reason"`
	UpdatedAt      string  `json:"updated_at"`
}

type fleetSnoozeRow struct {
	Key       string  `json:"key"`
	Kind      string  `json:"kind"`
	Operation string  `json:"operation"`
	Until     string  `json:"until"`
	SnoozedAt string  `json:"snoozed_at"`
	SnoozedBy *string `json:"snoozed_by,omitempty"`
	Reason    string  `json:"reason"`
}

type fleetClientRow struct {
	Key          string  `json:"key"`
	Kind         string  `json:"kind"`
	ClientID     string  `json:"client_id"`
	ClientKind   string  `json:"client_kind"`
	Version      string  `json:"version"`
	Platform     string  `json:"platform"`
	UpdateDriver string  `json:"update_driver"`
	Compatible   bool    `json:"compatible"`
	ReloadReq    bool    `json:"reload_requested"`
	TargetVer    *string `json:"reload_target_version,omitempty"`
}

type fleetSandboxNode struct {
	Owner                string  `json:"owner,omitempty"`
	Host                 string  `json:"host"`
	Machine              string  `json:"machine"`
	Name                 string  `json:"name"`
	Provider             string  `json:"provider"`
	State                string  `json:"state"`
	GuestdVersion        *string `json:"guestd_version,omitempty"`
	GuestUpdateAvailable *bool   `json:"guest_update_available,omitempty"`
}

type fleetConvergenceTree struct {
	Cursor               string               `json:"cursor,omitempty"`
	Peers                []contract.Peer      `json:"peers"`
	Sandboxes            []fleetSandboxNode   `json:"sandboxes"`
	Clients              []fleetClientRow     `json:"clients"`
	Quarantines          []fleetQuarantineRow `json:"quarantines"`
	Snoozes              []fleetSnoozeRow     `json:"snoozes"`
	Decisions            []decisionRow        `json:"decisions"`
	SnoozedDecisionCount int                  `json:"snoozed_decision_count"`
}

func resolveFleetIntentKey(key string) (string, bool, error) {
	explicit := key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return "", false, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	if !explicit {
		generated, err := newIntentKey()
		if err != nil {
			return "", false, err
		}
		return generated, false, nil
	}
	return key, true, nil
}

func unwrapViewRow(raw json.RawMessage) json.RawMessage {
	var env struct {
		Current json.RawMessage `json:"current"`
	}
	if json.Unmarshal(raw, &env) == nil && len(env.Current) > 0 && string(env.Current) != "null" {
		return env.Current
	}
	return raw
}

func isActiveSnooze(row fleetSnoozeRow, now time.Time) bool {
	until, err := time.Parse(time.RFC3339Nano, row.Until)
	if err != nil {
		return false
	}
	return until.After(now)
}

func readOptionalView(ctx context.Context, client daemonClient, name string) (viewRead, error) {
	read, err := client.view(ctx, name)
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.reason() == "SW_VIEW_UNKNOWN" {
		return viewRead{}, nil
	}
	if err != nil {
		return viewRead{}, refusedAt(err)
	}
	return read, nil
}

func decodeUpdatesConvergence(read viewRead, now time.Time) ([]fleetClientRow, []fleetQuarantineRow, []fleetSnoozeRow) {
	var (
		clients     []fleetClientRow
		quarantines []fleetQuarantineRow
		snoozes     []fleetSnoozeRow
	)
	for _, raw := range read.Rows {
		inner := unwrapViewRow(raw)
		var kindProbe struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(inner, &kindProbe) != nil {
			continue
		}
		switch kindProbe.Kind {
		case "client":
			var row fleetClientRow
			if json.Unmarshal(inner, &row) == nil && row.ClientID != "" {
				clients = append(clients, row)
			}
		case "quarantine":
			var row fleetQuarantineRow
			if json.Unmarshal(inner, &row) == nil && row.Quarantined {
				quarantines = append(quarantines, row)
			}
		case "snooze":
			var row fleetSnoozeRow
			if json.Unmarshal(inner, &row) == nil && row.Operation != "" && isActiveSnooze(row, now) {
				snoozes = append(snoozes, row)
			}
		}
	}
	return clients, quarantines, snoozes
}

func decodeFleetDecisions(decisionsView viewRead, snoozes []fleetSnoozeRow) ([]decisionRow, int) {
	snoozed := make(map[string]bool, len(snoozes))
	for _, s := range snoozes {
		snoozed[s.Operation] = true
	}
	var (
		pending      []decisionRow
		snoozedCount int
	)
	for _, raw := range decisionsView.Rows {
		inner := unwrapViewRow(raw)
		var row decisionRow
		if json.Unmarshal(inner, &row) != nil || row.Operation == "" {
			continue
		}
		if snoozed[row.Operation] {
			snoozedCount++
			continue
		}
		pending = append(pending, row)
	}
	return pending, snoozedCount
}

func readFleetConvergenceTree(ctx context.Context, access daemonAccess, now time.Time) (fleetConvergenceTree, error) {
	peersRead, err := readOptionalView(ctx, access.client, viewPeers)
	if err != nil {
		return fleetConvergenceTree{}, err
	}
	var peers []contract.Peer
	for _, raw := range peersRead.Rows {
		var p contract.Peer
		if json.Unmarshal(unwrapViewRow(raw), &p) == nil && p.Daemon != "" {
			peers = append(peers, p)
		}
	}
	updatesRead, err := readOptionalView(ctx, access.client, viewUpdates)
	if err != nil {
		return fleetConvergenceTree{}, err
	}
	clients, quarantines, snoozes := decodeUpdatesConvergence(updatesRead, now)

	machinesRead, err := readOptionalView(ctx, access.client, viewMachines)
	if err != nil {
		return fleetConvergenceTree{}, err
	}
	var sandboxes []fleetSandboxNode
	for _, raw := range machinesRead.Rows {
		var env struct {
			Owner   string          `json:"owner"`
			Current json.RawMessage `json:"current"`
		}
		if json.Unmarshal(raw, &env) != nil {
			continue
		}
		inner := unwrapViewRow(raw)
		var row struct {
			Host                 string  `json:"host"`
			Machine              string  `json:"machine"`
			Observed             string  `json:"observed"`
			GuestdVersion        *string `json:"guestd_version"`
			GuestUpdateAvailable *bool   `json:"guest_update_available"`
			Fleet                struct {
				Name     string `json:"name"`
				Provider string `json:"provider"`
				State    string `json:"state"`
			} `json:"fleet"`
		}
		if json.Unmarshal(inner, &row) != nil || (row.Machine == "" && row.Fleet.Name == "") {
			continue
		}
		sandboxes = append(sandboxes, fleetSandboxNode{
			Owner:                env.Owner,
			Host:                 row.Host,
			Machine:              row.Machine,
			Name:                 cmpOr(row.Fleet.Name, row.Machine),
			Provider:             row.Fleet.Provider,
			State:                cmpOr(row.Fleet.State, row.Observed),
			GuestdVersion:        row.GuestdVersion,
			GuestUpdateAvailable: row.GuestUpdateAvailable,
		})
	}

	decisionsRead, err := readOptionalView(ctx, access.client, viewDecisions)
	if err != nil {
		return fleetConvergenceTree{}, err
	}
	decisions, snoozedCount := decodeFleetDecisions(decisionsRead, snoozes)

	cursor := cmpOr(updatesRead.Cursor, cmpOr(peersRead.Cursor, cmpOr(machinesRead.Cursor, decisionsRead.Cursor)))
	return fleetConvergenceTree{
		Cursor:               cursor,
		Peers:                nonNilSlice(peers),
		Sandboxes:            nonNilSlice(sandboxes),
		Clients:              nonNilSlice(clients),
		Quarantines:          nonNilSlice(quarantines),
		Snoozes:              nonNilSlice(snoozes),
		Decisions:            nonNilSlice(decisions),
		SnoozedDecisionCount: snoozedCount,
	}, nil
}

func nonNilSlice[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func renderConvergenceTree(out io.Writer, noColor bool, tree fleetConvergenceTree) error {
	_, _ = fmt.Fprintf(out, "Fleet Convergence Tree (cursor: %s)\n", orDash(tree.Cursor))
	if len(tree.Peers) == 0 {
		_, _ = fmt.Fprintln(out, "Peers: none")
	} else {
		_, _ = fmt.Fprintln(out, "\nPeers:")
		w := output.NewHumanTable(out, noColor, "DAEMON", "ROLE", "RELEASE", "CHANNEL", "CONTEXTS", "BUNDLES", "STATE")
		for _, p := range tree.Peers {
			role := "-"
			if p.NodeRole != nil {
				role = string(*p.NodeRole)
			}
			rel := deref(p.Build)
			ch := "-"
			if p.Release != nil {
				rel = p.Release.Version
				if p.Release.Channel != nil {
					ch = *p.Release.Channel
				}
			}
			ctxs := "-"
			if p.Contexts != nil && len(*p.Contexts) > 0 {
				ctxs = strings.Join(*p.Contexts, ",")
			}
			bundles := "-"
			if p.Bundles != nil && len(*p.Bundles) > 0 {
				var names []string
				for _, b := range *p.Bundles {
					names = append(names, b.Name+"@"+b.Version)
				}
				bundles = strings.Join(names, ",")
			}
			state := "ready"
			if p.UpdateStatus != nil {
				state = p.UpdateStatus.State
			} else if p.Quarantined != nil {
				state = "quarantined"
			}
			w.AddRow(cmpOr(deref(p.DisplayName), p.Daemon), role, orDash(rel), ch, ctxs, bundles, state)
		}
		if err := w.Render(); err != nil {
			return err
		}
	}
	if len(tree.Sandboxes) > 0 {
		_, _ = fmt.Fprintln(out, "\nSandboxes:")
		w := output.NewHumanTable(out, noColor, "SANDBOX", "HOST", "PROVIDER", "STATE", "GUESTD", "UPDATE")
		for _, sb := range tree.Sandboxes {
			update := "-"
			if sb.GuestUpdateAvailable != nil {
				if *sb.GuestUpdateAvailable {
					update = "available"
				} else {
					update = "current"
				}
			}
			w.AddRow(sb.Name, orDash(sb.Host), orDash(sb.Provider), orDash(sb.State), orDash(deref(sb.GuestdVersion)), update)
		}
		if err := w.Render(); err != nil {
			return err
		}
	}
	if len(tree.Clients) > 0 {
		_, _ = fmt.Fprintln(out, "\nClients:")
		w := output.NewHumanTable(out, noColor, "CLIENT", "KIND", "VERSION", "PLATFORM", "RELOAD")
		for _, c := range tree.Clients {
			reload := "no"
			if c.ReloadReq {
				reload = "requested"
			}
			w.AddRow(c.ClientID, c.ClientKind, c.Version, c.Platform, reload)
		}
		if err := w.Render(); err != nil {
			return err
		}
	}
	if len(tree.Quarantines) > 0 {
		_, _ = fmt.Fprintln(out, "\nActive Quarantines:")
		for _, q := range tree.Quarantines {
			_, _ = fmt.Fprintf(out, "  - %s: %s\n", q.Version, q.Reason)
		}
	}
	if len(tree.Snoozes) > 0 {
		_, _ = fmt.Fprintln(out, "\nActive Snoozes:")
		for _, s := range tree.Snoozes {
			_, _ = fmt.Fprintf(out, "  - %s until %s (%s)\n", s.Operation, s.Until, s.Reason)
		}
	}
	_, _ = fmt.Fprintf(out, "\nPending Decisions: %d (snoozed: %d)\n", len(tree.Decisions), tree.SnoozedDecisionCount)
	return nil
}

func submitAndFollowFleetIntent(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	capName, key string,
	explicit bool,
	arguments map[string]any,
	label string,
	noWait bool,
) (bool, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return false, err
	}
	ctx := cmd.Context()
	op, accepted, authority, err := access.submitRoot(ctx, capName, key, explicit, arguments)
	if err != nil {
		return false, refusedAt(err)
	}
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	announce := out
	if options.format != output.Table {
		announce = errOut
	}
	verb := "Accepted"
	if !accepted {
		verb = "Following"
	}
	_, _ = fmt.Fprintf(announce, "%s %s: %s (%s, key %s)\n", verb, op.ID, label, capName, key)
	if noWait || terminal(op.State) {
		if structured(options.format) || options.format == output.JSONL {
			return true, encodeOutput(out, jsonForStream(options.format), op)
		}
		return false, nil
	}
	var entry func(string, json.RawMessage) error
	if options.format == output.JSONL {
		entry = func(_ string, data json.RawMessage) error {
			_, err := fmt.Fprintf(out, "%s\n", data)
			return err
		}
	}
	settled, err := access.client.followAnsweringPlan(ctx, op.ID, authority, entry, func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction != nil {
			return errAskPending(waiting, attempt, hintContextFor(cmd, access.client))
		}
		return askInTerminal(cmd, access.client, waiting, attempt)
	})
	if err != nil {
		return false, refusedAt(err)
	}
	printed := structured(options.format)
	if printed {
		if err := encodeOutput(out, options.format, settled); err != nil {
			return false, err
		}
	}
	if settled.State != contract.OperationStateSucceeded {
		return printed, clierror.New("SW_OPERATION_"+strings.ToUpper(string(settled.State)), fmt.Sprintf("%s ended %s", settled.ID, settled.State)).WithOperation(settled.ID)
	}
	if options.format == output.Table {
		_, _ = fmt.Fprintf(out, "%s: %s\n", label, settled.State)
	}
	return printed, nil
}

func newFleetConvergeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		version, channel, manifest, signature, canaryHost, key string
		sandboxes                                              []string
		batchSize, maxConcurrent                               int
		dryRun, allowQuarantined, deferOffline, tree, noWait   bool
		includeSleeping                                        bool
	)
	command := &cobra.Command{
		Use:         "converge",
		Short:       "Converge fleet hosts, gateways, bundles, sandboxes, and clients across 5 waves, or inspect the convergence tree",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if tree {
				access, err := daemon.open(cmd)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				snapshot, err := readFleetConvergenceTree(cmd.Context(), access, time.Now())
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				if structured(options.format) || options.format == output.JSONL {
					return encodeOutput(cmd.OutOrStdout(), jsonForStream(options.format), snapshot)
				}
				return renderConvergenceTree(cmd.OutOrStdout(), options.noColor, snapshot)
			}

			targetVersion := strings.TrimSpace(version)
			if targetVersion == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_CONVERGE_ARGUMENTS", "--version is required unless --tree is set"))
			}
			ch := strings.TrimSpace(channel)
			if ch != "" && !slices.Contains([]string{"stable", "beta", "canary", "local"}, ch) {
				return printRefusal(cmd, options.format, clierror.New("SW_CONVERGE_ARGUMENTS", "--channel must be stable, beta, canary, or local"))
			}
			if cmd.Flags().Changed("batch-size") && (batchSize < 1 || batchSize > 100) {
				return printRefusal(cmd, options.format, clierror.New("SW_CONVERGE_ARGUMENTS", "--batch-size must be between 1 and 100"))
			}
			if cmd.Flags().Changed("max-concurrent") && maxConcurrent < 1 {
				return printRefusal(cmd, options.format, clierror.New("SW_CONVERGE_ARGUMENTS", "--max-concurrent must be >= 1"))
			}
			if cmd.Flags().Changed("signature") && strings.TrimSpace(signature) == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_CONVERGE_ARGUMENTS", "--signature cannot be empty"))
			}
			intentKey, explicit, err := resolveFleetIntentKey(key)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			arguments := map[string]any{"target_version": targetVersion}
			if ch != "" {
				arguments["channel"] = ch
			}
			if m := strings.TrimSpace(manifest); m != "" {
				arguments["manifest_digest"] = m
			}
			if c := strings.TrimSpace(canaryHost); c != "" {
				arguments["canary_host"] = c
			}
			if batchSize > 0 {
				arguments["batch_size"] = batchSize
			}
			if includeSleeping {
				arguments["include_sleeping"] = true
			}
			if cmd.Flags().Changed("max-concurrent") {
				arguments["max_concurrent"] = maxConcurrent
			}
			if deferOffline {
				arguments["defer_offline"] = true
			}
			if allowQuarantined {
				arguments["allow_quarantined"] = true
			}
			if cmd.Flags().Changed("sandboxes") {
				var selected []string
				for _, s := range sandboxes {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						selected = append(selected, trimmed)
					}
				}
				if len(selected) > 0 {
					arguments["sandboxes"] = selected
				}
			} else {
				access, err := daemon.open(cmd)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				discovered, err := discoverEligibleSandboxes(cmd.Context(), access.client, includeSleeping)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				if len(discovered) > 0 {
					arguments["sandboxes"] = discovered
				}
			}
			if dryRun {
				access, err := daemon.open(cmd)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				updatesRead, err := readOptionalView(cmd.Context(), access.client, viewUpdates)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				_, quarantines, _ := decodeUpdatesConvergence(updatesRead, time.Now())
				if !allowQuarantined {
					for _, q := range quarantines {
						if q.Version == targetVersion {
							return printRefusal(cmd, options.format, clierror.New("SW_RELEASE_QUARANTINED", fmt.Sprintf("release %s is quarantined (%s)", targetVersion, q.Reason)))
						}
					}
				}
				plan := map[string]any{
					"dry_run":        true,
					"capability":     capability.FleetConvergeV1,
					"target_version": targetVersion,
					"arguments":      arguments,
				}
				if sig := strings.TrimSpace(signature); sig != "" {
					plan["signature"] = sig
				}
				if structured(options.format) || options.format == output.JSONL {
					return encodeOutput(cmd.OutOrStdout(), jsonForStream(options.format), plan)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Dry-run plan for %s (%s): target %s\n", capability.FleetConvergeV1, intentKey, targetVersion)
				return err
			}

			printed, err := submitAndFollowFleetIntent(cmd, options, daemon, capability.FleetConvergeV1, intentKey, explicit, arguments, "converge "+targetVersion, noWait)
			if err != nil && !printed {
				return printRefusal(cmd, options.format, err)
			}
			return err
		},
	}
	command.Flags().StringVar(&version, "version", "", "Target release version for fleet convergence")
	command.Flags().StringVar(&channel, "channel", "", "Release channel: stable, beta, canary, or local")
	command.Flags().StringVar(&manifest, "manifest", "", "Manifest sha256:<64-hex> digest")
	command.Flags().StringVar(&signature, "signature", "", "Optional release manifest signature verification token")
	command.Flags().StringVar(&canaryHost, "canary-host", "", "Wave 0 canary host name")
	command.Flags().StringSliceVar(&sandboxes, "sandboxes", nil, "Explicit Wave 3 sandbox names (auto-discovered VM sandboxes when omitted)")
	command.Flags().IntVar(&batchSize, "batch-size", 0, "Wave 3 sandbox batch size (1-100)")
	command.Flags().BoolVar(&includeSleeping, "include-sleeping", false, "Wake, upgrade, verify, and re-sleep stopped sandboxes during Wave 3")
	command.Flags().IntVar(&maxConcurrent, "max-concurrent", 1, "Maximum concurrent sleeping sandboxes woken during Wave 3 (>= 1)")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Validate arguments and quarantine state without dispatching convergence")
	command.Flags().BoolVar(&allowQuarantined, "allow-quarantined", false, "Bypass quarantine refusal when explicitly confirmed")
	command.Flags().BoolVar(&deferOffline, "defer-offline", false, "Defer unreachable targets for wake-on-reconnect instead of halting")
	command.Flags().BoolVar(&tree, "tree", false, "Read and render the unified fleet convergence tree")
	command.Flags().StringVar(&key, "key", "", "Intent key; repeat it to retry without submitting twice")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return once the daemon accepts the Intent")
	return command
}

func newFleetQuarantineCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		digest, reason, key string
		lift, noWait        bool
	)
	command := &cobra.Command{
		Use:         "quarantine <version>",
		Short:       "Quarantine or lift quarantine for a release version in the updates View",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			ver := strings.TrimSpace(args[0])
			if ver == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_UPDATES_ARGUMENTS", "release version cannot be empty"))
			}
			why := strings.TrimSpace(reason)
			if why == "" {
				if !lift {
					return printRefusal(cmd, options.format, clierror.New("SW_UPDATES_ARGUMENTS", "--reason is required when quarantining a release"))
				}
				why = "quarantine lifted"
			}
			intentKey, explicit, err := resolveFleetIntentKey(key)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			arguments := map[string]any{
				"version": ver,
				"reason":  why,
				"clear":   lift,
			}
			if d := strings.TrimSpace(digest); d != "" {
				arguments["manifest_digest"] = d
			}
			label := "quarantine " + ver
			if lift {
				label = "lift quarantine " + ver
			}
			printed, err := submitAndFollowFleetIntent(cmd, options, daemon, capability.ReleaseQuarantineV1, intentKey, explicit, arguments, label, noWait)
			if err != nil && !printed {
				return printRefusal(cmd, options.format, err)
			}
			return err
		},
	}
	command.Flags().StringVar(&digest, "digest", "", "Optional sha256:<64-hex> manifest digest")
	command.Flags().StringVar(&reason, "reason", "", "Reason for quarantining or clearing the release")
	command.Flags().BoolVar(&lift, "lift", false, "Lift an active quarantine for this version")
	command.Flags().StringVar(&key, "key", "", "Intent key; repeat it to retry without submitting twice")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return once the daemon accepts the Intent")
	return command
}

func newFleetDecisionsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "decisions",
		Short: "List pending cross-device decisions excluding actively snoozed operations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			ctx := cmd.Context()
			decisionsRead, err := access.client.view(ctx, viewDecisions)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			updatesRead, err := readOptionalView(ctx, access.client, viewUpdates)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			_, _, snoozes := decodeUpdatesConvergence(updatesRead, time.Now())
			pending, snoozedCount := decodeFleetDecisions(decisionsRead, snoozes)
			if structured(options.format) || options.format == output.JSONL {
				return encodeOutput(cmd.OutOrStdout(), jsonForStream(options.format), map[string]any{
					"cursor":                 decisionsRead.Cursor,
					"decisions":              nonNilSlice(pending),
					"snoozes":                nonNilSlice(snoozes),
					"snoozed_decision_count": snoozedCount,
				})
			}
			out := cmd.OutOrStdout()
			if len(pending) == 0 {
				_, err = fmt.Fprintf(out, "No pending cross-device decisions (snoozed: %d).\n", snoozedCount)
				return err
			}
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "OPERATION\tACTION\tANSWER KEY\tREPLIES\tSUMMARY")
			for _, d := range pending {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Operation, d.Action, d.AnswerKey, strings.Join(d.Replies, ","), d.Summary)
			}
			return tw.Flush()
		},
	}
}

func newFleetApproveCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		always, noWait bool
		key            string
	)
	command := &cobra.Command{
		Use:         "approve <operation-id>",
		Short:       "Approve a pending cross-device decision on an Operation",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(args[0])
			if id == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "operation ID cannot be empty"))
			}
			if key != "" && !intentKeyPattern.MatchString(key) {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit"))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			ctx := cmd.Context()
			attempt := key
			row, found, err := access.client.pendingFor(ctx, id)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if attempt == "" {
				if !found {
					return printRefusal(cmd, options.format, clierror.New("SW_DECISION_NONE", id+" waits on no ask in the decisions queue"))
				}
				attempt = row.AnswerKey
			}
			reply := "once"
			if always {
				reply = "always"
			}
			op, err := access.client.operationIntent(ctx, id, capability.KernelOperationAnswerV1, attempt, map[string]any{"reply": reply})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Approved %s (%s) as %s; it is %s\n", id, reply, attempt, op.State)
			if noWait || terminal(op.State) {
				return renderOperation(cmd, options, op)
			}
			authority, err := access.client.authority(ctx)
			if err == nil {
				op, err = followWithApproval(ctx, cmd, access.client, id, authority, streamEntries(cmd, options.format))
			}
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if options.format == output.JSONL {
				return nil
			}
			return renderOperation(cmd, options, op)
		},
	}
	command.Flags().BoolVar(&always, "always", false, "Approve and save the approval pattern")
	command.Flags().StringVar(&key, "key", "", "Answer key / attempt (defaults to the open attempt in the decisions View)")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return once the daemon accepts the answer")
	return command
}

func newFleetSnoozeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		forFlag, reason, key string
		noWait               bool
	)
	command := &cobra.Command{
		Use:         "snooze <operation-id>",
		Short:       "Snooze a pending cross-device decision across the fleet",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			opID := strings.TrimSpace(args[0])
			if !strings.HasPrefix(opID, "op_") {
				return printRefusal(cmd, options.format, clierror.New("SW_UPDATES_ARGUMENTS", fmt.Sprintf("snooze expects an op_... operation ID, got %q", opID)))
			}
			dur, err := time.ParseDuration(strings.TrimSpace(forFlag))
			if err != nil || dur < time.Second || dur > 7*24*time.Hour {
				return printRefusal(cmd, options.format, clierror.New("SW_SNOOZE_DURATION_INVALID", "--for must be a duration between 1s and 168h (e.g. 1h, 30m)"))
			}
			intentKey, explicit, err := resolveFleetIntentKey(key)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			arguments := map[string]any{
				"operation":        opID,
				"duration_seconds": int(dur / time.Second),
			}
			if why := strings.TrimSpace(reason); why != "" {
				arguments["reason"] = why
			}
			printed, err := submitAndFollowFleetIntent(cmd, options, daemon, capability.UpdatesDecisionSnoozeV1, intentKey, explicit, arguments, "snooze "+opID, noWait)
			if err != nil && !printed {
				return printRefusal(cmd, options.format, err)
			}
			return err
		},
	}
	command.Flags().StringVar(&forFlag, "for", "1h", "Snooze duration (e.g. 30m, 1h, 24h)")
	command.Flags().StringVar(&reason, "reason", "", "Optional reason for snoozing the decision")
	command.Flags().StringVar(&key, "key", "", "Intent key; repeat it to retry without submitting twice")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return once the daemon accepts the Intent")
	return command
}
