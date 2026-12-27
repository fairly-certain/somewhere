package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

type statusVersionsReport struct {
	Host            string                        `json:"host" yaml:"host"`
	DaemonReachable bool                          `json:"daemon_reachable" yaml:"daemon_reachable"`
	DaemonNote      string                        `json:"daemon_note,omitempty" yaml:"daemon_note,omitempty"`
	Components      []updater.ComponentVersionRow `json:"components" yaml:"components"`
}

func runStatusVersions(cmd *cobra.Command, options *globalOptions, daemon daemonPaths) error {
	hostName := localHostName(options.config)
	home := updateHomeDir()

	report := statusVersionsReport{
		Host: hostName,
	}

	var (
		localDaemonID      string
		runningDaemonBuild string
		peerNames          map[string]string
		updatesView        viewRead
		hasUpdatesView     bool
	)

	access, openErr := daemon.open(cmd)
	if openErr != nil {
		report.DaemonNote = "swd offline (showing local components only)"
	} else {
		if running, runErr := (daemonSetup{}).runningWithClient(cmd.Context(), access.client); runErr == nil && running != nil {
			localDaemonID = strings.TrimSpace(running.Daemon)
			runningDaemonBuild = strings.TrimSpace(running.Build)
		}
		uv, viewErr := access.client.view(cmd.Context(), viewUpdates)
		if viewErr != nil {
			if isViewUnknownErr(viewErr) {
				report.DaemonReachable = true
			} else {
				report.DaemonNote = "swd offline (showing local components only)"
			}
		} else {
			report.DaemonReachable = true
			updatesView = uv
			hasUpdatesView = true
			if peersView, peersErr := readOptionalView(cmd.Context(), access.client, viewPeers); peersErr == nil {
				peerNames = buildPeerDisplayNames(peersView)
			}
		}
	}

	localRows, err := updater.ScanLocalVersions(updater.ScanVersionsOptions{
		HomeDir:            home,
		PathEnv:            os.Getenv("PATH"),
		HostName:           hostName,
		RunningDaemonBuild: runningDaemonBuild,
	})
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	report.Components = localRows
	if hasUpdatesView {
		report.Components = mergeStatusVersionRowsWithPeers(hostName, localDaemonID, peerNames, localRows, updatesView)
	}

	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, report)
	}
	return renderStatusVersions(cmd, options, report)
}

func buildPeerDisplayNames(peersView viewRead) map[string]string {
	names := make(map[string]string)
	for _, raw := range peersView.Rows {
		var p contract.Peer
		if json.Unmarshal(unwrapViewRow(raw), &p) != nil || p.Daemon == "" {
			continue
		}
		label := ""
		if p.DisplayName != nil {
			label = strings.TrimSpace(*p.DisplayName)
		}
		if label == "" && p.Address != nil {
			label = strings.TrimSpace(*p.Address)
		}
		if label == "" {
			label = strings.TrimSpace(p.Daemon)
		}
		names[p.Daemon] = label
	}
	return names
}

type viewDevOverride struct {
	Active        bool
	Version       string
	Commit        string
	Dirty         bool
	ReturnChannel string
	Age           string
}

func decodeDevOverrideField(raw json.RawMessage) viewDevOverride {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return viewDevOverride{}
	}
	var asBool bool
	if json.Unmarshal(raw, &asBool) == nil {
		return viewDevOverride{Active: asBool}
	}
	var obj struct {
		Active        bool   `json:"active"`
		Version       string `json:"version"`
		Commit        string `json:"commit"`
		Dirty         bool   `json:"dirty"`
		ReturnChannel string `json:"return_channel"`
		Age           string `json:"age"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return viewDevOverride{
			Active:        obj.Active,
			Version:       strings.TrimSpace(obj.Version),
			Commit:        strings.TrimSpace(obj.Commit),
			Dirty:         obj.Dirty,
			ReturnChannel: strings.TrimSpace(obj.ReturnChannel),
			Age:           strings.TrimSpace(obj.Age),
		}
	}
	return viewDevOverride{}
}

func mergeStatusVersionRowsWithPeers(localHost, localDaemonID string, peerNames map[string]string, localRows []updater.ComponentVersionRow, updatesView viewRead) []updater.ComponentVersionRow {
	out := make([]updater.ComponentVersionRow, 0, len(localRows))
	byKey := make(map[string]int, len(localRows))
	for _, r := range localRows {
		if r.Host == "" {
			r.Host = localHost
		}
		key := versionRowKey("local", r.Component)
		mergeComponentRow(byKey, &out, key, r)
	}

	resolveOwner := func(outerOwner, outerOrigin, outerSource, innerOwner string) string {
		if v := strings.TrimSpace(outerOwner); v != "" {
			return v
		}
		if v := strings.TrimSpace(outerOrigin); v != "" {
			return v
		}
		if v := strings.TrimSpace(outerSource); v != "" {
			if prefix, _, ok := strings.Cut(v, "/"); ok && strings.TrimSpace(prefix) != "" {
				return strings.TrimSpace(prefix)
			}
		}
		return strings.TrimSpace(innerOwner)
	}

	type decodedUpdateRow struct {
		env struct {
			Key     string          `json:"key"`
			Owner   string          `json:"owner"`
			Origin  string          `json:"origin"`
			Source  string          `json:"source"`
			Current json.RawMessage `json:"current"`
		}
		probe struct {
			Kind           string          `json:"kind"`
			Key            string          `json:"key"`
			Host           string          `json:"host"`
			Owner          string          `json:"owner"`
			Node           string          `json:"node"`
			Component      string          `json:"component"`
			Version        string          `json:"version"`
			CurrentVersion string          `json:"current_version"`
			Commit         string          `json:"commit"`
			Channel        string          `json:"channel"`
			State          string          `json:"state"`
			DevOverride    json.RawMessage `json:"dev_override"`
			ReturnChannel  string          `json:"return_channel"`
			ClientID       string          `json:"client_id"`
			ClientKind     string          `json:"client_kind"`
			Platform       string          `json:"platform"`
			ReloadReq      bool            `json:"reload_requested"`
			InstalledPath  string          `json:"installed_path"`
			BinarySHA256   string          `json:"binary_sha256"`
			RunningSHA256  string          `json:"running_sha256"`
			ShadowPath     string          `json:"shadow_path"`
			ServiceUnit    string          `json:"service_unit"`
			InstalledAt    string          `json:"installed_at"`
			Age            string          `json:"age"`
			Detail         string          `json:"detail"`
		}
		owner string
	}

	decoded := make([]decodedUpdateRow, 0, len(updatesView.Rows))
	peerBaseLabels := make(map[string]string, len(peerNames))
	for id, name := range peerNames {
		if trimmedID := strings.TrimSpace(id); trimmedID != "" && (localDaemonID == "" || trimmedID != localDaemonID) {
			peerBaseLabels[trimmedID] = cmpOr(strings.TrimSpace(name), trimmedID)
		}
	}

	resolveHostID := func(explicitHost, explicitNode, owner string) (hostID, baseLabel string, isLocal bool) {
		if h := cmpOr(strings.TrimSpace(explicitHost), strings.TrimSpace(explicitNode)); h != "" {
			if h == "local" || (localHost != "" && h == localHost) || (localDaemonID != "" && h == localDaemonID) {
				return "local", localHost, true
			}
			if name := strings.TrimSpace(peerNames[h]); name != "" {
				return h, name, false
			}
			return h, h, false
		}
		if owner != "" && owner != "local" && (localDaemonID == "" || owner != localDaemonID) {
			if name := strings.TrimSpace(peerNames[owner]); name != "" {
				return owner, name, false
			}
			return owner, owner, false
		}
		return "local", localHost, true
	}

	for _, raw := range updatesView.Rows {
		var d decodedUpdateRow
		inner := raw
		if json.Unmarshal(raw, &d.env) == nil && len(d.env.Current) > 0 && string(d.env.Current) != "null" {
			inner = d.env.Current
		}
		if json.Unmarshal(inner, &d.probe) != nil {
			continue
		}
		d.owner = resolveOwner(d.env.Owner, d.env.Origin, d.env.Source, d.probe.Owner)
		hostID, baseLabel, isLocal := resolveHostID(d.probe.Host, d.probe.Node, d.owner)
		if !isLocal {
			peerBaseLabels[hostID] = baseLabel
		}
		decoded = append(decoded, d)
	}

	peerDisplayLabels := disambiguatePeerLabels(peerBaseLabels, localHost)
	formatHost := func(hostID, baseLabel string, isLocal bool) string {
		if isLocal {
			return localHost
		}
		if label := peerDisplayLabels[hostID]; label != "" {
			return label
		}
		return baseLabel
	}

	for _, d := range decoded {
		dev := decodeDevOverrideField(d.probe.DevOverride)
		switch d.probe.Kind {
		case "client":
			hostID, baseLabel, isLocal := resolveHostID(d.probe.Host, d.probe.Node, d.owner)
			comp := cmpOr(strings.TrimSpace(d.probe.ClientKind), strings.TrimSpace(d.probe.ClientID))
			if comp == "" {
				continue
			}
			state := updater.VersionStateOK
			detail := ""
			if d.probe.ReloadReq {
				state = updater.VersionStateRestartPending
				detail = "reload requested"
			}
			mergeComponentRow(byKey, &out, versionRowKey(hostID, comp), updater.ComponentVersionRow{
				Host:      formatHost(hostID, baseLabel, isLocal),
				Component: comp,
				Kind:      "client",
				Version:   d.probe.Version,
				State:     state,
				Detail:    detail,
			})
		case "component":
			hostID, baseLabel, isLocal := resolveHostID(d.probe.Host, d.probe.Node, d.owner)
			comp := strings.TrimSpace(d.probe.Component)
			if comp == "" {
				continue
			}
			state := cmpOr(strings.TrimSpace(d.probe.State), updater.VersionStateOK)
			if dev.Active && state == updater.VersionStateOK {
				state = updater.VersionStateDevOverride
			}
			mergeComponentRow(byKey, &out, versionRowKey(hostID, comp), updater.ComponentVersionRow{
				Host:          formatHost(hostID, baseLabel, isLocal),
				Component:     comp,
				Kind:          "component",
				Version:       cmpOr(d.probe.Version, d.probe.CurrentVersion),
				Commit:        cmpOr(d.probe.Commit, dev.Commit),
				Channel:       d.probe.Channel,
				State:         state,
				DevOverride:   dev.Active,
				InstalledPath: d.probe.InstalledPath,
				BinarySHA256:  d.probe.BinarySHA256,
				RunningSHA256: d.probe.RunningSHA256,
				ShadowPath:    d.probe.ShadowPath,
				ServiceUnit:   d.probe.ServiceUnit,
				InstalledAt:   d.probe.InstalledAt,
				Age:           cmpOr(d.probe.Age, dev.Age),
				ReturnChannel: cmpOr(d.probe.ReturnChannel, dev.ReturnChannel),
				Detail:        d.probe.Detail,
			})
		case "release":
			hostID, baseLabel, isLocal := resolveHostID(d.probe.Host, d.probe.Node, d.owner)
			if isLocal {
				candidateKey := cmpOr(strings.TrimSpace(d.probe.Key), strings.TrimSpace(d.env.Key))
				if candidateKey == "" || candidateKey == "host" || candidateKey == "local" || candidateKey == localHost {
					continue
				}
				hostID = candidateKey
				baseLabel = candidateKey
				isLocal = false
			}
			if hostID == "" || hostID == "local" {
				continue
			}
			host := formatHost(hostID, baseLabel, isLocal)
			if host == "" {
				continue
			}
			state := updater.VersionStateOK
			switch d.probe.State {
			case updater.VersionStateError, updater.VersionStateRestartPending, updater.VersionStatePathShadow:
				state = d.probe.State
			case updater.VersionStateDevOverride:
				state = updater.VersionStateDevOverride
			default:
				if dev.Active {
					state = updater.VersionStateDevOverride
				}
			}
			mergeComponentRow(byKey, &out, versionRowKey(hostID, "somewhere"), updater.ComponentVersionRow{
				Host:          host,
				Component:     "somewhere",
				Kind:          "peer",
				Version:       cmpOr(d.probe.CurrentVersion, cmpOr(d.probe.Version, dev.Version)),
				Commit:        cmpOr(d.probe.Commit, dev.Commit),
				Channel:       d.probe.Channel,
				State:         state,
				DevOverride:   dev.Active || state == updater.VersionStateDevOverride,
				Age:           cmpOr(d.probe.Age, dev.Age),
				ReturnChannel: cmpOr(dev.ReturnChannel, d.probe.ReturnChannel),
				Detail:        d.probe.Detail,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Component != out[j].Component {
			return out[i].Component < out[j].Component
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func mergeComponentRow(byKey map[string]int, out *[]updater.ComponentVersionRow, key string, incoming updater.ComponentVersionRow) {
	idx, exists := byKey[key]
	if !exists {
		byKey[key] = len(*out)
		*out = append(*out, incoming)
		return
	}
	dst := &(*out)[idx]
	inRank := updater.VersionStateRank(incoming.State)
	dstRank := updater.VersionStateRank(dst.State)
	if inRank > dstRank {
		dst.State = incoming.State
		if incoming.Detail != "" {
			dst.Detail = incoming.Detail
		}
		if incoming.ShadowPath != "" {
			dst.ShadowPath = incoming.ShadowPath
		}
		if incoming.RunningSHA256 != "" {
			dst.RunningSHA256 = incoming.RunningSHA256
		}
	} else {
		dst.Detail = cmpOr(dst.Detail, incoming.Detail)
		dst.ShadowPath = cmpOr(dst.ShadowPath, incoming.ShadowPath)
		dst.RunningSHA256 = cmpOr(dst.RunningSHA256, incoming.RunningSHA256)
	}
	dst.Host = cmpOr(dst.Host, incoming.Host)
	if dst.Kind == "" || (dst.Kind == "peer" && incoming.Kind == "component") {
		dst.Kind = incoming.Kind
	}
	dst.Version = cmpOr(dst.Version, incoming.Version)
	dst.Commit = cmpOr(dst.Commit, incoming.Commit)
	dst.Channel = cmpOr(dst.Channel, incoming.Channel)
	dst.DevOverride = dst.DevOverride || incoming.DevOverride
	dst.InstalledPath = cmpOr(dst.InstalledPath, incoming.InstalledPath)
	dst.BinarySHA256 = cmpOr(dst.BinarySHA256, incoming.BinarySHA256)
	dst.ServiceUnit = cmpOr(dst.ServiceUnit, incoming.ServiceUnit)
	dst.InstalledAt = cmpOr(dst.InstalledAt, incoming.InstalledAt)
	dst.Age = cmpOr(dst.Age, incoming.Age)
	dst.ReturnChannel = cmpOr(dst.ReturnChannel, incoming.ReturnChannel)
}

func disambiguatePeerLabels(base map[string]string, localHost string) map[string]string {
	groups := make(map[string][]string, len(base))
	for id, label := range base {
		groups[label] = append(groups[label], id)
	}
	out := make(map[string]string, len(base))
	for label, ids := range groups {
		if len(ids) == 1 && label != localHost {
			out[ids[0]] = label
			continue
		}
		shortSeen := make(map[string]struct{}, len(ids))
		shortCollision := false
		shorts := make(map[string]string, len(ids))
		for _, id := range ids {
			short := id
			if len(short) > 12 {
				short = short[:12]
			}
			if _, dup := shortSeen[short]; dup {
				shortCollision = true
			}
			shortSeen[short] = struct{}{}
			shorts[id] = short
		}
		for _, id := range ids {
			suffix := shorts[id]
			if shortCollision {
				suffix = id
			}
			out[id] = fmt.Sprintf("%s (%s)", label, suffix)
		}
	}
	return out
}

func versionRowKey(hostID, component string) string {
	return strings.TrimSpace(hostID) + "\x00" + strings.TrimSpace(component)
}

func renderStatusVersions(cmd *cobra.Command, options *globalOptions, report statusVersionsReport) error {
	out := cmd.OutOrStdout()
	noColor := options != nil && options.noColor
	if len(report.Components) == 0 {
		_, _ = fmt.Fprintln(out, "No component versions found.")
	} else {
		table := output.NewHumanTable(out, noColor, "HOST", "COMPONENT", "VERSION", "COMMIT", "CHANNEL", "STATE", "DETAIL")
		for _, r := range report.Components {
			commit := shortCommit(strings.TrimSpace(r.Commit))
			detail := formatVersionDetail(r)
			table.AddRow(
				orDash(cmpOr(r.Host, report.Host)),
				r.Component,
				orDash(r.Version),
				orDash(commit),
				orDash(r.Channel),
				r.State,
				orDash(detail),
			)
		}
		if err := table.Render(); err != nil {
			return err
		}
	}
	if report.DaemonNote != "" {
		_, _ = fmt.Fprintf(out, "note: %s\n", report.DaemonNote)
	}
	return nil
}

func formatVersionDetail(r updater.ComponentVersionRow) string {
	switch {
	case r.State == updater.VersionStateError:
		return r.Detail
	case r.State == updater.VersionStateRestartPending:
		detail := r.Detail
		if detail == "" {
			detail = "running binary differs from installed"
		}
		if r.ShadowPath != "" {
			return detail + "; shadowed by " + r.ShadowPath
		}
		return detail
	case r.ShadowPath != "":
		return "shadowed by " + r.ShadowPath
	case r.DevOverride || r.State == updater.VersionStateDevOverride:
		var parts []string
		if r.ReturnChannel != "" {
			parts = append(parts, "return: "+r.ReturnChannel)
		}
		if r.Age != "" {
			parts = append(parts, "age: "+r.Age)
		}
		if len(parts) > 0 {
			return "dev override (" + strings.Join(parts, ", ") + ")"
		}
		return "dev override"
	default:
		return r.Detail
	}
}
