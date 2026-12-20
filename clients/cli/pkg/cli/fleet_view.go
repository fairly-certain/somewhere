package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// forge fleet, forge machine list, forged's GET /v1/machines and the machine names wake and
// sleep take are read from the daemon's machines catalogue View (fixtures decision 12): one
// row per machine of this daemon's provider instance and of every enrolled authority's,
// replicated as origin/instance, one coverage entry per source, and one per replicated
// authority, its daemon ID, saying whether it is heard. The CLI groups the rows by source
// into the fleet's hosts and takes each host's status from its coverage.
//
// The readings picked where the plan is open:
//
//   - A host is named by its rows, else by its hosts View row; a source with neither is
//     this host's name for the daemon's own instance and the owner's short ID for a
//     replicated one. A host is this host when its source is the daemon's own, never by
//     its name.
//   - An authority's own coverage entry is no host: it adds a warning to that authority's
//     hosts while it is not checked and current.
//   - The host header (backend, Forge version, operating system, gateway mode and
//     resources) is the host's row in the daemon's hosts View, the summary its newest
//     checked read retained. A daemon without that View shows the backend as the providers
//     of the host's rows and this forge's version for this host.
//   - Coverage checked is ok, with a warning when its freshness is not current; anything
//     else is an error with the coverage's detail, and the host's last-known rows stay.

// viewMachine is one row of the machines View on the wire, with the catalogue's labels: the
// authority that owns it, its source (the provider instance, origin/instance for another
// authority's), when its owner was last seen and how fresh that is.
type viewMachine struct {
	Owner          string     `json:"-"`
	Source         string     `json:"-"`
	ObservedAt     *time.Time `json:"-"`
	LastSeen       *time.Time `json:"-"`
	OwnerFreshness string     `json:"-"`

	Host     string `json:"host"`
	Machine  string `json:"machine"`
	Context  string `json:"context,omitempty"`
	Resource struct {
		ID         string `json:"id"`
		Generation int64  `json:"generation"`
	} `json:"resource"`
	ProviderInstance     string                 `json:"provider_instance"`
	ExternalID           string                 `json:"external_id"`
	Platform             string                 `json:"platform"`
	Observed             string                 `json:"observed"`
	Address              string                 `json:"address,omitempty"`
	GuestdVersion        string                 `json:"guestd_version,omitempty"`
	GuestUpdateAvailable bool                   `json:"guest_update_available,omitempty"`
	Fleet                dashboard.FleetMachine `json:"fleet"`
}

// machinesView is the machines View read whole: its rows in View order, its coverage by
// source, and each replicated authority's own coverage entry by daemon ID.
type machinesView struct {
	rows        []viewMachine
	coverage    map[string]contract.CoverageEntry
	order       []string
	authorities map[string]contract.CoverageEntry
	// hosts are the hosts View's host rows by source.
	hosts map[string]dashboard.FleetHost
	// summaries are the machine-summary named walk rows keyed by root subject ID.
	summaries map[string]machineSummaryRow
	// peerNames maps enrolled peer daemon IDs to the first label of their display_name.
	peerNames map[string]string
}

// fleetReadOptions configures freshness and context query parameters forwarded to GET /v1/views/machines.
type fleetReadOptions struct {
	MaxAge      *int
	Wait        *int
	AllContexts bool
	skipPeers   bool
}

func (o fleetReadOptions) viewArgs() map[string]string {
	if o.MaxAge == nil && o.Wait == nil && !o.AllContexts {
		return nil
	}
	args := map[string]string{}
	if o.MaxAge != nil {
		args["max_age"] = strconv.Itoa(*o.MaxAge)
	}
	if o.Wait != nil {
		args["wait"] = strconv.Itoa(*o.Wait)
	}
	if o.AllContexts {
		args["all_contexts"] = "1"
	}
	return args
}

func (o fleetReadOptions) needsRefresh() bool {
	return o.MaxAge != nil || o.Wait != nil
}

func (d daemonAccess) machines(ctx context.Context) (machinesView, error) {
	return d.machinesWithOptions(ctx, fleetReadOptions{})
}

func (d daemonAccess) machinesWithOptions(ctx context.Context, opts fleetReadOptions) (machinesView, error) {
	var (
		read           viewRead
		readErr        error
		hosts          *viewRead
		hostsErr       error
		unaccounted    map[string]bool
		unaccountedErr error
		summaries      map[string]machineSummaryRow
		sumErr         error
		names          map[string]string
		wg             sync.WaitGroup
	)
	fetchMachines := func() {
		read, readErr = d.client.viewWithArgs(ctx, "machines", opts.viewArgs())
		if readErr != nil && opts.AllContexts && isRequestContextRefusal(readErr) {
			// Graceful fallback for older swd builds that do not yet support all_contexts=1.
			fallback := opts
			fallback.AllContexts = false
			read, readErr = d.client.viewWithArgs(ctx, "machines", fallback.viewArgs())
		}
	}
	if opts.needsRefresh() {
		fetchMachines()
		if readErr != nil {
			return machinesView{}, refusedAt(readErr)
		}
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fetchMachines()
		}()
	}
	wg.Add(3)
	go func() {
		defer wg.Done()
		hosts, hostsErr = d.hostsView(ctx)
	}()
	go func() {
		defer wg.Done()
		unaccounted, unaccountedErr = d.client.unaccounted(ctx)
	}()
	go func() {
		defer wg.Done()
		summaries, _, sumErr = d.machineSummariesView(ctx, nil)
	}()
	if !opts.skipPeers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			names = peerDisplayNames(ctx, d.client)
		}()
	}
	wg.Wait()
	if readErr != nil {
		return machinesView{}, refusedAt(readErr)
	}
	if hostsErr != nil {
		return machinesView{}, hostsErr
	}
	if unaccountedErr != nil {
		return machinesView{}, refusedAt(unaccountedErr)
	}
	view, err := newMachinesView(read, hosts, unaccounted)
	if err != nil {
		return machinesView{}, err
	}
	if sumErr == nil && len(summaries) > 0 {
		view.summaries = summaries
	}
	if len(names) > 0 {
		view.peerNames = names
	}
	return view, nil
}

// authorityEntry reports whether a coverage source is a replicated authority's own entry,
// its bare daemon ID, rather than a source of machines.
func authorityEntry(source string) bool {
	_, err := kernel.ParseID(kernel.PrefixDaemon, source)
	return err == nil
}

// replicated reports whether a source is another authority's, origin/instance.
func replicated(source string) bool { return strings.Contains(source, "/") }

// newMachinesView reads the machines View and, when the daemon has one, the hosts View. A
// machine the ownership View lists as unaccounted work is marked so.
func newMachinesView(read viewRead, hosts *viewRead, unaccounted map[string]bool) (machinesView, error) {
	out := machinesView{coverage: map[string]contract.CoverageEntry{}, authorities: map[string]contract.CoverageEntry{}, hosts: map[string]dashboard.FleetHost{}}
	if hosts != nil {
		if err := readHosts(*hosts, out.hosts); err != nil {
			return machinesView{}, err
		}
	}
	for _, entry := range read.Coverage {
		if authorityEntry(entry.Source) {
			out.authorities[entry.Source] = entry
			continue
		}
		out.coverage[entry.Source] = entry
		out.order = append(out.order, entry.Source)
	}
	for _, raw := range read.Rows {
		var latest struct {
			Current        json.RawMessage `json:"current"`
			Source         string          `json:"source"`
			Owner          string          `json:"owner"`
			Context        string          `json:"context"`
			ObservedAt     *time.Time      `json:"observed_at"`
			LastSeen       *time.Time      `json:"last_seen"`
			OwnerFreshness string          `json:"owner_freshness"`
		}
		var row viewMachine
		if err := json.Unmarshal(raw, &latest); err != nil {
			return machinesView{}, err
		}
		if err := json.Unmarshal(latest.Current, &row); err != nil {
			return machinesView{}, fmt.Errorf("a machines View row sw cannot read: %w", err)
		}
		row.Owner, row.Source, row.ObservedAt, row.LastSeen, row.OwnerFreshness = latest.Owner, cmpOr(latest.Source, row.ProviderInstance), latest.ObservedAt, latest.LastSeen, latest.OwnerFreshness
		row.Context = cmpOr(strings.TrimSpace(row.Context), strings.TrimSpace(latest.Context))
		row.Fleet.Context = cmpOr(strings.TrimSpace(row.Fleet.Context), row.Context)
		row.Fleet.Unaccounted = unaccounted[row.Machine]
		out.rows = append(out.rows, row)
		if !slices.Contains(out.order, row.Source) {
			out.order = append(out.order, row.Source)
		}
	}
	return out, nil
}

// hostsView reads the hosts View; nil from a daemon whose build has none.
func (d daemonAccess) hostsView(ctx context.Context) (*viewRead, error) {
	read, err := d.client.view(ctx, "hosts")
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.reason() == "SW_VIEW_UNKNOWN" {
		return nil, nil
	}
	if err != nil {
		return nil, refusedAt(err)
	}
	return &read, nil
}

// readHosts reads the hosts View's rows into by, keyed by source.
func readHosts(read viewRead, by map[string]dashboard.FleetHost) error {
	for _, raw := range read.Rows {
		var latest struct {
			Source  string `json:"source"`
			Current struct {
				Instance string              `json:"instance"`
				Host     dashboard.FleetHost `json:"host"`
			} `json:"current"`
		}
		if err := json.Unmarshal(raw, &latest); err != nil {
			return fmt.Errorf("a hosts View row sw cannot read: %w", err)
		}
		by[cmpOr(latest.Source, latest.Current.Instance)] = latest.Current.Host
	}
	return nil
}

// hostOf is the host name of a source.
func (v machinesView) hostOf(instance, localName string) string {
	origin, isPeer := "", false
	if o, _, ok := strings.Cut(instance, "/"); ok {
		origin, isPeer = o, true
	}
	peerName := ""
	if isPeer {
		peerName = v.peerNames[origin]
	}
	isRawDaemonLabel := func(candidate string) bool {
		if candidate == "" {
			return true
		}
		if !isPeer {
			return false
		}
		return candidate == origin || strings.EqualFold(candidate, shortDaemon(origin)) || authorityEntry(candidate)
	}
	for _, row := range v.rows {
		if row.Source == instance && row.Host != "" {
			if peerName != "" && isRawDaemonLabel(row.Host) {
				return peerName
			}
			return row.Host
		}
	}
	if summary, ok := v.hosts[instance]; ok && summary.Name != "" {
		if peerName != "" && isRawDaemonLabel(summary.Name) {
			return peerName
		}
		return summary.Name
	}
	if isPeer {
		if peerName != "" {
			return peerName
		}
		return shortDaemon(origin)
	}
	return localName
}

// shortDaemon is a daemon ID's last six characters, as its tsnet node is named.
func shortDaemon(id string) string {
	if len(id) <= 6 {
		return id
	}
	return strings.ToLower(id[len(id)-6:])
}

// snapshot is the fleet the View shows: this host first, then the other hosts by name.
func (v machinesView) snapshot(localName, forgeVersion string, now time.Time) dashboard.FleetSnapshot {
	snapshot, _ := v.sourcedSnapshot(localName, forgeVersion, now)
	return snapshot
}

// sourcedSnapshot is the snapshot and, for each of its hosts in order, the source it was
// grouped from, so a host is told apart from another source's host of the same name.
func (v machinesView) sourcedSnapshot(localName, forgeVersion string, now time.Time) (dashboard.FleetSnapshot, []string) {
	type sourced struct {
		host   dashboard.FleetHost
		source string
	}
	var hosts []sourced
	for _, instance := range v.order {
		host := dashboard.FleetHost{Source: instance, Name: v.hostOf(instance, localName), Machines: []dashboard.FleetMachine{}}
		host.Local = !replicated(instance)
		var providers []string
		for _, row := range v.rows {
			if row.Source != instance {
				continue
			}
			machine := row.Fleet
			machine.Context = cmpOr(machine.Context, row.Context)
			machine.SwVersion = cmpOr(machine.SwVersion, row.GuestdVersion)
			if row.GuestUpdateAvailable {
				machine.GuestUpdateAvailable = true
			}
			if sum, ok := v.summaryFor(row); ok {
				cols := extractSummaryColumns(sum.Root)
				if cols.Title != "" {
					machine.Title = cols.Title
				}
				if len(cols.TicketKeys) > 0 {
					machine.Ticket = strings.Join(cols.TicketKeys, ", ")
				}
			}
			if !host.Local {
				machine = offHostLinks(machine)
			}
			host.Machines = append(host.Machines, machine)
			if row.Fleet.Provider != "" && !slices.Contains(providers, row.Fleet.Provider) {
				providers = append(providers, row.Fleet.Provider)
			}
		}
		slices.Sort(providers)
		host.Backend = strings.Join(providers, "+")
		if host.Local {
			host.SwVersion = forgeVersion
		}
		if summary, ok := v.hosts[instance]; ok {
			host.Backend, host.SwVersion, host.OS, host.Arch = orElse(summary.Backend, host.Backend), orElse(summary.SwVersion, host.SwVersion), summary.OS, summary.Arch
			host.Gateway, host.Resources, host.Warning = summary.Gateway, summary.Resources, summary.Warning
		}
		entry, covered := v.coverage[instance]
		switch {
		case !covered:
			host.Status, host.Hint = dashboard.StatusEmpty, "This host's first read has not finished yet."
		case entry.Status == contract.CoverageEntryStatusChecked:
			host.Status = dashboard.StatusOK
			if entry.Freshness != contract.CoverageEntryFreshnessCurrent && host.Warning == "" {
				host.Warning = "The newest read of this host is late; these machines are as of " + observedAt(entry) + "."
			}
		default:
			host.Status = dashboard.StatusUnreachable
			if host.Local {
				host.Status = dashboard.StatusProvider
			}
			host.Error = "the daemon's read of this host is " + string(entry.Status)
			if entry.Detail != nil && *entry.Detail != "" {
				host.Error += ": " + *entry.Detail
			}
		}
		if covered && entry.ObservedAt != nil {
			host.CollectedAt = entry.ObservedAt.UTC()
		}
		if origin, _, ok := strings.Cut(instance, "/"); ok && host.Warning == "" {
			if owner, ok := v.authorities[origin]; ok && (owner.Status != contract.CoverageEntryStatusChecked || owner.Freshness != contract.CoverageEntryFreshnessCurrent) {
				host.Warning = "Its daemon " + origin + " is " + string(owner.Status)
				if owner.Detail != nil && *owner.Detail != "" {
					host.Warning += ": " + *owner.Detail
				}
			}
		}
		hosts = append(hosts, sourced{host: host, source: instance})
	}
	slices.SortStableFunc(hosts, func(a, b sourced) int {
		switch {
		case a.host.Local != b.host.Local:
			if a.host.Local {
				return -1
			}
			return 1
		default:
			return strings.Compare(a.host.Name, b.host.Name)
		}
	})
	out := dashboard.FleetSnapshot{GeneratedAt: now.UTC(), Hosts: []dashboard.FleetHost{}}
	sources := []string{}
	for _, h := range hosts {
		out.Hosts, sources = append(out.Hosts, h.host), append(sources, h.source)
	}
	return out, sources
}

func orElse(value, otherwise string) string {
	if value != "" {
		return value
	}
	return otherwise
}

func observedAt(entry contract.CoverageEntry) string {
	if entry.ObservedAt == nil {
		return "an unknown time"
	}
	return entry.ObservedAt.UTC().Format(time.RFC3339)
}

func (v machinesView) summaryFor(row viewMachine) (machineSummaryRow, bool) {
	if len(v.summaries) == 0 {
		return machineSummaryRow{}, false
	}
	if row.Resource.ID != "" {
		if sum, ok := v.summaries[row.Resource.ID]; ok {
			return sum, true
		}
	}
	if sum, ok := v.summaries[row.Machine]; ok {
		return sum, true
	}
	if sum, ok := v.summaries[row.Fleet.Name]; ok {
		return sum, true
	}
	return machineSummaryRow{}, false
}

// localRows returns this host's raw machines View rows alongside its coverage.
func (v machinesView) localRows() ([]viewMachine, *contract.CoverageEntry) {
	var rows []viewMachine
	var coverage *contract.CoverageEntry
	for _, instance := range v.order {
		if replicated(instance) {
			continue
		}
		if entry, ok := v.coverage[instance]; ok && coverage == nil {
			coverage = &entry
		}
		for _, row := range v.rows {
			if row.Source != instance {
				continue
			}
			rows = append(rows, row)
		}
	}
	return rows, coverage
}

// local is this host's machines as forge machine list shows them and this host's coverage.
func (v machinesView) local() ([]dashboard.MachineRecord, *contract.CoverageEntry) {
	rows, coverage := v.localRows()
	return v.recordsFrom(rows, false), coverage
}

// allRows returns every machines View row across this host and enrolled peer hosts.
func (v machinesView) allRows() ([]viewMachine, *contract.CoverageEntry) {
	var rows []viewMachine
	var coverage *contract.CoverageEntry
	for _, instance := range v.order {
		if !replicated(instance) {
			if entry, ok := v.coverage[instance]; ok && coverage == nil {
				coverage = &entry
			}
		}
		for _, row := range v.rows {
			if row.Source != instance {
				continue
			}
			rows = append(rows, row)
		}
	}
	return rows, coverage
}

// all returns every machine in the machines View (this host and enrolled peers).
func (v machinesView) all() ([]dashboard.MachineRecord, *contract.CoverageEntry) {
	rows, coverage := v.allRows()
	return v.recordsFrom(rows, true), coverage
}

func (v machinesView) recordsFrom(rows []viewMachine, includeScope bool) []dashboard.MachineRecord {
	machines := make([]dashboard.MachineRecord, 0, len(rows))
	for _, row := range rows {
		_, arch, _ := strings.Cut(row.Platform, "-")
		title := row.Fleet.Title
		if sum, ok := v.summaryFor(row); ok {
			if cols := extractSummaryColumns(sum.Root); cols.Title != "" {
				title = cols.Title
			}
		}
		record := dashboard.MachineRecord{
			ID: row.ExternalID, Name: row.Fleet.Name, Provider: row.Fleet.Provider, State: row.Observed, Arch: arch,
			Address: cmpOr(row.Address, row.Fleet.Address), Title: title, SwVersion: cmpOr(row.Fleet.SwVersion, row.GuestdVersion), Stuck: row.Fleet.Stuck,
			Resources: row.Fleet.Resources, CloneSource: row.Fleet.CloneSource, BaseSummary: row.Fleet.BaseSummary,
		}
		if includeScope {
			record.Purpose = "development"
			record.Host = row.Host
		}
		machines = append(machines, record)
	}
	return machines
}

// resolve is the one row a machine name names, on host when it is given: a name, a ticket
// reference such as 9313, provider/name, or provider-instance/name.
func (v machinesView) resolve(name, host, localName string) (viewMachine, error) {
	known := false
	var found []viewMachine
	for _, instance := range v.order {
		if host != "" && v.hostOf(instance, localName) != host {
			continue
		}
		known = true
		for _, row := range v.rows {
			if row.Source == instance && rowMatchesName(row, name) {
				found = append(found, row)
			}
		}
	}
	switch {
	case host != "" && !known:
		return viewMachine{}, clierror.New("SW_FLEET_HOST_INVALID", host+" is not a host in the daemon's machines View").
			WithHint("`sw fleet` lists the hosts: this one and every enrolled daemon's.")
	case len(found) == 1:
		return found[0], nil
	case len(found) == 0:
		where := "the machines View"
		if host != "" {
			where = host + " in the machines View"
		}
		ce := clierror.New("SW_RESOURCE_UNKNOWN", where+" has no machine "+name).WithHint("`sw fleet` lists the machines the daemon reads.")
		if suggestions := v.suggestMachineNames(name, host, localName, 3); len(suggestions) > 0 {
			ce = ce.WithSuggestions(suggestions...)
		}
		return viewMachine{}, ce
	}
	if host == "" {
		if resolved, ok := v.resolveSharedRemoteCloudMachine(found); ok {
			return resolved, nil
		}
	}
	var names []string
	for _, row := range found {
		names = append(names, row.Machine+" on "+cmpOr(v.hostOf(row.Source, localName), row.Host))
	}
	return viewMachine{}, clierror.New("SW_MACHINE_AMBIGUOUS", name+" names "+strings.Join(names, " and ")).
		WithHint("Name the host with --host, or the machine as provider/name.")
}

// isRemoteCloudMachine reports whether a machines View row belongs to a non-local
// (cloud / remote) compute provider rather than a host-local hypervisor or container runtime.
func isRemoteCloudMachine(row viewMachine) bool {
	kind := strings.TrimSpace(row.Fleet.Provider)
	if kind == "" {
		if prefix, _, ok := strings.Cut(row.Machine, "/"); ok {
			kind = strings.TrimSpace(prefix)
		}
	}
	if kind == "" {
		kind = strings.TrimSpace(row.ProviderInstance)
	}
	return kind != "" && !strings.EqualFold(kind, "local") && !isLocalComputeProvider(kind)
}

// remoteCloudMachineKey returns the canonical cloud machine identity (provider/name)
// for a non-local compute machine, used to recognize shared-account replicas across
// federated daemons. Returns "" for local host VMs/containers.
func remoteCloudMachineKey(row viewMachine) string {
	if !isRemoteCloudMachine(row) {
		return ""
	}
	if row.Machine != "" && strings.Contains(row.Machine, "/") {
		return row.Machine
	}
	kind := strings.TrimSpace(row.Fleet.Provider)
	if kind == "" {
		kind = strings.TrimSpace(row.ProviderInstance)
	}
	name := strings.TrimSpace(row.Fleet.Name)
	if name == "" {
		name = strings.TrimSpace(row.Machine)
	}
	if kind == "" || name == "" {
		return ""
	}
	return kind + "/" + name
}

// sameRemoteCloudMachine reports whether two rows represent the same shared-account
// remote cloud machine replicated across federated daemons. Both rows must carry a
// matching non-empty ExternalID so missing IDs never falsely collapse distinct sandboxes
// or break transitivity.
func sameRemoteCloudMachine(a, b viewMachine) bool {
	ka, kb := remoteCloudMachineKey(a), remoteCloudMachineKey(b)
	if ka == "" || ka != kb {
		return false
	}
	aExt, bExt := strings.TrimSpace(a.ExternalID), strings.TrimSpace(b.ExternalID)
	return aExt != "" && aExt == bExt
}

// isLocalMachineRow reports whether a machines View row belongs to this daemon rather
// than a federated peer's replicated source.
func isLocalMachineRow(row viewMachine) bool {
	if row.Source != "" {
		return !replicated(row.Source)
	}
	return row.Owner == "" || row.Owner == "local"
}

// isPeerRowReachable reports whether a federated peer's machines View row comes from a
// currently heard, checked peer source and authority.
func (v machinesView) isPeerRowReachable(row viewMachine) bool {
	if row.OwnerFreshness != "current" {
		return false
	}
	if entry, ok := v.coverage[row.Source]; ok {
		if entry.Status != contract.CoverageEntryStatusChecked || entry.Freshness != contract.CoverageEntryFreshnessCurrent {
			return false
		}
	}
	origin := strings.TrimSpace(row.Owner)
	if o, _, ok := strings.Cut(row.Source, "/"); ok && strings.TrimSpace(o) != "" {
		origin = strings.TrimSpace(o)
	}
	if origin != "" {
		if auth, ok := v.authorities[origin]; ok {
			if auth.Status != contract.CoverageEntryStatusChecked || auth.Freshness != contract.CoverageEntryFreshnessCurrent {
				return false
			}
		}
	}
	return true
}

// resolveSharedRemoteCloudMachine collapses duplicate matches when multiple federated
// daemons observe the same shared-account remote cloud machine (for example boat/foo
// configured on both Linux and macOS peers). Local host VMs never collapse; when no local
// match exists, only a single reachable/current peer resolves without --host.
func (v machinesView) resolveSharedRemoteCloudMachine(found []viewMachine) (viewMachine, bool) {
	if len(found) < 2 {
		return viewMachine{}, false
	}
	first := found[0]
	for _, row := range found[1:] {
		if !sameRemoteCloudMachine(first, row) {
			return viewMachine{}, false
		}
	}
	var localMatches []viewMachine
	var peerMatches []viewMachine
	for _, row := range found {
		if isLocalMachineRow(row) {
			localMatches = append(localMatches, row)
		} else {
			peerMatches = append(peerMatches, row)
		}
	}
	if len(localMatches) == 1 {
		return localMatches[0], true
	}
	if len(localMatches) > 1 {
		return viewMachine{}, false
	}
	var reachable []viewMachine
	for _, row := range peerMatches {
		if v.isPeerRowReachable(row) {
			reachable = append(reachable, row)
		}
	}
	if len(reachable) == 1 {
		return reachable[0], true
	}
	return viewMachine{}, false
}

// suggestMachineNames returns up to limit close machine names from v (optionally filtered to host)
// ranked by prefix match, substring match, and Levenshtein edit distance.
func (v machinesView) suggestMachineNames(target, host, localName string, limit int) []string {
	if limit <= 0 || strings.TrimSpace(target) == "" {
		return nil
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	altNeedle := strings.ToLower(reference.Machine(strings.TrimSpace(target)))
	wantQualified := strings.Contains(needle, "/")

	type scored struct {
		name  string
		score int
	}
	seen := map[string]bool{}
	var candidates []scored

	scoreOne := func(display string) {
		if display == "" || seen[display] {
			return
		}
		seen[display] = true
		lower := strings.ToLower(display)
		best := -1
		for _, q := range []string{needle, altNeedle} {
			if q == "" {
				continue
			}
			s := -1
			switch {
			case strings.HasPrefix(lower, q):
				s = 0
			case strings.Contains(lower, q) || (len(lower) >= 3 && strings.Contains(q, lower)):
				s = 1
			default:
				maxDist := min(3, max(2, len(q)/3))
				if d := levenshteinDistance(q, lower); d <= maxDist {
					s = 2 + d
				}
			}
			if s >= 0 && (best < 0 || s < best) {
				best = s
			}
		}
		if best >= 0 {
			candidates = append(candidates, scored{name: display, score: best})
		}
	}

	for _, instance := range v.order {
		if host != "" && v.hostOf(instance, localName) != host {
			continue
		}
		for _, row := range v.rows {
			if row.Source != instance {
				continue
			}
			if wantQualified {
				if row.ProviderInstance != "" && row.Fleet.Name != "" {
					scoreOne(row.ProviderInstance + "/" + row.Fleet.Name)
				}
				scoreOne(row.Machine)
			} else {
				scoreOne(cmpOr(row.Fleet.Name, row.Machine))
			}
		}
	}

	slices.SortFunc(candidates, func(a, b scored) int {
		if a.score != b.score {
			return a.score - b.score
		}
		if len(a.name) != len(b.name) {
			return len(a.name) - len(b.name)
		}
		return strings.Compare(a.name, b.name)
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = c.name
	}
	return out
}

func levenshteinDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(prev[j]+1, min(curr[j-1]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

// rowMatchesName reports whether a machines View row matches a user-supplied
// target: canonical provider/name, provider-instance/name (including ticket
// references like boat-app-core/9313), bare name, or bare ticket reference.
func rowMatchesName(row viewMachine, name string) bool {
	if row.Machine == name || row.Fleet.Name == name || row.Fleet.Name == reference.Machine(name) {
		return true
	}
	if row.ProviderInstance != "" {
		if row.ProviderInstance+"/"+row.Fleet.Name == name {
			return true
		}
		if prefix, rest, ok := strings.Cut(name, "/"); ok && prefix == row.ProviderInstance && row.Fleet.Name == reference.Machine(rest) {
			return true
		}
	}
	return false
}

// cmpOr is value, or otherwise when value is empty.
func cmpOr(value, otherwise string) string {
	if value != "" {
		return value
	}
	return otherwise
}

// owners are, for each source in order, a row carrying the daemon that owns the source's
// rows and when it was last seen: the source's first row, or for a source with no rows its
// origin, this daemon's own when it has none. The owner is the row's own owner label, never
// another source's that shares the host's name.
func (v machinesView) owners(sources []string) []viewMachine {
	out := make([]viewMachine, 0, len(sources))
	for _, source := range sources {
		owner := viewMachine{Source: source}
		if origin, _, ok := strings.Cut(source, "/"); ok {
			owner.Owner = origin
		}
		for _, row := range v.rows {
			if row.Source == source {
				if !row.Fleet.Unaccounted {
					owner = row
					break
				}
				if owner.Machine == "" {
					owner = row
				}
			}
		}
		out = append(out, owner)
	}
	return out
}

// offHostLinks blanks the web links of a machine another host owns when they
// are loopback (.sw.localhost or legacy .localhost) links: forged's web proxy
// serves them only on the owner, so on this host they would reach this host's
// own proxy instead.
func offHostLinks(machine dashboard.FleetMachine) dashboard.FleetMachine {
	for _, link := range []*string{&machine.FrontendURL, &machine.MISURL} {
		if address, err := url.Parse(*link); err == nil && strings.HasSuffix(address.Hostname(), ".localhost") {
			*link = ""
		}
	}
	return machine
}

const (
	alertUntrackedCloudResources = "SW_UNTRACKED_CLOUD_RESOURCES"
	alertBillingUnmanageable     = "SW_BILLING_UNMANAGEABLE"
	alertDeleteResurrected       = "SW_DELETE_RESURRECTED"
)

var fleetAlertCodes = []string{
	alertUntrackedCloudResources,
	alertBillingUnmanageable,
	alertDeleteResurrected,
}

// fleetAlert is an active billing or resource-drift alert read from forged's notifications View.
type fleetAlert struct {
	Code      string
	Subject   string
	Message   string
	Hint      string
	AlertedAt *time.Time
}

// fleetAlerts reads active billing and resource-drift alerts from the daemon's notifications View.
// If the daemon does not serve a notifications View, it returns nil so forge fleet stays usable.
func (d daemonAccess) fleetAlerts(ctx context.Context) []fleetAlert {
	read, err := d.client.view(ctx, "notifications")
	if err != nil {
		return nil
	}
	return extractFleetAlerts(read.Rows)
}

func isRequestContextRefusal(err error) bool {
	if err == nil {
		return false
	}
	var refused *daemonRefusal
	return errors.As(err, &refused) && (refused.reason() == "SW_REQUEST_CONTEXT" || refused.status == 400)
}

// fleetIssuesWithOptions reads the deduplicated attention list from swd's common issues View.
// When talking to an older daemon that does not serve GET /v1/views/issues, it returns
// (nil, false) so callers can gracefully fall back to local DeriveFleetIssues.
func (d daemonAccess) fleetIssuesWithOptions(ctx context.Context, opts fleetReadOptions) ([]dashboard.FleetIssue, bool) {
	var args map[string]string
	if opts.AllContexts {
		args = map[string]string{"all_contexts": "1"}
	}
	read, err := d.client.viewWithArgs(ctx, viewIssues, args)
	if err != nil && opts.AllContexts && isRequestContextRefusal(err) {
		read, err = d.client.view(ctx, viewIssues)
	}
	if err != nil {
		return nil, false
	}
	if len(read.Rows) == 0 {
		return nil, true
	}
	issues := make([]dashboard.FleetIssue, 0, len(read.Rows))
	for _, raw := range read.Rows {
		var row dashboard.FleetIssue
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		if row.ID == "" && row.Title == "" {
			continue
		}
		issues = append(issues, row)
	}
	return issues, true
}

func extractFleetAlerts(rows []json.RawMessage) []fleetAlert {
	var out []fleetAlert
	seen := map[string]bool{}
	for _, raw := range rows {
		var row contract.NotificationRow
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		code, ok := classifyFleetAlert(row)
		if !ok {
			continue
		}
		msg := fleetAlertMessage(code, row)
		hint := fleetAlertHint(code, row)
		key := code + "\x00" + row.Subject + "\x00" + msg
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, fleetAlert{
			Code:      code,
			Subject:   strings.TrimSpace(row.Subject),
			Message:   msg,
			Hint:      hint,
			AlertedAt: row.AlertedAt,
		})
	}
	return out
}

func classifyFleetAlert(row contract.NotificationRow) (string, bool) {
	if !row.Alert {
		return "", false
	}
	var candidates []string
	if row.Current != nil {
		for _, key := range []string{"reason", "code", "reason_code", "alert_code", "error_reason"} {
			if s, ok := row.Current[key].(string); ok && s != "" {
				candidates = append(candidates, s)
			}
		}
		if errObj, ok := row.Current["error"].(map[string]any); ok {
			for _, key := range []string{"reason", "code"} {
				if s, ok := errObj[key].(string); ok && s != "" {
					candidates = append(candidates, s)
				}
			}
		}
	}
	if row.Rule != "" {
		candidates = append(candidates, row.Rule)
	}
	if row.Reason != nil && *row.Reason != "" {
		candidates = append(candidates, *row.Reason)
	}
	if row.Subject != "" {
		candidates = append(candidates, row.Subject)
	}
	if row.Message != nil && *row.Message != "" {
		candidates = append(candidates, *row.Message)
	}
	for _, candidate := range candidates {
		for _, code := range fleetAlertCodes {
			if strings.Contains(candidate, code) {
				return code, true
			}
		}
	}
	normRule := strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(row.Rule))
	switch {
	case strings.Contains(normRule, "untracked_cloud_resources"):
		return alertUntrackedCloudResources, true
	case strings.Contains(normRule, "billing_unmanageable"):
		return alertBillingUnmanageable, true
	case strings.Contains(normRule, "delete_resurrected"):
		return alertDeleteResurrected, true
	default:
		return "", false
	}
}

func fleetAlertMessage(code string, row contract.NotificationRow) string {
	if msg := strings.TrimSpace(deref(row.Message)); msg != "" {
		return msg
	}
	if row.Current != nil {
		for _, key := range []string{"message", "summary", "detail"} {
			if s, ok := row.Current[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	switch code {
	case alertUntrackedCloudResources:
		return "Untracked cloud resources detected on a configured provider account."
	case alertBillingUnmanageable:
		return "Automatic billing or quota management is unavailable for a configured provider."
	case alertDeleteResurrected:
		return "A previously deleted resource reappeared in provider inventory."
	default:
		return code
	}
}

func fleetAlertHint(code string, row contract.NotificationRow) string {
	if row.Current != nil {
		if s, ok := row.Current["hint"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	switch code {
	case alertUntrackedCloudResources:
		return "Inspect untracked resources on the provider account and adopt or destroy them (sw fleet --fresh, sw fleet adopt <machine>, or sw machine destroy <target>)."
	case alertBillingUnmanageable:
		return "Automatic cost management cannot control this provider's billing or quota; check the provider account directly and run sw provider list --refresh."
	case alertDeleteResurrected:
		return "A previously deleted machine reappeared in provider inventory; inspect the provider console or retry sw machine destroy <target>."
	default:
		return ""
	}
}

// formatCoverageBadge returns a concise staleness/unavailability indicator for human fleet output,
// or empty string when the source coverage is checked and current.
func formatCoverageBadge(entry *contract.CoverageEntry, now time.Time) string {
	if entry == nil {
		return ""
	}
	isStale := entry.Freshness == contract.CoverageEntryFreshnessStale
	isUnavailable := entry.Status == contract.CoverageEntryStatusUnavailable
	isUnchecked := entry.Status == contract.CoverageEntryStatusUnchecked || entry.Freshness == contract.CoverageEntryFreshnessUnknown
	if !isStale && !isUnavailable && !isUnchecked {
		return ""
	}
	tag := "stale"
	switch {
	case isUnavailable && isStale:
		tag = "stale, unavailable"
	case isUnavailable:
		tag = "unavailable"
	case isUnchecked && !isStale:
		if entry.Status != "" && entry.Status != contract.CoverageEntryStatusChecked {
			tag = string(entry.Status)
		} else {
			tag = "unknown freshness"
		}
	}
	if entry.ObservedAt != nil && !entry.ObservedAt.IsZero() {
		return fmt.Sprintf("[%s, verified %s]", tag, formatRelativeAge(now.Sub(*entry.ObservedAt)))
	}
	return "[" + tag + "]"
}

func formatRelativeAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}
