// Package generate writes Forge's Agent Skills from the Rust daemon's registry
// (capabilities.md, "The protocol edge"; rust-r2.md, commit 23): one skill per capability
// group, whose front matter and body are produced from what forged --print-registry prints
// of each capability, so a skill can never drift from the registration it describes. The
// repository's embedded skills are this output; a drift check regenerates them and fails on
// any difference, a hand edit included.
//
// The readings picked where the plan is open:
//
//   - Grouping. One skill per domain, so a harness loads a handful, not forty: machines,
//     compute, qa, vpn, accounts, daemon and agent, each the capabilities whose IDs start
//     with its prefixes, the first group that matches winning. A capability no group claims
//     fails the generation, so a new namespace states its group before it ships.
//   - What a skill describes. A capability whose selection guidance begins "Never
//     directly" is the daemon's own: a stage or setup step its lifecycle dispatches, or a
//     read the daemon follows on its schedule. It is not a capability for an agent to call,
//     so the skill lists it only when its guidance names the View to read instead, as that
//     View's read; the rest are left out. Which steps a VPN setup has depends on the host's
//     placement and system, so leaving them out also keeps the skills one output on every
//     host.
//   - The body is the Describe text only: each capability's summary, effect, when busy,
//     compensation and Leases, its selection guidance, prerequisites, arguments from its
//     input schema with what each means, and its example as a forge mcp call. A View the
//     text names as sw://views/<name>?<query> is printed as the forge mcp read that reads
//     it, since forge mcp read and forge mcp evidence are the commands the skill allows
//     beside forge mcp call. A required argument the example leaves out is printed as its
//     placeholder, so every example runs once its placeholders are filled. An argument
//     meaning that three or more of a skill's capabilities share is said once, in the
//     skill's own section, as the MCP export says a shared meaning once.
//   - Context is what an agent pays for. A skill whose single file would pass Budget bytes,
//     the Agent Skills guidance of about 5,000 tokens at four bytes a token, is written as an
//     index, SKILL.md, with one file per capability under references/, which an agent opens
//     only for the capability it calls. A smaller skill stays one file, so it costs one read.
//   - A skill is self-contained: each capability's guidance is complete without anything
//     outside the skill. The procedures that are more than one capability's, a ticket's
//     setup, a base audit or a QA deployment, are the person's, kept in the repository's
//     docs/ and followed at the host. An agent's workspace has no repository, so a link to
//     one resolves nowhere and sends the agent searching the filesystem for it; the skill
//     does not link them. A group names its procedures only so that their forge commands
//     are linted with the skills.
//   - The header is the front matter's first line, a YAML comment, since the Agent Skills
//     format requires the front matter to open the file. It names the registry Generation
//     and the describe digest, the digest of the rows the skills were written from and of
//     the format; a tree revision such as a commit would change with every commit and fail
//     the drift check for nothing.
//   - Revision is the generated format's dated revision. Agent Skills has no dated revision
//     of its own, so the format this package writes is the Generation pinned.
package generate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
)

// Revision is the generated skill format's revision, recorded in every header. 2026-11-04.1
// added the read commands; 2026-11-07.1 writes each read with its View's required
// arguments, a value the registration cannot know as its placeholder; 2026-11-07.2 says
// where a call's Operation ID comes from, the one a note, cancel or undo names;
// 2026-11-08.1 renders from the Rust registry, with what each argument means, leaves out
// the daemon's own capabilities and splits a skill past Budget into an index and a file
// per capability; 2026-11-08.2 leaves out the links to the repository's procedures, which an
// agent's workspace cannot resolve; 2026-11-26.1 documents stateless fast-path read behavior
// for workspace.{read,search,list}.v1 and conditional Lease acquisition (exclusive_write: true)
// for workspace.run.v1; 2026-12-02.1 removes contradictory sw exec guidance from sw-workspace,
// adds workspace.{capsule,outline}.v1 to stateless fast-path reads, and splits sw-workspace
// into an ordered progressive-disclosure index with per-capability references; 2026-12-04.1
// enables progressive-disclosure splitting (AlwaysSplit) and per-domain thin CLI cheat sheets
// for sw-compute, sw-ingress, and sw-machines; 2026-12-07.1 adds read-only device seat
// diagnostics (sw devices status) to sw-daemon; 2026-12-14.1 connects sw doctor,
// sw network setup --status and sw devices status -o json into an ordered read-only triage
// sequence and separates seat reachability from viewer presentation/Stop confirmation.
const Revision = "2026-12-14.1"

// deviceDiagnosticsGuide tells an agent how to diagnose device seats through swd's read-only
// GET /v1/devices/status projection without driving a seat.
const deviceDiagnosticsGuide = "## Diagnose device seats (read-only)\n\n" +
	"Run read-only triage in order before asking a person to change permissions or network settings:\n\n" +
	"1. `sw doctor` checks local daemon health, runtime readiness and installed versus running build drift.\n" +
	"2. `sw network setup --status` checks Tailscale sign-in, visible peers and approval or catalogue state without prompting.\n" +
	"3. `sw devices status -o json` reads swd's device seat diagnostics and never drives a seat: the local\n" +
	"   seat's `readiness`, `os_permissions`, `draining` and Tailscale health, and for each enrolled peer its\n" +
	"   `readiness`, `draining`, `os_permissions`, canonical `network_path` (`direct_lan`, `tailscale_direct`,\n" +
	"   `tailscale_peer_relay`, `tailscale_derp` with its `region`, `idle` or `unavailable`) and ordered\n" +
	"   `remediation_hints`.\n\n" +
	"- A delegated run adds `--delegation <dec_ID>`, as in `sw devices status --delegation <dec_ID> -o json`;\n" +
	"  its grant needs a `device-diagnostics` ceiling, which authorises that local device-status request\n" +
	"  specifically (`sw doctor` and `sw network setup --status` require their own available host access).\n" +
	"  swd refuses every other device route to a delegated run with `SW_DEVICE_DELEGATION_FORBIDDEN`.\n" +
	"- `tailscale_derp` is a DERP-relayed session: report its `remediation_hints` in priority order. `idle` is a\n" +
	"  peer with no recent traffic, not a relayed one: never report DERP fallback for it.\n" +
	"- `unavailable` with `draining: true` is a peer going to sleep: wait for it to wake. A `readiness` other\n" +
	"  than `ready`, or an OS permission not `granted`, names what the person must fix on that seat.\n" +
	"- Seat reachability does not prove live media presentation or confirmed Stop: when control connects without\n" +
	"  video or Stop is uncertain, inspect the desktop viewer's redacted attempt summary rather than probing.\n" +
	"- Do not share, focus, stop or start a screen session to test a route: report the diagnosis and ask the\n" +
	"  person.\n\n"

// Header opens every generated SKILL.md's front matter.
const Header = "# Generated by sw skills generate from swd --print-registry. Do not edit:"

// Budget is the most bytes a skill's single SKILL.md may hold before it is written as an
// index with a file per capability: the Agent Skills guidance of 5,000 tokens, at four bytes
// a token.
const Budget = 5000 * 4

// Shared is how many of a skill's capabilities must give an argument the same meaning for
// the skill to say it once.
const Shared = 3

// References is the directory, inside a split skill, that holds one file per capability.
const References = "references"

// Doc is a procedure in docs/ that uses a group's capabilities: its title and its path from
// the repository root. It is the person's, followed at the host, and no skill links it.
type Doc struct {
	Title string
	Path  string
}

// Group is one generated skill: its name, its title and purpose, the capability ID
// prefixes it claims, optional progressive-disclosure splitting and capability ordering,
// and the procedures in docs/ whose commands are linted with it.
type Group struct {
	Name        string
	Title       string
	Purpose     string
	Bundle      string
	Prefixes    []string
	Docs        []Doc
	AlwaysSplit bool
	Order       []string
}

// Groups are the generated skills, in the order a capability is matched against them.
var Groups = []Group{
	{
		Name: "sw-workspace", Title: "Somewhere workspace files",
		Purpose:     "Read, search and list files in a running machine's checkout, apply structured edits all or not at all and revert them, run build and test steps without a login shell, and edit or combine a checkout as its one writer. Use instead of cat, rg, sed or heredoc scripts through sw exec when reading or changing code in a machine.",
		Prefixes:    []string{"workspace."},
		AlwaysSplit: true,
		Order: []string{
			capability.WorkspaceCapsuleV1,
			capability.WorkspaceOutlineV1,
			capability.WorkspaceSearchV1,
			capability.WorkspaceReadV1,
			capability.WorkspacePatchV1,
			capability.WorkspaceRunV1,
			capability.WorkspaceEvalV1,
			capability.WorkspaceListV1,
			capability.WorkspaceRevertV1,
			capability.WorkspaceEditV1,
			capability.WorkspaceCombineV1,
		},
	},
	{
		Name: "sw-machines", Title: "Somewhere machines",
		Purpose:     "Create, provision, refresh, start, stop and delete Somewhere machines, manage guest services, read facts, diagnose network issues, build and test under Leases, and refresh host Git mirrors. Use to start a ticket (INT-xxxx), wake/sleep/refresh a machine, or debug unreachable services or failed builds.",
		Prefixes:    []string{"machine.", "guest.", "inventory.", "facts.", "diagnosis.", "build.", "test.", "gitlab.mirror."},
		AlwaysSplit: true,
		Docs: []Doc{
			{"Linux base refresh", "docs/machines/base-refresh.md"},
		},
	},
	{
		Name: "sw-ingress", Title: "Somewhere ingress endpoints, localhost pins, and HTTPS sharing",
		Purpose:     "Inspect local and Tailnet-peer web endpoints in the endpoints View, manage Generation-bound bare localhost:<port> pins, and expose or revoke time-bounded, path-filtered HTTPS shares (including fork-to-share clones) via Tailscale Serve, dns01-wildcard, or cloudflare-tunnel.",
		Prefixes:    []string{"ingress."},
		AlwaysSplit: true,
		Docs: []Doc{
			{"Host operations and browser links", "docs/machines/operations.md"},
		},
	},
	{
		Name: "sw-claims", Title: "Somewhere claims and machine summaries",
		Purpose:  "Assert and retract principal claims on Somewhere subjects (such as linking branches to tickets, setting machine labels, or recording review focus), resolve canonical ticket references, and read the claims View, machine-summary walk, and reverse work walk.",
		Prefixes: []string{"claims.", "tickets."},
	},
	{
		Name: "sw-work", Title: "Somewhere work planning and network verification",
		Purpose:  "Plan workspace connectivity and service conditions against registered offers with deterministic explanations in the plans View, apply canonical sw.plan.v1 execution DAGs, observe tracked code-host pipelines, and verify guest reachability to record checked reach.v1 rows in the conditions View.",
		Prefixes: []string{"work.", "plan.", "network.", "pipelines."},
	},
	{
		Name: "sw-compute", Title: "Somewhere compute",
		Purpose:     "List the provider instances across the fleet with their kind, constraints, health, capacity and price, plan where compute goes from its requirements, run durable offloads, and admit or release a placement at the instance's own daemon. Use before creating compute anywhere but this host, or to see which providers can run a workload and why the others cannot.",
		Prefixes:    []string{"providers.", "placement.", "compute.", "offload."},
		AlwaysSplit: true,
	},
	{
		Name: "sw-vpn", Title: "Somewhere multi-VPN and Split-Tunnel Gateway",
		Purpose:  "Discover, import, connect, disconnect, and manage simultaneous OpenVPN, WireGuard, OpenConnect, and Tailscale VPN profiles through swd, inspect enrolled VPN packs, and audit, reconcile, or verify the Tailscale Split-Tunnel Gateway and Split DNS routes. Use when internal networks or work domains are unreachable, a profile needs 2FA connect, or Tailscale Split DNS has drifted.",
		Prefixes: []string{"vpn."},
		Docs:     []Doc{{"Work VPN gateway operations", "docs/vpn/work-vpn-gateway.md"}},
	},
	{
		Name: "sw-accounts", Title: "Somewhere accounts, brokered access and AWS",
		Purpose:  "Check the accounts Somewhere uses, grant a machine a configured service through swd's broker with the secret kept on the host, log in to AWS or Google Cloud and copy the AWS session into machines through swd. Use when a token, a login or an AWS session is missing or expired, or when a machine's git, npm or API call needs the person's credential.",
		Prefixes: []string{"accounts.", "access.", "aws.", "gcloud."},
	},
	{
		Name: "sw-secrets", Title: "Somewhere secret providers and named bindings",
		Purpose:  "Inspect configured password managers (1Password, Bitwarden, Keychain, Secret Service, env-file), list and manage non-secret named bindings, verify secret resolution without exposing values, and run commands with secret bindings injected into env and scrubbed from output. Use whenever a workflow, VPN, or command needs credentials or OTP codes instead of asking for raw secrets.",
		Prefixes: []string{"secrets."},
	},
	{
		Name: "sw-daemon", Title: "Somewhere daemon and host maintenance",
		Purpose:  "Read swd's readiness checks, its ownership ledger and its own Operations, enroll and revoke the daemons it knows over Tailscale, and maintain the host. Use for the weekly host sweep, an environment or toolchain drift audit, when swd is not ready or something it owns stands unknown, or to join a host to the fleet.",
		Prefixes: []string{"readiness.", "artifacts.", "gateway.", "host.", "mirror.", "kernel.operation.give-way.", "kernel.operation.trigger.", "kernel.daemon.", "updates.", "fleet.", "bundle.", "release."},
		Docs: []Doc{
			{"Weekly host sweep", "docs/contributing/host-sweep.md"},
			{"Environment drift audit", "docs/contributing/env-drift-audit.md"},
			{"Toolchain drift audit", "docs/contributing/toolchain-drift-audit.md"},
		},
	},
	{
		Name: "sw-agent", Title: "Somewhere agent runs and Operations",
		Purpose:  "Act on swd Operations as a person or a delegated agent run: answer, cancel, steer, queue, undo or abandon them, resolve one that ended unknown on a resource swd owns, add notes, grant a run a ceiling, and borrow a warm machine from a pool for a run and return it to be reset. Use when an Operation waits on an ask, must stop or must change course, when the ownership View lists an unknown, or when an agent run needs a delegation or a clean machine.",
		Prefixes: []string{"kernel.", "pool."},
		Docs: []Doc{
			{"Somewhere agent tools and the MCP export", "docs/agents/agent-tools.md"},
		},
	},
}

// AllowedTools are the tools every generated skill allows: a capability call, a View read
// and an evidence read, each through swd's MCP export.
var AllowedTools = []string{"Bash(sw mcp call *)", "Bash(sw mcp read *)", "Bash(sw mcp evidence *)"}

// Registry is what forged --print-registry prints: the registry Generation, a row per
// registration and a row per Operation Intent of the kernel's.
type Registry struct {
	Generation       int64 `json:"registry"`
	Rows             []Row `json:"rows"`
	OperationIntents []Row `json:"operation_intents"`
}

// Row is one capability as forged prints it: the registry's facts and its Describe text.
type Row struct {
	Capability    string            `json:"capability"`
	Bundle        string            `json:"bundle,omitempty"`
	Effect        string            `json:"effect"`
	WhenBusy      string            `json:"when_busy,omitempty"`
	Compensates   string            `json:"compensates,omitempty"`
	Leases        []string          `json:"leases,omitempty"`
	Summary       string            `json:"summary"`
	Selection     Selection         `json:"selection"`
	Prerequisites []Prerequisite    `json:"prerequisites,omitempty"`
	Example       json.RawMessage   `json:"example,omitempty"`
	Arguments     map[string]string `json:"arguments,omitempty"`
	Schema        json.RawMessage   `json:"schema,omitempty"`
}

// Selection is when to use a capability and when not.
type Selection struct {
	UseWhen   string `json:"use_when,omitempty"`
	AvoidWhen string `json:"avoid_when,omitempty"`
}

// Prerequisite is what must hold before a capability is called.
type Prerequisite struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
}

// Parse reads swd --print-registry's output.
func Parse(r io.Reader) (Registry, error) {
	var reg Registry
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(&reg); err != nil {
		return Registry{}, fmt.Errorf("the registry swd printed: %w", err)
	}
	if len(reg.Rows) == 0 {
		return Registry{}, errors.New("the registry swd printed has no rows")
	}
	return reg, nil
}

// ParseRegistryView parses either a `forged --print-registry` JSON document or a runtime
// `/v1/views/registry` View page into a Registry suitable for dynamic skill synchronization.
func ParseRegistryView(r io.Reader) (Registry, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return Registry{}, fmt.Errorf("read registry document: %w", err)
	}
	var envelope struct {
		Generation       int64             `json:"registry"`
		ViewGeneration   int64             `json:"generation"`
		Rows             []json.RawMessage `json:"rows"`
		OperationIntents []Row             `json:"operation_intents"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return Registry{}, fmt.Errorf("parse registry view JSON: %w", err)
	}
	if len(envelope.Rows) == 0 {
		return Registry{}, errors.New("the registry view has no rows")
	}
	gen := envelope.Generation
	if gen == 0 {
		gen = envelope.ViewGeneration
	}
	rows := make([]Row, 0, len(envelope.Rows))
	for _, rawRow := range envelope.Rows {
		var row Row
		if err := json.Unmarshal(rawRow, &row); err != nil {
			return Registry{}, fmt.Errorf("parse registry row: %w", err)
		}
		// Hydrate fields that `/v1/views/registry` rows place under nested `describe` / `input_schema`.
		var viewRow struct {
			Bundle      string          `json:"bundle"`
			InputSchema json.RawMessage `json:"input_schema"`
			Describe    *struct {
				Summary       string            `json:"summary"`
				UseWhen       string            `json:"use_when"`
				AvoidWhen     string            `json:"avoid_when"`
				Prerequisites []Prerequisite    `json:"prerequisites"`
				Example       json.RawMessage   `json:"example"`
				Arguments     map[string]string `json:"arguments"`
			} `json:"describe"`
		}
		if err := json.Unmarshal(rawRow, &viewRow); err == nil {
			if row.Bundle == "" {
				row.Bundle = viewRow.Bundle
			}
			if len(row.Schema) == 0 && len(viewRow.InputSchema) > 0 {
				row.Schema = viewRow.InputSchema
			}
			if viewRow.Describe != nil {
				if row.Summary == "" {
					row.Summary = viewRow.Describe.Summary
				}
				if row.Selection.UseWhen == "" {
					row.Selection.UseWhen = viewRow.Describe.UseWhen
				}
				if row.Selection.AvoidWhen == "" {
					row.Selection.AvoidWhen = viewRow.Describe.AvoidWhen
				}
				if len(row.Prerequisites) == 0 {
					row.Prerequisites = viewRow.Describe.Prerequisites
				}
				if len(row.Example) == 0 {
					row.Example = viewRow.Describe.Example
				}
				if len(row.Arguments) == 0 {
					row.Arguments = viewRow.Describe.Arguments
				}
			}
		}
		if row.Summary == "" {
			row.Summary = "Capability " + row.Capability + "."
		}
		if row.Effect == "" {
			row.Effect = "repeatable_read"
		}
		rows = append(rows, row)
	}
	return Registry{
		Generation:       gen,
		Rows:             rows,
		OperationIntents: envelope.OperationIntents,
	}, nil
}

// neverDirectly opens the selection guidance of a capability the daemon runs itself.
const neverDirectly = "Never directly"

// DaemonRun reports whether a row is the daemon's own: a stage or step its lifecycle
// dispatches, or a read it follows on its schedule.
func (r Row) DaemonRun() bool { return strings.HasPrefix(r.Selection.UseWhen, neverDirectly) }

// daemonViewRead reports whether a daemon-run row is a genuine read/observe capability
// whose selection guidance names the View swd keeps current on its schedule. Mutating
// daemon-run writes remain excluded from both "Views swd keeps current" and callable lists.
func (r Row) daemonViewRead() bool {
	return r.DaemonRun() && r.Effect == "repeatable_read" && len(viewsIn(r.Selection.UseWhen)) > 0
}

// fastRead reports whether a capability is served statelessly outside any Operation on
// swd's fast path when policy allows.
func (r Row) fastRead() bool {
	switch r.Capability {
	case capability.WorkspaceCapsuleV1,
		capability.WorkspaceOutlineV1,
		capability.WorkspaceReadV1,
		capability.WorkspaceSearchV1,
		capability.WorkspaceListV1:
		return true
	default:
		return false
	}
}

// hasFastReads reports whether any callable capability in the skill uses forged's stateless
// fast-read path.
func (s skill) hasFastReads() bool {
	for _, r := range s.callable() {
		if r.fastRead() {
			return true
		}
	}
	return false
}

// Callable are the rows a skill describes for an agent to call: every registration and
// Operation Intent but the daemon's own, in ID order.
func (reg Registry) Callable() []Row {
	var rows []Row
	for _, r := range slices.Concat(reg.Rows, reg.OperationIntents) {
		if !r.DaemonRun() {
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Capability < rows[j].Capability })
	return rows
}

// kept are the rows the skills are written from: the callable ones, and the daemon's
// reads whose guidance names the View to read, in ID order.
func (reg Registry) kept() []Row {
	var rows []Row
	for _, r := range slices.Concat(reg.Rows, reg.OperationIntents) {
		if !r.DaemonRun() || r.daemonViewRead() {
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Capability < rows[j].Capability })
	return rows
}

// groupOf is the group that claims a capability.
func groupOf(capability string) (Group, bool) {
	for _, g := range Groups {
		for _, prefix := range g.Prefixes {
			if strings.HasPrefix(capability, prefix) {
				return g, true
			}
		}
	}
	return Group{}, false
}

// Digest is the describe digest of a registry: the rows the skills are written from and
// the format.
func Digest(reg Registry) (string, error) {
	text, err := json.Marshal(map[string]any{"rows": reg.kept(), "revision": Revision})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(text)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// FilesOptions controls how unclaimed capabilities are grouped during skill generation.
type FilesOptions struct {
	// AllowDynamicGroups synthesizes `<bundle-or-namespace>-pack` groups for any capability
	// not claimed by a built-in Group (used by runtime `forge skills sync`).
	AllowDynamicGroups bool
}

var nonSkillSlug = regexp.MustCompile(`[^a-z0-9]+`)

func sanitizeSkillSlug(raw string) string {
	slug := strings.Trim(nonSkillSlug.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "-"), "-")
	if slug == "" {
		return "bundle"
	}
	if len(slug) > 54 {
		slug = strings.TrimRight(slug[:54], "-")
	}
	return slug
}

func isDynamicBundle(bundle string) bool {
	trimmed := strings.TrimSpace(bundle)
	return trimmed != "" && trimmed != "builtin" && !strings.HasPrefix(trimmed, "builtin@")
}

func dynamicGroupFor(row Row) Group {
	var base string
	bundle := ""
	if isDynamicBundle(row.Bundle) {
		bundle = sanitizeUntrustedMarkdown(strings.TrimSpace(row.Bundle))
		base, _, _ = strings.Cut(strings.TrimSpace(row.Bundle), "@")
	} else {
		base, _, _ = strings.Cut(row.Capability, ".")
	}
	slug := sanitizeSkillSlug(base)
	safeBase := sanitizeUntrustedMarkdown(base)
	if safeBase == "" {
		safeBase = slug
	}
	name := slug
	if !strings.HasSuffix(name, "-pack") {
		name = slug + "-pack"
	}
	return Group{
		Name:    name,
		Title:   fmt.Sprintf("%s bundle capabilities", safeBase),
		Purpose: fmt.Sprintf("Dynamic capabilities provided by the %s bundle.", safeBase),
		Bundle:  bundle,
	}
}

// sanitizeUntrustedMarkdown collapses multi-line untrusted bundle prose onto one
// line and neutralizes Markdown heading, fence, frontmatter, and blockquote markers
// so third-party extension metadata cannot inject synthetic sections into SKILL.md.
func sanitizeUntrustedMarkdown(text string) string {
	s := strings.Join(strings.Fields(text), " ")
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "```", "` ` `")
	s = strings.ReplaceAll(s, "~~~", "~ ~ ~")
	s = strings.ReplaceAll(s, "---", "- - -")
	s = strings.ReplaceAll(s, "===", "= = =")
	s = strings.ReplaceAll(s, "#", `\#`)
	if strings.HasPrefix(s, ">") || strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "* ") || strings.HasPrefix(s, "+ ") {
		s = `\` + s
	}
	return s
}

func sanitizeBundleRow(row Row) Row {
	out := row
	out.Summary = sanitizeUntrustedMarkdown(row.Summary)
	out.Selection = Selection{
		UseWhen:   sanitizeUntrustedMarkdown(row.Selection.UseWhen),
		AvoidWhen: sanitizeUntrustedMarkdown(row.Selection.AvoidWhen),
	}
	out.WhenBusy = sanitizeUntrustedMarkdown(row.WhenBusy)
	out.Compensates = sanitizeUntrustedMarkdown(row.Compensates)
	if len(row.Prerequisites) > 0 {
		out.Prerequisites = make([]Prerequisite, len(row.Prerequisites))
		for i, p := range row.Prerequisites {
			out.Prerequisites[i] = Prerequisite{
				Name:   sanitizeUntrustedMarkdown(p.Name),
				Detail: sanitizeUntrustedMarkdown(p.Detail),
			}
		}
	}
	if len(row.Arguments) > 0 {
		out.Arguments = make(map[string]string, len(row.Arguments))
		for k, v := range row.Arguments {
			out.Arguments[k] = sanitizeUntrustedMarkdown(v)
		}
	}
	return out
}

// Files are the generated skills: each file by its path below the skills root.
// Capabilities carrying a non-builtin bundle ID are grouped dynamically into
// `<bundle>-pack/SKILL.md`; unclaimed built-in capabilities still fail generation.
func Files(reg Registry) (map[string][]byte, error) {
	return FilesWithOptions(reg, FilesOptions{})
}

// FilesWithOptions generates Agent Skills from reg, optionally grouping all unclaimed
// capabilities into dynamic `<bundle-or-namespace>-pack` skills for runtime sync.
// Non-builtin bundle capabilities are always isolated into their own `<bundle>-pack`
// skill with sanitized Markdown metadata and never merged into first-party `forge-*` skills.
func FilesWithOptions(reg Registry, opts FilesOptions) (map[string][]byte, error) {
	digest, err := Digest(reg)
	if err != nil {
		return nil, err
	}
	rows := map[string][]Row{}
	dynamicGroups := map[string]Group{}
	for _, row := range slices.Concat(reg.Rows, reg.OperationIntents) {
		var g Group
		if isDynamicBundle(row.Bundle) {
			g = dynamicGroupFor(row)
			dynamicGroups[g.Name] = g
		} else {
			var ok bool
			g, ok = groupOf(row.Capability)
			if !ok {
				if opts.AllowDynamicGroups {
					g = dynamicGroupFor(row)
					dynamicGroups[g.Name] = g
				} else {
					return nil, fmt.Errorf("no skill group claims %s: add its namespace to a group in internal/skills/generate", row.Capability)
				}
			}
		}
		if row.DaemonRun() && !row.daemonViewRead() {
			continue
		}
		if isDynamicBundle(row.Bundle) || g.Bundle != "" {
			row = sanitizeBundleRow(row)
		}
		rows[g.Name] = append(rows[g.Name], row)
	}
	allGroups := make([]Group, 0, len(Groups)+len(dynamicGroups))
	allGroups = append(allGroups, Groups...)
	for _, name := range slices.Sorted(maps.Keys(dynamicGroups)) {
		allGroups = append(allGroups, dynamicGroups[name])
	}
	files := map[string][]byte{}
	for _, g := range allGroups {
		if len(rows[g.Name]) == 0 {
			continue
		}
		sortRows(g, rows[g.Name])
		s := skill{group: g, rows: rows[g.Name], generation: reg.Generation, digest: digest}
		if g.AlwaysSplit {
			maps.Copy(files, s.render(true))
			continue
		}
		single := s.render(false)
		if len(single[g.Name+"/SKILL.md"]) <= Budget {
			maps.Copy(files, single)
			continue
		}
		maps.Copy(files, s.render(true))
	}
	files["sw-mobile/SKILL.md"] = renderMobileSkill(reg.Generation, digest)
	return files, nil
}

// renderMobileSkill writes the curated built-in sw-mobile guidance skill using the same
// generated header and metadata envelope as registry-backed skills so drift checks pass
// without adding synthetic mobile capabilities to the daemon registry.
func renderMobileSkill(generation int64, digest string) []byte {
	const description = "Open, list, and revoke exclusive swd-managed Android mobile sessions for cradle mcp across remote provider sandboxes (including VPN-backed apps routed via sw vpn) and local adb emulators or dedicated test handsets. Covers remote vs local session setup, scoped capabilities and allowlists, physical handset safety, MCP socket handoff, and scripting output formats."
	var b bytes.Buffer
	fmt.Fprintf(&b, "---\n%s registry Generation %d, describe %s, format %s.\n", Header, generation, digest, Revision)
	fmt.Fprintf(&b, "name: sw-mobile\ndescription: %s\n", yamlString(description))
	b.WriteString("allowed-tools:\n  - Bash(sw mobile *)\n")
	fmt.Fprintf(&b, "metadata:\n  generated-by: sw skills generate\n  registry-generation: %q\n  describe: %s\n  format: %q\n---\n\n", fmt.Sprint(generation), digest, Revision)
	b.WriteString(mobileSkillBody)
	return b.Bytes()
}

const mobileSkillBody = `# Somewhere mobile sessions

Generated by ` + "`sw skills generate`" + `: edit the curated template in the generator, then run ` + "`make skills`" + `;
a hand edit here fails the drift check.

## Remote vs local targets

Pick the target that fits your workflow:

- **Remote provider sandbox (Boat, Firecracker, or other KVM providers):** launch an Android sandbox with ` + "`sw mobile up`" + `, then open a managed session with ` + "`sw mobile session open --target <instance>/<machine>`" + `. Works for any app, including VPN-backed apps routed through the Somewhere Split-Tunnel VPN Gateway (` + "`sw vpn`" + `).
- **Host-local target:** open a session directly against a local adb serial with ` + "`sw mobile session open --local <serial>`" + ` for host-local emulators or dedicated USB test handsets.

## Recipes

### Observe-only default (local emulator)

` + "```sh" + `
sw mobile session open --local emulator-5554
` + "```" + `

### Scoped control with package and URL allowlists

` + "```sh" + `
sw mobile session open --local emulator-5554 \
  --caps observe,control,app_lifecycle,open_action \
  --allow-package com.example.app \
  --allow-open-prefix https://app.example.test/
` + "```" + `

### Physical USB phone safety

Observe-only sessions (` + "`--caps observe`" + `) work on physical handsets without extra flags. Mutating capabilities (` + "`control`" + `, ` + "`app_lifecycle`" + `, ` + "`open_action`" + `) on a dedicated test handset require ` + "`--allow-physical`" + `. Never grant unattended mutating control on a personal phone.

` + "```sh" + `
sw mobile session open --local <serial> --caps observe,control --allow-physical
` + "```" + `

### Remote sandbox session (Boat / KVM)

` + "```sh" + `
sw mobile up
sw mobile session open --target <instance>/<machine>
` + "```" + `

### List and revoke sessions

` + "```sh" + `
sw mobile session list
sw mobile session revoke <session-id>
` + "```" + `

## MCP handoff to cradle

Pass the printed ` + "`cradle`" + ` command straight to your MCP client:

` + "```sh" + `
cradle mcp --sw-session-socket <path>
` + "```" + `

- Sessions with ` + "`control`" + `, ` + "`app_lifecycle`" + `, or ` + "`open_action`" + ` print ` + "`--allow-control`" + ` automatically alongside ` + "`--sw-session-socket`" + `.
- Tool calls accept a ` + "`target`" + ` parameter matching the leased device, and mutating tools support ` + "`dry_run: true`" + ` to inspect planned commands without executing the mutation.
- Each socket isolates a single leased device under an exclusive fence; ` + "`fleet_run`" + ` is disabled in managed session mode.

## Scripting output formats

- Global ` + "`-q`" + ` (` + "`--quiet`" + `) suppresses diagnostic banners and non-essential stderr/notice output.
- Use ` + "`-o quiet`" + ` for bare line-oriented identifiers: the socket path from ` + "`open`" + ` and session IDs from ` + "`list`" + `.
- Use ` + "`-o json`" + ` for structured parsing in scripts and automation.

` + "```sh" + `
sw mobile session open --local emulator-5554 -o quiet
sw mobile session open --local emulator-5554 -o json
sw mobile session list -o quiet
sw mobile session list -o json
` + "```" + `
`

// sortRows orders a group's rows by g.Order first (when configured) and alphabetically by
// capability ID for any remaining rows.
func sortRows(g Group, rows []Row) {
	rank := make(map[string]int, len(g.Order))
	for i, capID := range g.Order {
		rank[capID] = i
	}
	sort.Slice(rows, func(i, j int) bool {
		ri, oki := rank[rows[i].Capability]
		rj, okj := rank[rows[j].Capability]
		if oki && okj {
			return ri < rj
		}
		if oki != okj {
			return oki
		}
		return rows[i].Capability < rows[j].Capability
	})
}

// skill is one group's rows as they are rendered.
type skill struct {
	group      Group
	rows       []Row
	generation int64
	digest     string
}

// callable are the skill's rows an agent calls.
func (s skill) callable() []Row {
	var rows []Row
	for _, r := range s.rows {
		if !r.DaemonRun() {
			rows = append(rows, r)
		}
	}
	return rows
}

// shared are the argument meanings Shared or more of the skill's callable capabilities
// give the same argument, by name.
func (s skill) shared() map[string]string {
	counts := map[string]map[string]int{}
	for _, r := range s.callable() {
		for name, meaning := range r.Arguments {
			if counts[name] == nil {
				counts[name] = map[string]int{}
			}
			counts[name][meaning]++
		}
	}
	shared := map[string]string{}
	for name, meanings := range counts {
		for meaning, n := range meanings {
			if n >= Shared && (shared[name] == "" || n > meanings[shared[name]] || (n == meanings[shared[name]] && meaning < shared[name])) {
				shared[name] = meaning
			}
		}
	}
	return shared
}

// render writes the skill as one SKILL.md, or with split as an index and a file per
// capability under References.
func (s skill) render(split bool) map[string][]byte {
	g := s.group
	callable := s.callable()
	shared := s.shared()
	ids := make([]string, 0, len(callable))
	for _, r := range callable {
		ids = append(ids, r.Capability)
	}
	files := map[string][]byte{}
	var b bytes.Buffer
	description := g.Purpose + " Capabilities: " + strings.Join(ids, ", ") + "."
	fmt.Fprintf(&b, "---\n%s registry Generation %d, describe %s, format %s.\n", Header, s.generation, s.digest, Revision)
	fmt.Fprintf(&b, "name: %s\ndescription: %s\n", g.Name, yamlString(description))
	b.WriteString("allowed-tools:\n")
	for _, tool := range AllowedTools {
		fmt.Fprintf(&b, "  - %s\n", tool)
	}
	fmt.Fprintf(&b, "metadata:\n  generated-by: sw skills generate\n  registry-generation: %q\n  describe: %s\n  format: %q\n---\n\n", fmt.Sprint(s.generation), s.digest, Revision)

	fmt.Fprintf(&b, "# %s\n\n", g.Title)
	if g.Bundle != "" {
		fmt.Fprintf(&b, "> Provenance: third-party extension bundle %q (active Context registry projection).\n\n", g.Bundle)
	}
	b.WriteString("Generated from swd's registry: change a capability's registration, then run `make skills`;\n" +
		"an edit here fails the drift check.\n\n")

	switch g.Name {
	case "sw-workspace":
		b.WriteString("## How to act\n\n" +
			"Prefer the typed `workspace.*` capabilities (or the thin `sw fs` CLI commands such as `sw fs capsule <machine>`,\n" +
			"`sw fs outline <machine> <path>`, `sw fs search <machine> <pattern>`, `sw fs read <machine> <path>`,\n" +
			"`sw fs patch <machine> <path>`, `sw fs run <machine> -- <cmd>`, and `sw fs eval <machine>`) rather than\n" +
			"ad-hoc shell commands — they execute through `swd` with structured outputs, SHA-256 digests, and\n" +
			"workspace Leases without login-shell quoting or heredoc scripts.\n\n")
	case "sw-compute":
		b.WriteString("## How to act\n\n" +
			"Prefer the thin `sw` CLI commands for compute discovery, routing, and remote execution — they execute through `swd`\n" +
			"with the same leases, Views, and audit trail without manual JSON or oversized View dumps:\n\n" +
			"- Start with `sw compute brief` (~2 KiB — ALWAYS prefer over 35 KiB `sw mcp read providers`!) to see host pressure, active pools, remaining allowance/quotas, active context, and PAYG providers.\n" +
			"- Check routing/dry-run: `sw offload advise --mode remote [--residency eu] [--instance <id>] -- <cmd>` or `sw offload run --dry-run --mode remote -- <cmd>`.\n" +
			"- Sync a local Git repo and run a command remotely with streaming output: `sw dev up --provider <instance>` → `sw dev run -- <cmd>` → `sw dev down` (syncs commits, uncommitted edits, and untracked non-ignored files; destroys the sandbox on `sw dev down`).\n" +
			"- Split work into independent pieces over many machines and collect the files: `sw fanout --machines 16 --sync . --jobs 0-33 --collect 'out/{n}.*' --out DIR -- <cmd> '{n}'` (retries, repeats slow pieces and destroys the machines at the end; --memory-mib for larger machines; needs --allow-payg on a payg provider).\n" +
			"- **PAYG note:** Providers tagged `payg` (such as `daytona` or `modal`) may incur usage charges; check `sw provider list` and follow your workspace/user provider policy before launching (`--allow-payg --budget-per-hour <usd>` for `sw offload` / `sw run`; `sw fanout` takes `--allow-payg` only).\n\n")
	case "sw-ingress":
		b.WriteString("## How to act\n\n" +
			"Prefer the thin `sw` CLI commands for preview URLs, temporary HTTPS sharing, and context checks:\n\n" +
			"- Open a preview URL: `sw open --port <p>` (or `sw machine url <target> --open`).\n" +
			"- Share a temporary HTTPS link: `sw admin ingress share <target> --port <p> --provider tailscale-serve|cloudflare-tunnel --scope tailnet|public --ttl 30m` (revoke with `sw admin ingress revoke <share-id>`).\n" +
			"- Inspect endpoints & active context: `sw mcp read endpoints`, `sw context status`, `sw context list` (switch with `sw context use default` if a work context is active in an unbound personal repo).\n\n")
	case "sw-machines":
		b.WriteString("## How to act\n\n" +
			"Prefer the thin `sw` CLI commands for fleet inspection and machine lifecycle — they execute through `swd`\n" +
			"with the same leases, Views, and audit trail in one step without manual JSON or View pagination:\n\n" +
			"- Inspect fleet: `sw ls` (or `sw status`).\n" +
			"- Project lifecycle: `sw up --plan`, `sw up [--provider <instance>]`, `sw exec <target> -- <cmd>`, `sw down`.\n" +
			"- Ad-hoc temporary machine: `sw machine create <name> --instance <profile>` (`--count N` makes N), `sw machine url <target> --port <p> --wait 2m`, `sw machine sync-repo <target> .`, `sw exec <target> -- <cmd>`, `sw machine destroy <target> --yes --force`.\n" +
			"- File, directory, and artifact transfers: `sw machine cp <src> <dst> [--resume] [--no-network]`, `sw fs sync <machine> <local-path>... <guest-dir> [--incremental] [--pull | --two-way] [--plan] [--conflict=fail|overwrite|keep_both]`, `sw transfer ls` (`sw transfer show <id>`, `sw transfer resume <id>`, `sw transfer cancel <op-id>`), and `sw artifacts ls` (`sw artifacts publish <machine> <guest-path>`, `sw artifacts materialize <artifact-id> <machine> <guest-path>`, `sw artifacts get <artifact-id> <dest-path>`, `sw artifacts retire <artifact-id>`).\n\n")
	default:
		b.WriteString("## How to act\n\n" +
			"Prefer the thin `sw` CLI commands when one matches the task (for example `sw provider list`,\n" +
			"`sw machine create <name> --instance <profile>`, `sw machine wait <target>`, `sw machine url <target> --open`,\n" +
			"`sw machine forward <target> <port> --listen-port <local>`, `sw machine cp <src> <dst>`,\n" +
			"`sw exec <target> -- <cmd>` or `--script <file>`, `sw machine stop <target>`, and\n" +
			"`sw machine destroy <target> --yes`) — they execute through `swd` with the\n" +
			"same leases, Views, and audit trail in one step without manual JSON or View pagination.\n\n")
	}
	if g.Name == "sw-daemon" {
		b.WriteString(deviceDiagnosticsGuide)
	}
	b.WriteString("When calling capabilities directly, read the View that names your target, such as `sw mcp read machines` for a machine or\n" +
		"`sw mcp read contexts` for workspace contexts. Then call the capability with the target exactly as\n" +
		"the View shows it, and use `kernel.operation.note.v1` when recording a diagnostic or analytical conclusion (skip it for routine create/teardown steps):\n\n" +
		"```sh\nsw mcp read <view> --arg <name>=<value>\n" +
		"sw mcp call <capability> '<arguments>' --key <key>\n" +
		"sw mcp call kernel.operation.note.v1 '{\"operation\":\"<op_ID>\",\"revision\":0,\"text\":\"<conclusion>\"}' --key <key>\n```\n\n" +
		"Name an Intent key so a retry after a lost answer reads the same Operation. A delegated agent run adds\n" +
		"`--delegation <dec_ID>`, its grant's Decision, to every call and read. A long Operation returns as a task;\n" +
		"an ask you cannot answer waits for its person in the decisions queue, `sw mcp read decisions`.\n\n" +
		"A call's result names the Operation it ran: its text begins with the `op_` ID, and its `_meta` carries it\n" +
		"as `dev.fairlycertain.somewhere/operation`. Read it with `sw mcp read operation --arg operation=<op_ID>`, and name it\n" +
		"as the `operation` argument of an Operation Intent such as `kernel.operation.note.v1`, the note that records\n" +
		"your conclusion. Name by ID every Operation and evidence reference the note rests on, its own Operation\n" +
		"included.\n\n")
	if s.hasFastReads() {
		b.WriteString("Stateless fast-path reads (`workspace.capsule.v1`, `workspace.outline.v1`, `workspace.search.v1`,\n" +
			"`workspace.read.v1`, `workspace.list.v1`) are served outside any Operation when policy allows: they take no Lease,\n" +
			"commit nothing to the log, and return `dev.fairlycertain.somewhere/fast: true` in `_meta` with no `op_` ID.\n" +
			"They fall back to a recorded Operation only when policy requires a Decision.\n\n")
	}
	b.WriteString("A read's answer is in its result and in the View its guidance names. Read evidence a result links with\n" +
		"`sw mcp evidence <ref> --selector <pointer>`. A value in angle brackets is a placeholder: replace it\n" +
		"before you run the command.\n\n")

	if reads := s.daemonReads(); len(reads) > 0 {
		b.WriteString("## Views swd keeps current\n\n" +
			"swd reads these on its own schedule; read the View rather than call the read:\n\n")
		for _, r := range reads {
			fmt.Fprintf(&b, "- %s: %s (%s)\n", strings.Join(commands(viewsIn(r.Selection.UseWhen)), ", "), r.Summary, r.Capability)
		}
		b.WriteString("\n")
	}

	if len(shared) > 0 {
		b.WriteString("## Arguments these capabilities share\n\n")
		for _, name := range slices.Sorted(maps.Keys(shared)) {
			fmt.Fprintf(&b, "- `%s`: %s\n", name, readable(shared[name]))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Capabilities\n")
	if split {
		b.WriteString("\nEach capability's guidance, arguments and example are in its own file; read the one you call.\n\n")
		for _, r := range callable {
			path := References + "/" + r.Capability + ".md"
			fmt.Fprintf(&b, "- [`%s`](%s): %s\n", r.Capability, path, readable(r.Summary))
			var ref bytes.Buffer
			fmt.Fprintf(&ref, "# %s\n", r.Capability)
			section(&ref, r, shared)
			files[g.Name+"/"+path] = ref.Bytes()
		}
	} else {
		for _, r := range callable {
			fmt.Fprintf(&b, "\n### %s\n", r.Capability)
			section(&b, r, shared)
		}
	}
	files[g.Name+"/SKILL.md"] = b.Bytes()
	return files
}

// daemonReads are the skill's daemon-run read/observe rows whose guidance names the View to read.
func (s skill) daemonReads() []Row {
	var rows []Row
	for _, r := range s.rows {
		if r.daemonViewRead() {
			rows = append(rows, r)
		}
	}
	return rows
}

// section writes one capability: its summary, facts, guidance, prerequisites, arguments
// and example. An argument whose meaning is the skill's shared one is named without it.
func section(b *bytes.Buffer, r Row, shared map[string]string) {
	fmt.Fprintf(b, "\n%s\n\n", readable(r.Summary))
	facts := []string{"Effect: " + r.Effect}
	if r.WhenBusy != "" && r.WhenBusy != "reject" {
		facts = append(facts, "when busy: "+r.WhenBusy)
	}
	if r.Compensates != "" {
		facts = append(facts, "undone by "+r.Compensates)
	}
	if lf := leaseFact(r); lf != "" {
		facts = append(facts, lf)
	}
	if r.fastRead() {
		facts = append(facts, "stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision)")
	}
	fmt.Fprintf(b, "- %s.\n", strings.Join(facts, "; "))
	if r.Selection.UseWhen != "" {
		fmt.Fprintf(b, "- Use when: %s\n", readable(r.Selection.UseWhen))
	}
	if r.Selection.AvoidWhen != "" {
		fmt.Fprintf(b, "- Avoid when: %s\n", readable(r.Selection.AvoidWhen))
	}
	for _, p := range r.Prerequisites {
		line := "- Prerequisite, " + p.Name
		if p.Detail != "" {
			line += ": " + readable(p.Detail)
		} else {
			line += "."
		}
		b.WriteString(line + "\n")
	}
	if args := arguments(r, shared); len(args) > 0 {
		b.WriteString("- Arguments:\n")
		for _, a := range args {
			fmt.Fprintf(b, "  - %s\n", a)
		}
	}
	fmt.Fprintf(b, "\n```sh\nsw mcp call %s '%s' --key <key>\n```\n", r.Capability, shellQuoted(example(r)))
}

// schemaOf is a row's input schema: its members' types and which it requires.
type schemaOf struct {
	Properties map[string]struct {
		Type string `json:"type"`
	} `json:"properties"`
	Required []string `json:"required"`
}

func (r Row) schema() schemaOf {
	var doc schemaOf
	_ = json.Unmarshal(r.Schema, &doc)
	return doc
}

// leaseFact describes the Lease a capability acquires, distinguishing conditional workspace
// Leases that are only taken when exclusive_write: true is requested (such as workspace.run.v1).
func leaseFact(r Row) string {
	if len(r.Leases) == 0 {
		return ""
	}
	joined := strings.Join(r.Leases, " and ")
	if r.Capability == capability.WorkspaceRunV1 || hasExclusiveWriteOptIn(r) {
		return "holds a " + joined + " Lease only when `exclusive_write: true` (no Lease by default)"
	}
	return "holds a " + joined + " Lease"
}

func hasExclusiveWriteOptIn(r Row) bool {
	doc := r.schema()
	prop, ok := doc.Properties["exclusive_write"]
	return ok && prop.Type == "boolean" && !slices.Contains(doc.Required, "exclusive_write")
}

// arguments lists an input schema's members, required first and then by name: name, JSON
// type, whether required and what it means.
func arguments(r Row, shared map[string]string) []string {
	doc := r.schema()
	names := slices.Collect(maps.Keys(doc.Properties))
	sort.Slice(names, func(i, j int) bool {
		ri, rj := slices.Contains(doc.Required, names[i]), slices.Contains(doc.Required, names[j])
		if ri != rj {
			return ri
		}
		return names[i] < names[j]
	})
	var lines []string
	for _, name := range names {
		line := "`" + name + "`"
		if kind := doc.Properties[name].Type; kind != "" {
			line += " " + kind
		}
		if slices.Contains(doc.Required, name) {
			line += ", required"
		}
		if meaning := r.Arguments[name]; meaning != "" && meaning != shared[name] {
			line += ": " + readable(meaning)
		}
		lines = append(lines, line)
	}
	return lines
}

// example is a row's example arguments as compact JSON, each required argument it leaves
// out written as its placeholder.
func example(r Row) string {
	var arguments map[string]any
	if len(r.Example) > 0 {
		_ = json.Unmarshal(r.Example, &arguments)
	}
	if arguments == nil {
		// A capability with no example, its example null.
		arguments = map[string]any{}
	}
	for _, name := range r.schema().Required {
		if _, ok := arguments[name]; !ok {
			arguments[name] = placeholder(name)
		}
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(arguments)
	return strings.TrimSpace(b.String())
}

// placeholder is the value an example names for a required argument it leaves out: the
// Operation an Operation Intent is for as <op_ID>, as the skill's guidance names it, and any
// other argument by its name.
func placeholder(name string) string {
	if name == "operation" {
		return "<op_ID>"
	}
	return "<" + name + ">"
}

// shellQuoted is text inside single quotes: a single quote in it closes, escapes and
// reopens them.
func shellQuoted(text string) string { return strings.ReplaceAll(text, "'", `'\''`) }

// viewURI is a View named in Describe text: sw://views/<name>, its query up to the
// first space, comma, semicolon or closing parenthesis.
var viewURI = regexp.MustCompile(`sw://views/([a-z0-9_-]+)(\?[^\s,;)]*)?`)

// viewsIn are the View reads text names, as the commands that make them, in order.
func viewsIn(text string) []string {
	var reads []string
	for _, m := range viewURI.FindAllStringSubmatch(text, -1) {
		reads = append(reads, readCommand(m[1], strings.TrimRight(strings.TrimPrefix(m[2], "?"), ".")))
	}
	return reads
}

// readCommand is a View read as the sw mcp read that makes it, its arguments in the
// order the query names them.
func readCommand(view, query string) string {
	text := "sw mcp read " + view
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		}
		text += " --arg " + name + "=" + value
	}
	return text
}

// commands are reads as inline code.
func commands(reads []string) []string {
	out := make([]string, len(reads))
	for i, r := range reads {
		out[i] = "`" + r + "`"
	}
	return out
}

// readable is Describe text with each View it names written as the command that reads it.
func readable(text string) string {
	return viewURI.ReplaceAllStringFunc(text, func(uri string) string {
		trimmed := strings.TrimRight(uri, ".")
		m := viewURI.FindStringSubmatch(trimmed)
		return "`" + readCommand(m[1], strings.TrimPrefix(m[2], "?")) + "`" + uri[len(trimmed):]
	})
}

// yamlString is s as a double-quoted YAML scalar.
func yamlString(s string) string {
	text, _ := json.Marshal(s)
	return string(text)
}

// Write replaces the skills under dir with files: every skill directory is written afresh,
// and every one files do not name is removed, so nothing hand-written survives beside the
// output.
func Write(dir string, files map[string][]byte) error {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	for path, data := range files {
		target := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := atomicfile.Write(target, data, 0o644, 0o755); err != nil { /* #nosec G306 -- skills are installed world-readable */
			return err
		}
	}
	return nil
}

// Drift lists what differs between the skills in fsys at root and files: a changed or
// missing generated file, and any file the generator did not write.
func Drift(fsys fs.FS, root string, files map[string][]byte) ([]string, error) {
	var drift []string
	seen := map[string]bool{}
	err := fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(path, root+"/")
		seen[rel] = true
		want, ok := files[rel]
		if !ok {
			drift = append(drift, rel+": not generated; the embedded skills are only the generator's output")
			return nil
		}
		got, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			drift = append(drift, rel+": differs from the registry; run make skills")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for rel := range files {
		if !seen[rel] {
			drift = append(drift, rel+": missing; run make skills")
		}
	}
	sort.Strings(drift)
	return drift, nil
}

// Load reads the generated files as skills, as the embedded set loads them, for validation.
func Load(files map[string][]byte) ([]skills.Skill, error) {
	dir, err := os.MkdirTemp("", "forge-skills-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := Write(dir, files); err != nil {
		return nil, err
	}
	return skills.Load(os.DirFS(dir), ".")
}
