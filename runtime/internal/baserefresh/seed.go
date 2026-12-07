package baserefresh

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcredentials"
	"github.com/fairly-certain/somewhere/runtime/internal/instanceenv"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// RetainedSettings selects imported data reuse. It cannot enter public build
// or QA data owners. Public publications require their separately typed path.
type RetainedSettings struct {
	GuestDocument   string                      `json:"guest_document"`
	GenerationID    string                      `json:"generation_id"`
	ExplicitConfig  string                      `json:"explicit_config,omitempty"`
	Revisions       []baseinputs.RemoteRevision `json:"revisions"`
	ProvisionSHA256 string                      `json:"provision_sha256"`
	BuildPlan       []baseinputs.RefreshTarget  `json:"build_plan"`
}

type seedProgress struct {
	ToolchainSHA256 string                      `json:"toolchain_sha256,omitempty"`
	Unchanged       bool                        `json:"unchanged,omitempty"`
	Clone           *machined.GenerationClone   `json:"clone,omitempty"`
	SmokeClone      *machined.GenerationClone   `json:"smoke_clone,omitempty"`
	Generation      *machined.DiskGeneration    `json:"generation,omitempty"`
	Repositories    []baseinputs.RemoteRevision `json:"repositories,omitempty"`
	Installed       []baseinputs.Revision       `json:"installed,omitempty"`
	Builds          []baseinputs.BuildReceipt   `json:"builds,omitempty"`
	Manifest        *Manifest                   `json:"manifest,omitempty"`
}

type seedOperator struct{ operator }

//go:embed seed_guest.py
var seedGuest string

func newSeedIntent(ctx context.Context, settings Settings) (intent, error) {
	if runtime.GOOS != "linux" || settings.Builder.CPUs == 0 || settings.Builder.CPUs > 32 || settings.Builder.MemoryMiB < 128 || settings.Builder.MemoryMiB > 1048576 {
		return intent{}, errors.New("retained seed refresh requires a local Linux source and concrete resource limits")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return intent{}, err
	}
	selection := Selection{Home: home, ExplicitConfig: settings.Retained.ExplicitConfig}
	resolved, err := selection.configuration()
	if err != nil {
		return intent{}, err
	}
	cfg := resolved.Config
	if settings.Socket != cfg.Firecracker.Socket {
		return intent{}, errors.New("retained refresh must use the persistently configured local runtime socket")
	}
	client := machined.NewClient(settings.Socket)
	defer client.Close()
	id, kind, err := selectedGeneration(ctx, client, cfg)
	if err != nil {
		return intent{}, err
	}
	if kind != "imported" || id != settings.Retained.GenerationID {
		return intent{}, errors.New("code-only reuse requires the selected imported generation; public data reuse is unsupported (rerun with --refresh-db to refresh a public application base)")
	}
	if _, err := selection.persistentConfiguration(); err != nil {
		return intent{}, err
	}
	generations, err := client.DiskGenerations(ctx)
	if err != nil {
		return intent{}, err
	}
	if !slices.ContainsFunc(generations, func(g machined.DiskGeneration) bool {
		return g.ID == id && g.Stage == "ready" && g.SuspensionID == "" && g.SealID == "" && g.Machine.Spec.GenerationID == "" && (g.Machine.Spec.Purpose == "" || g.Machine.Spec.Purpose == machined.GenerationClonePurpose)
	}) {
		return intent{}, errors.New("selected source is not an available complete imported generation")
	}
	observed, err := client.ObserveMachines(ctx)
	if err != nil {
		return intent{}, err
	}
	for _, item := range observed.Machines {
		name := item.Machine.Spec.Name
		if (item.Machine.Spec.Purpose == machined.BaseBuilderPurpose || strings.HasPrefix(name, "seed-refresh-") || strings.HasPrefix(name, "seed-smoke-")) && item.Retirement == nil && item.State != "stopped" {
			return intent{}, errors.New("another base refresh machine is active or unavailable; inspect and stop it before starting a new operation")
		}
	}
	revisions, err := baseinputs.ObserveDefaults(ctx, settings.GitLabURL)
	if err != nil {
		return intent{}, err
	}
	for _, r := range revisions {
		if r.Error != "" {
			return intent{}, fmt.Errorf("resolve %s: %s", r.Path, r.Error)
		}
	}
	settings.Retained.Revisions = revisions
	settings.Retained.ProvisionSHA256, err = baseinputs.ProvisionDigest()
	if err != nil {
		return intent{}, err
	}
	previous, err := ReadSummary(home, id, "imported", time.Hour)
	if err != nil {
		return intent{}, err
	}
	toolchains := "unknown until the private clone is inspected"
	var receipts []baseinputs.BuildReceipt
	var changed []string
	if previous.Manifest != nil {
		receipts = previous.Manifest.Builds
		toolchains = previous.Manifest.ToolchainSHA256
		for _, r := range revisions {
			i := slices.IndexFunc(previous.Manifest.Repositories, func(v baseinputs.RemoteRevision) bool { return v.Path == r.Path })
			if i < 0 || previous.Manifest.Repositories[i].Revision != r.Revision {
				changed = append(changed, r.Path)
			}
		}
	} else {
		for _, r := range revisions {
			changed = append(changed, r.Path)
		}
	}
	settings.Retained.BuildPlan = baseinputs.PlanRefreshBuilds(revisions, changed, refreshEnvironment(toolchains), receipts, nil)
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return intent{}, err
	}
	value := intent{Schema: 2, ID: hex.EncodeToString(random[:]), Settings: settings}
	value.Settings.Builder.Name = "seed-refresh-" + value.ID[:12]
	return value, nil
}

func (o *seedOperator) state() *seedProgress {
	if o.progress.Seed == nil {
		o.progress.Seed = &seedProgress{}
	}
	return o.progress.Seed
}

func (o *seedOperator) source(ctx context.Context) error {
	var revisions []baseinputs.RemoteRevision
	if err := readJSON(o.operation, "revisions.json", 0o400, &revisions); errors.Is(err, os.ErrNotExist) {
		revisions = o.intent.Settings.Retained.Revisions
		for _, r := range revisions {
			if r.Error != "" {
				return fmt.Errorf("resolve %s: %s", r.Path, r.Error)
			}
		}
		if err := writeJSON(o.operation, "revisions.json", 0o400, revisions, false); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	o.state().Repositories = revisions
	previous, err := ReadSummary(o.home, o.intent.Settings.Retained.GenerationID, "imported", time.Hour)
	if err != nil {
		return err
	}
	if m := previous.Manifest; m != nil && m.CompanionSHA256 == o.intent.Settings.CompanionSHA256 && m.ProvisionSHA256 == o.intent.Settings.Retained.ProvisionSHA256 && len(m.Repositories) == len(revisions) && len(m.Builds) > 0 {
		same := true
		for i, r := range revisions {
			if m.Repositories[i].Revision != r.Revision {
				same = false
			}
		}
		outputs := map[string]string{}
		for _, r := range m.Builds {
			outputs[r.Target] = r.Output
		}
		for _, target := range baseinputs.PlanRefreshBuilds(revisions, nil, refreshEnvironment(m.ToolchainSHA256), m.Builds, outputs) {
			if target.Action != "reuse" {
				same = false
			}
		}
		if same {
			o.state().Unchanged = true
			for _, phase := range []string{"storage", "build", "data", "seal", "verify", "publish"} {
				o.progress.Done[phase] = true
			}
		}
	}
	return nil
}

func (o *seedOperator) storage(ctx context.Context) error {
	c, err := o.client.CloneDiskGeneration(ctx, machined.GenerationCloneRequest{RequestID: o.request("seed-clone"), GenerationID: o.intent.Settings.Retained.GenerationID,
		Name: o.intent.Settings.Builder.Name, CPUs: o.intent.Settings.Builder.CPUs, MemoryMiB: o.intent.Settings.Builder.MemoryMiB})
	if err != nil {
		return err
	}
	o.state().Clone = &c
	return nil
}

func (o *seedOperator) execute(ctx context.Context, id, user string, args ...string) ([]byte, error) {
	connection, err := o.client.OpenGuestControl(ctx, id)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: user, Argv: args}, guestcontrol.Streams{Output: &output, Error: o.output})
	if err == nil && result.ExitCode != 0 {
		err = fmt.Errorf("refresh guest command failed with status %d", result.ExitCode)
	}
	return output.Bytes(), err
}

func (o *seedOperator) guest(ctx context.Context, id, user, action string, rows any) ([]byte, error) {
	encoded, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	return o.execute(ctx, id, user, "/usr/bin/python3", "-I", "-c", seedGuest, action, string(encoded))
}

func (o *seedOperator) start(ctx context.Context, c machined.GenerationClone, phase string) error {
	// Ordinary cold lifecycle retries retain the boot request until positive
	// inactivity allows the journal's next boot epoch.
	key := o.request(fmt.Sprintf("%s-start-%d", phase, o.progress.BuilderBootEpoch))
	launches, err := o.client.Launches(ctx)
	if err != nil {
		return err
	}
	for _, a := range launches {
		if a.RequestID == key && (a.Stage == "stopped" || a.Stage == "exited" || a.Stage == "failed") {
			o.progress.BuilderBootEpoch++
			if err := o.save(); err != nil {
				return err
			}
			key = o.request(fmt.Sprintf("%s-start-%d", phase, o.progress.BuilderBootEpoch))
			break
		}
	}
	_, err = o.client.StartMachine(ctx, c.Machine.ID, key)
	return err
}

func (o *seedOperator) installBundle(ctx context.Context, c machined.GenerationClone) error {
	digest, err := baseinputs.ProvisionDigest()
	if err != nil || digest != o.intent.Settings.Retained.ProvisionSHA256 {
		return errors.Join(errors.New("restore the original refresh provisioning bundle before resuming"), err)
	}
	if err := o.checkedCompanion(); err != nil {
		return err
	}
	home := "/home/" + c.Machine.GuestUser
	if err := o.client.PushFile(ctx, c.Machine.ID, o.intent.Settings.Companion, home+"/.local/bin/somewhere", 0o755); err != nil {
		return err
	}
	if _, err := o.execute(ctx, c.Machine.ID, c.Machine.GuestUser, "/bin/sh", "-c", `ln -sf "$HOME/.local/bin/somewhere" "$HOME/.local/bin/sw"`); err != nil {
		return err
	}
	configuration := o.directory("guest-config.toml")
	if err := os.WriteFile(configuration, []byte(o.intent.Settings.Retained.GuestDocument), 0o600); err != nil { //nolint:forbidigo // debt(files): writes the seed's guest-config.toml
		return err
	}
	if err := o.client.PushFile(ctx, c.Machine.ID, configuration, home+"/.config/somewhere/config.toml", 0o600); err != nil {
		return err
	}
	directory := o.directory("provision")
	if err := fs.WalkDir(assets.ProvisionBundle, "provision", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel("provision", name)
		if err != nil {
			return err
		}
		target := filepath.Join(directory, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		data, err := assets.ProvisionBundle.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600) //nolint:forbidigo // debt(files): writes a seed bundle file
	}); err != nil {
		return err
	}
	if err := o.client.PushDirectory(ctx, c.Machine.ID, directory, home+"/.local/share/somewhere/seed-refresh-provision"); err != nil {
		return err
	}
	_, err = o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "guides", nil)
	return err
}

func (o *seedOperator) build(ctx context.Context) error {
	c := o.state().Clone
	if c == nil {
		return errors.New("refresh clone receipt is missing")
	}
	if err := o.start(ctx, *c, "builder"); err != nil {
		return err
	}
	if err := o.step(ctx, "seed-identity", func() error {
		if _, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "identity", nil); err != nil {
			return err
		}
		_, err := instanceenv.Configure(ctx, o.client, c.Machine.ID)
		return err
	}); err != nil {
		return err
	}
	if err := o.step(ctx, "seed-companion", func() error { return o.installBundle(ctx, *c) }); err != nil {
		return err
	}
	rows := o.state().Repositories
	if err := o.step(ctx, "seed-installed", func() error {
		raw, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "inspect", rows)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, &o.state().Installed)
	}); err != nil {
		return err
	}
	for _, row := range rows {
		index := slices.IndexFunc(o.state().Installed, func(r baseinputs.Revision) bool { return r.Path == row.Path })
		if index < 0 {
			return errors.New("incomplete source repository inspection")
		}
		if o.state().Installed[index].Commit == row.Commit && o.state().Installed[index].Branch == row.Branch {
			continue
		}
		installed := o.state().Installed[index].Commit
		if err := o.step(ctx, "repository-"+row.Path, func() error {
			bundle, err := baseinputs.ExportRefreshRevision(ctx, gitmirror.DefaultStore(o.home, o.intent.Settings.GitLabURL), o.directory("."), row.Revision, installed)
			if err != nil {
				return err
			}
			remote := "/home/" + c.Machine.GuestUser + "/.local/state/somewhere/seed-refresh-update.bundle"
			if err := o.client.PushFile(ctx, c.Machine.ID, bundle, remote, 0o600); err != nil {
				return err
			}
			_, err = o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "update", []map[string]string{{"path": row.Path, "url": row.URL, "branch": row.Branch, "commit": row.Commit, "bundle": remote}})
			return err
		}); err != nil {
			return err
		}
	}
	if err := o.buildTargets(ctx, *c); err != nil {
		return err
	}

	_, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "verify", rows)
	return err
}

func (o *seedOperator) data(ctx context.Context) error {
	c := o.state().Clone
	if _, err := o.execute(ctx, c.Machine.ID, c.Machine.GuestUser, "sudo", "-n", "systemctl", "start", "postgresql@16-main"); err != nil {
		return err
	}
	data, err := o.execute(ctx, c.Machine.ID, c.Machine.GuestUser, "sudo", "-n", "-u", "postgres", "psql", "-d", "postgres", "-Atqc", "SELECT 1 WHERE EXISTS (SELECT FROM pg_tables WHERE schemaname='public')")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(data)) != "1" {
		return errors.New("source has no usable prepared database; code-only reuse cannot load seed data")
	}
	return nil
}

func (o *seedOperator) smoke(ctx context.Context, c machined.GenerationClone) error {
	_, err := o.execute(ctx, c.Machine.ID, c.Machine.GuestUser, "/bin/sh", "-c", `test "$(cat /etc/somewhere/role 2>/dev/null)" = guest && ("$HOME/.local/bin/somewhere" --version >/dev/null 2>&1 || /usr/local/bin/somewhere --version >/dev/null 2>&1) && (! systemctl list-unit-files postgresql@16-main.service >/dev/null 2>&1 || sudo -n systemctl start postgresql@16-main)`)
	return err
}

func (o *seedOperator) seal(ctx context.Context) error {
	c := o.state().Clone
	if !o.progress.Done["seed-cleanup"] {
		if err := o.start(ctx, *c, "builder"); err != nil {
			return err
		}
	}
	if err := o.step(ctx, "seed-smoke", func() error { return o.smoke(ctx, *c) }); err != nil {
		return err
	}
	if err := o.step(ctx, "seed-cleanup", func() error {
		home := "/home/" + c.Machine.GuestUser
		for _, directory := range []string{home, "/root"} {
			if _, err := o.execute(ctx, c.Machine.ID, "root", append([]string{"/bin/rm", "-f", "--"}, guestcredentials.Copies(directory)...)...); err != nil {
				return err
			}
		}
		proxy := net.JoinHostPort(o.intent.Settings.Gateway.BridgeAddress, strconv.Itoa(o.intent.Settings.Gateway.SocksPort))
		forward, err := gateway.NPMRouting(gateway.ModeForward, proxy)
		if err != nil {
			return err
		}
		publicDirect := []string{}
		for _, line := range strings.Split(string(forward), "\n") {
			if !strings.HasPrefix(line, "https-proxy=") && !strings.HasPrefix(line, "proxy=") {
				publicDirect = append(publicDirect, line)
			}
		}
		if _, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "routing", []string{"", string(forward), strings.Join(publicDirect, "\n")}); err != nil {
			return err
		}
		for _, check := range guestcredentials.BaseChecks(c.Machine.GuestUser) {
			if output, err := o.execute(ctx, c.Machine.ID, "root", append([]string{check.Name}, check.Args...)...); err != nil {
				return fmt.Errorf("base credential check at %s: %w", strings.TrimSpace(string(output)), err)
			}
		}
		if _, err := o.execute(ctx, c.Machine.ID, c.Machine.GuestUser, "/bin/rm", "-f", "--", home+"/.local/state/somewhere/seed-refresh-update.bundle", home+"/.local/state/somewhere/seed-source-machine.env"); err != nil {
			return err
		}
		_, err = o.execute(ctx, c.Machine.ID, c.Machine.GuestUser, "/bin/bash", home+"/.local/share/somewhere/seed-refresh-provision/guest/provision-apple.sh", "quiesce", "")
		return err
	}); err != nil {
		return err
	}
	if _, err := o.client.StopMachine(ctx, c.Machine.ID, false); err != nil {
		return err
	}
	g, err := o.client.CheckpointStorage(ctx, c.Machine.ID, machined.DiskGenerationRequest{RequestID: o.request("seed-capture"), LayoutID: c.LayoutID})
	if err == nil {
		o.state().Generation = &g
	}
	return err
}

func (o *seedOperator) verify(ctx context.Context) error {
	g := o.state().Generation
	if g == nil {
		return errors.New("candidate generation is missing")
	}
	c, err := o.client.CloneDiskGeneration(ctx, machined.GenerationCloneRequest{RequestID: o.request("seed-smoke-clone"), GenerationID: g.ID, Name: "seed-smoke-" + o.intent.ID[:12], CPUs: o.intent.Settings.Builder.CPUs, MemoryMiB: o.intent.Settings.Builder.MemoryMiB})
	if err != nil {
		return err
	}
	o.state().SmokeClone = &c
	if err := o.save(); err != nil {
		return err
	}
	if err := o.start(ctx, c, "smoke"); err != nil {
		return err
	}
	if _, err := instanceenv.Configure(ctx, o.client, c.Machine.ID); err != nil {
		return err
	}
	if _, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "verify", o.state().Repositories); err != nil {
		return err
	}
	if err := o.smoke(ctx, c); err != nil {
		return err
	}
	_, err = o.client.StopMachine(ctx, c.Machine.ID, false)
	return err
}

func (o *seedOperator) publish(ctx context.Context) error {
	if o.state().Manifest == nil {
		g := o.state().Generation
		var identity bytes.Buffer
		_, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: o.intent.Settings.Companion, Args: []string{"version", "--output", "json"}, Stdout: &identity})
		if err != nil {
			return err
		}
		var baked version.Info
		if err := json.Unmarshal(identity.Bytes(), &baked); err != nil {
			return err
		}
		o.state().Manifest = &Manifest{Schema: 1, GenerationID: g.ID, Parent: o.intent.Settings.Retained.GenerationID, RefreshedAt: g.CreatedAt,
			Repositories: o.state().Repositories, Builds: o.state().Builds, CompanionSHA256: o.intent.Settings.CompanionSHA256, SwVersion: baked.Version + " (" + baked.Commit + ")", ProvisionSHA256: o.intent.Settings.Retained.ProvisionSHA256, ToolchainSHA256: o.state().ToolchainSHA256,
			Database: DatabaseProvenance{Policy: "reuse", CapturedAt: g.CreatedAt, SourceGeneration: o.intent.Settings.Retained.GenerationID, Engine: "postgresql", Schema: "public"}, SmokeCheck: "passed"}
		parent, err := ReadSummary(o.home, o.intent.Settings.Retained.GenerationID, "imported", time.Hour)
		if err != nil {
			return err
		}
		if parent.Manifest != nil {
			o.state().Manifest.Database.LoadedAt = parent.Manifest.Database.LoadedAt
		}
		if err := o.save(); err != nil {
			return err
		}
	}
	if err := SaveManifest(o.home, *o.state().Manifest); err != nil {
		return err
	}
	return (Selection{Home: o.home, ExplicitConfig: o.intent.Settings.Retained.ExplicitConfig}).Promote(ctx, o.intent.Settings.Retained.GenerationID, o.state().Generation.ID)
}

func (o *seedOperator) result(ctx context.Context) (Result, error) {
	result := o.workspace.result(false)
	return result, ctx.Err()
}
