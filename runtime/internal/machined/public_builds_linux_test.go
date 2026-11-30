package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Pinned executable review, native VMs/storage and guest replies are declared
// components. The actual Unix/SQLite work, input spool, admission, transfer,
// execution and destruction owners run. This does not qualify a real build.
type publicBuildHostDouble struct {
	launchHost
	review    basework.Review
	companion []byte
	files     map[string][]byte
	opens     int
	runs      int
	receipt   *basework.Result
	open      func(context.Context, LaunchAttempt) (net.Conn, error)
}

func (h *publicBuildHostDouble) ReviewPublicBuild(_ context.Context, inputs basework.Inputs, retained string) (basework.Review, error) {
	if inputs.SHA256 != h.review.InputsSHA256 || retained != "" && retained != h.review.CompanionSHA256 {
		return basework.Review{}, ErrPublicBuild
	}
	return h.review, nil
}

func (h *publicBuildHostDouble) OpenPublicBuildCompanion(_ context.Context, sha string) (io.ReadCloser, int64, error) {
	if sha != h.review.CompanionSHA256 {
		return nil, 0, ErrPublicBuild
	}
	return io.NopCloser(bytes.NewReader(h.companion)), int64(len(h.companion)), nil
}

func (h *publicBuildHostDouble) OpenControl(ctx context.Context, a LaunchAttempt) (net.Conn, error) {
	h.opens++
	return h.open(ctx, a)
}

func publicBuildFixture(t *testing.T, profile string) (*Registry, BuilderStorage, *publicBuildHostDouble, basework.Inputs, string) {
	t.Helper()
	r, ordinary, physical, _, _, _, directory := networkedCanaryRegistry(t)
	failed, contacts := false, 0
	base := completeRestoreLaunch{physical}
	r.launcher = completeRestoreGuestHost(t, base, directory, &failed, &contacts)
	q := BuilderStorageRequest{Profile: profile, RequestID: strings.Repeat("a", 32), Spec: ordinary.Spec, Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}, {Key: "containers", CapacityBytes: 32 << 20}}}
	q.Spec.Name, q.Spec.CPUs, q.Spec.MemoryMiB = "public-build-fixture", 3, 768
	b, err := r.CreateBuilderStorage(t.Context(), q, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), b.Machine.ID, strings.Repeat("b", 32), b.ActorUID); err != nil {
		t.Fatal(err)
	}
	inputs := basework.Inputs{Payload: []byte("declared public metadata component")}
	sum := sha256.Sum256(inputs.Payload)
	inputs.SHA256 = hex.EncodeToString(sum[:])
	h := &publicBuildHostDouble{launchHost: base, companion: []byte("declared checked companion component"), files: map[string][]byte{}}
	companionSHA := sha256.Sum256(h.companion)
	network, err := r.NetworkInventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.review = basework.Review{Schema: 1, InputsSHA256: inputs.SHA256, BuildSHA256: strings.Repeat("c", 64), SourceSHA256: strings.Repeat("d", 64), CompanionSHA256: hex.EncodeToString(companionSHA[:]), Target: basework.Target{MachineID: b.Machine.ID, RootID: b.Root.ID, RootGUID: b.Root.GUID, GuestUser: b.Machine.GuestUser, GuestMachineID: strings.Repeat("e", 32), KernelRelease: b.Machine.KernelRelease, Platform: "linux-" + b.Machine.Architecture, URLHost: b.Machine.Spec.Name + "." + network.Resolver.Plan.Domain, HostAlias: network.Topology.Gateway}}
	for _, name := range []string{"plan/build-plan.json", "inputs/inputs.json", "inputs/input-plan.json", "inputs/provision.tar", "inputs/repo-000.bundle"} {
		data := []byte("declared public bytes for " + name)
		digest := sha256.Sum256(data)
		h.files[name] = data
		h.review.Files = append(h.review.Files, basework.File{Name: name, Bytes: int64(len(data)), SHA256: hex.EncodeToString(digest[:])})
		h.review.TotalBytes += int64(len(data))
	}
	h.open = func(_ context.Context, a LaunchAttempt) (net.Conn, error) {
		client, agent := net.Pipe()
		go publicBuildGuestReply(t, r, h, a, agent)
		return client, nil
	}
	r.launcher = h
	return r, b, h, inputs, directory
}

func publicBuildGuestReply(t *testing.T, r *Registry, h *publicBuildHostDouble, a LaunchAttempt, agent net.Conn) {
	t.Helper()
	defer func() { _ = agent.Close() }()
	_ = agent.SetDeadline(time.Now().Add(20 * time.Second))
	kind, frame, err := readStreamFrame(agent)
	var request guestcontrol.Request
	if err != nil || kind != 1 || json.Unmarshal(frame, &request) != nil || request.ExpectedBootID != a.Process.GuestBootID || request.Method != "exec" {
		t.Error("public operation lost actual boot admission", err)
		return
	}
	ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "declared-public-agent", BootID: a.Process.GuestBootID})
	if err := writeStreamFrame(agent, 7, ready); err != nil {
		return
	}
	var input bytes.Buffer
	for {
		kind, frame, err = readStreamFrame(agent)
		if err != nil {
			return
		}
		if kind == 3 {
			break
		}
		if kind != 2 || input.Len()+len(frame) > 2<<20 {
			t.Error("unexpected public input frame", kind)
			return
		}
		_, _ = input.Write(frame)
	}
	var response any
	switch {
	case reflect.DeepEqual(request.Argv, []string{"/usr/bin/python3", "-I", "-c", publicBuilderFactsProgram}):
		if request.User != h.review.Target.GuestUser || input.Len() != 0 {
			t.Error("fixed facts acquired caller input or root access")
			return
		}
		response = map[string]string{"user": h.review.Target.GuestUser, "machine_id": h.review.Target.GuestMachineID, "kernel": h.review.Target.KernelRelease}
	case len(request.Argv) == 10 && request.Argv[1] == "internal" && request.Argv[2] == "receive-file":
		prefix := filepath.Join("/home", h.review.Target.GuestUser, ".cache", "somewhere", "base-builds", h.review.BuildSHA256) + "/"
		name := strings.TrimPrefix(request.Argv[3], prefix)
		data, exists := h.files[name]
		digest := sha256.Sum256(data)
		if !exists || request.User != h.review.Target.GuestUser || !bytes.Equal(data, input.Bytes()) || request.Argv[5] != strconv.Itoa(len(data)) || request.Argv[7] != hex.EncodeToString(digest[:]) || request.Argv[9] != "400" {
			t.Error("file operation accepted an unreviewed target, account or payload", request.Argv)
			return
		}
	case reflect.DeepEqual(request.Argv, []string{"/usr/bin/python3", "-I", "-c", publicBuildDeliveryProgram}):
		line, binary, found := bytes.Cut(input.Bytes(), []byte{'\n'})
		var header struct {
			Envelope    basework.Envelope `json:"envelope"`
			BinaryBytes int64             `json:"binary_bytes"`
			GuestBootID string            `json:"guest_boot_id"`
		}
		if !found || json.Unmarshal(line, &header) != nil || header.Envelope.Validate() != nil || request.User != "root" || header.BinaryBytes != int64(len(binary)) || !bytes.Equal(binary, h.companion) || header.GuestBootID != a.Process.GuestBootID || !reflect.DeepEqual(header.Envelope.Review, h.review) {
			t.Error("companion pin lost selected bytes or source scope")
			return
		}
		response = map[string]string{"build_id": header.Envelope.BuildID, "inputs_sha256": h.review.InputsSHA256, "companion_sha256": h.review.CompanionSHA256, "guest_boot_id": a.Process.GuestBootID}
	case len(request.Argv) == 6 && request.Argv[1] == "internal" && request.Argv[2] == "execute-public-base-build":
		id := request.Argv[3]
		if request.User != "root" || request.Argv[0] != filepath.Join("/var/lib/forge-base-build", id, "forge") || request.Argv[4] != "--expected-boot-id" || request.Argv[5] != a.Process.GuestBootID || input.Len() != 0 {
			t.Error("execution accepted an unbound executable, account or input")
			return
		}
		var count int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM public_base_build_runs x JOIN public_base_builds w ON w.id=x.build_id WHERE x.build_id=? AND x.attempt_id=? AND w.stage='building'", id, a.ID).Scan(&count); err != nil || count != 1 {
			t.Error("build execution preceded durable boot intent", count, err)
			return
		}
		h.runs++
		if h.receipt == nil {
			// Exercise the full one-MiB producer-receipt transport contract.
			// Its contents remain a declared component, not a real build.
			receipt := bytes.Repeat([]byte{'r'}, 1<<20)
			digest := sha256.Sum256(receipt)
			h.receipt = &basework.Result{Schema: 1, InputsSHA256: h.review.InputsSHA256, BuildSHA256: h.review.BuildSHA256, ResultSHA256: hex.EncodeToString(digest[:]), Receipt: receipt, GuestBootID: a.Process.GuestBootID, StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC()}
		}
		response = h.receipt
	default:
		t.Error("public owner selected an unknown guest command", request.Argv)
		return
	}
	if response != nil {
		raw, _ := json.Marshal(response)
		for len(raw) > 0 {
			size := min(len(raw), 32<<10)
			if writeStreamFrame(agent, 4, raw[:size]) != nil {
				return
			}
			raw = raw[size:]
		}
	}
	_ = writeStreamFrame(agent, 6, []byte("0"))
}

func TestPublicBuildUnixExcludesUnrestrictedAccessAndRecoversCheckedWork(t *testing.T) {
	t.Parallel()
	r, builder, host, inputs, directory := publicBuildFixture(t, ReusableBuilderProfile)
	defer func() { _ = r.Close() }()
	launches, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range launches {
		if a.MachineID != builder.Machine.ID || a.Stage != "running" {
			continue
		}
		if builderBootArgument(a.Plan, "sw.builder_profile=") != ReusableBuilderProfile {
			t.Fatal("ready reusable builder boot lost its protected profile")
		}
		for _, unit := range builderStorageProfile.MaskedUnits {
			masked := strings.Contains(" "+strings.Join(builderBootArguments(a.Plan), " ")+" ", " systemd.mask="+unit+" ")
			if masked == strings.HasPrefix(unit, "postgresql") {
				t.Fatal("ready reusable boot must stop container services and permit PostgreSQL", unit)
			}
		}
	}
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	for _, open := range []func(context.Context, string) (net.Conn, error){client.OpenGuestControl, client.OpenCredentialControl} {
		if connection, err := open(t.Context(), builder.Machine.ID); err == nil {
			_ = connection.Close()
			t.Fatal("reusable builder accepted unrestricted access")
		}
	}
	if host.opens != 0 {
		t.Fatal("refused access contacted the protected guest")
	}
	q := PublicBuildRequest{RequestID: strings.Repeat("1", 32), MachineID: builder.Machine.ID, StorageLayoutID: builder.LayoutID, Inputs: inputs}
	transport := client.http.Transport
	for _, capability := range []string{publicBuildCapability, reusableImageCapability} {
		client.http.Transport = withoutRuntimeCapability(transport, capability)
		if _, err := client.ReservePublicBuild(t.Context(), q); err == nil || host.opens != 0 {
			t.Fatal("older service admitted reusable work", capability, err)
		}
	}
	client.http.Transport = transport
	if _, err := r.PublicBuilderFacts(t.Context(), builder.Machine.ID, builder.LayoutID, builder.ActorUID+1); err == nil || host.opens != 0 {
		t.Fatal("another actor contacted the reusable guest", err)
	}
	if _, err := client.PublicBuilderFacts(t.Context(), builder.Machine.ID, strings.Repeat("0", 32)); err == nil || host.opens != 0 {
		t.Fatal("foreign layout contacted the reusable guest", err)
	}
	if err := client.request(t.Context(), http.MethodPost, "/v1/public-base-builds", map[string]any{"request_id": q.RequestID, "machine_id": q.MachineID, "storage_layout_id": q.StorageLayoutID, "inputs": q.Inputs, "result": map[string]bool{"success": true}}, nil); err == nil || host.opens != 0 {
		t.Fatal("caller supplied a public build receipt", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_public_file_plan BEFORE INSERT ON public_base_build_files WHEN NEW.position=2 BEGIN SELECT RAISE(ABORT,'file plan unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReservePublicBuild(t.Context(), q); err == nil {
		t.Fatal("partial fixed file plan was acknowledged")
	}
	var partial int
	if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM public_base_builds)+(SELECT count(*) FROM public_base_build_files)").Scan(&partial); err != nil || partial != 0 {
		t.Fatal("failed reservation retained a partial plan", partial, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_public_file_plan"); err != nil {
		t.Fatal(err)
	}
	work, err := client.ReservePublicBuild(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	opens := host.opens
	if replay, err := client.ReservePublicBuild(t.Context(), q); err != nil || !reflect.DeepEqual(replay, work) || host.opens != opens {
		t.Fatal("reservation replay changed work or contacted the guest", err)
	}
	different := q
	different.RequestID = strings.Repeat("3", 32)
	if _, err := client.ReservePublicBuild(t.Context(), different); err == nil || host.opens != opens {
		t.Fatal("fresh builder admitted a second public build", err)
	}
	if items, err := r.PublicBuilds(t.Context(), builder.ActorUID+1); err != nil || len(items) != 0 {
		t.Fatal("another actor saw public work", err)
	}
	if err := client.request(t.Context(), http.MethodPost, "/v1/public-base-builds/"+work.ID+"/run", map[string]any{"argv": []string{"/bin/sh"}}, nil); err == nil || host.opens != opens {
		t.Fatal("typed execution accepted caller arguments", err)
	}
	if _, err := client.RunPublicBuild(t.Context(), work.ID); err == nil || host.runs != 0 {
		t.Fatal("build crossed incomplete public input acknowledgements")
	}
	opens = host.opens
	if _, err := r.TransferPublicBuildFile(t.Context(), work.ID, 0, io.NopCloser(strings.NewReader("private wrong bytes")), work.ActorUID); err == nil || host.opens != opens {
		t.Fatal("unapproved bytes reached a guest", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(directory, ".public-build-input-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatal("failed anonymous spool retained host files", leftovers, err)
	}
	if _, err := client.PinPublicBuild(t.Context(), work.ID); err != nil {
		t.Fatal(err)
	}
	for i, spec := range work.Review.Files {
		local := filepath.Join(t.TempDir(), "source")
		if err := os.WriteFile(local, host.files[spec.Name], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := client.TransferPublicBuildFile(t.Context(), work, i, local); err != nil {
			t.Fatal("fixed public transfer failed", spec.Name, err)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_public_result BEFORE UPDATE ON public_base_builds WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'public result unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RunPublicBuild(t.Context(), work.ID); err == nil || host.runs != 1 {
		t.Fatal("failed result acknowledgement did not reach actual execution owner", err, host.runs)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_public_result"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopMachine(t.Context(), builder.Machine.ID, false); err != nil {
		t.Fatal("unfinished public work prevented cold stop", err)
	}
	if _, err := client.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("4", 32)); err != nil {
		t.Fatal("unfinished public work prevented recovery on a new boot", err)
	}
	complete, err := client.RunPublicBuild(t.Context(), work.ID)
	if err != nil || complete.Result == nil || host.runs != 2 {
		t.Fatal("retained guest result did not recover", err)
	}
	opens = host.opens
	if _, err := client.RunPublicBuild(t.Context(), work.ID); err != nil || host.opens != opens {
		t.Fatal("completed replay contacted a guest", err)
	}
	if _, err := client.DestroyMachine(t.Context(), builder.Machine.ID, strings.Repeat("2", 32), false); err != nil {
		t.Fatal("public work prevented checked builder destruction", err)
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	client = registryTestClient(t, r)
	again, err := client.RunPublicBuild(t.Context(), work.ID)
	if err != nil || !reflect.DeepEqual(again, complete) {
		t.Fatal("retired work replay changed evidence or required native effects", err)
	}
	items, err := client.PublicBuilds(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], complete) {
		t.Fatal("passive work read lost retained proof", err)
	}
	// Simulate damaged metadata with a syntactically valid, retained launch
	// parent. Its actual boot differs from the claimed execution boot. A count
	// of matching receipt strings must not certify this graph after reopen.
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER immutable_public_build_run; UPDATE public_base_build_runs SET attempt_id=? WHERE build_id=? AND guest_boot_id=?", builder.Boots[0].AttemptID, work.ID, complete.Result.GuestBootID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RunPublicBuild(t.Context(), work.ID); err == nil {
		t.Fatal("ready replay accepted a receipt detached from its actual launch boot")
	}
}

func TestPublicBuildDestructionCancelsInputBeforeResourceCleanup(t *testing.T) {
	t.Parallel()
	r, builder, host, inputs, directory := publicBuildFixture(t, ReusableBuilderProfile)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	work, err := client.ReservePublicBuild(t.Context(), PublicBuildRequest{RequestID: strings.Repeat("1", 32), MachineID: builder.Machine.ID, StorageLayoutID: builder.LayoutID, Inputs: inputs})
	if err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	done := make(chan error, 1)
	go func() {
		_, err := r.TransferPublicBuildFile(t.Context(), work.ID, 0, reader, work.ActorUID)
		done <- err
	}()
	// A completed pipe write proves the real spool owns the input, while its
	// next read remains blocked. Destruction must close it and join that owner.
	if _, err := writer.Write(host.files[work.Review.Files[0].Name][:1]); err != nil {
		t.Fatal(err)
	}
	opens := host.opens
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := client.DestroyMachine(ctx, builder.Machine.ID, strings.Repeat("2", 32), false); err != nil {
		t.Fatal("destruction did not join the cancelled input owner", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled partial input acquired an acknowledgement")
		}
	case <-ctx.Done():
		t.Fatal("destruction failed to finish its public input worker")
	}
	files, err := client.PublicBuildFiles(t.Context(), work.ID)
	if err != nil || files[0].AttemptID != "" || host.opens != opens {
		t.Fatal("cancelled spool contacted the guest or changed transfer evidence", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(directory, ".public-build-input-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatal("cancelled input retained a host spool", leftovers, err)
	}
}
