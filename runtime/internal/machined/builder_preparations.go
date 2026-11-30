package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcredentials"
)

//go:embed builder_prepare.py
var builderPreparationSource string

var builderPreparationProgram = withGuestServices("FORGE_SEAL_STORAGE_PROFILE = " + builderStorageProfileJSON + "\nFORGE_EMPTY_SYSTEM_CONTAINER_POLICY = \"" + emptySystemContainerPolicy + "\"\nFORGE_EMPTY_CONTAINER_POLICY = \"" + emptyContainerStoresV2 + "\"\n" + builderPreparationSource)

var ErrBuilderPreparation = errors.New("builder guest preparation is incomplete; keep the sealing reservation and inspect its bound guest")

const builderPreparationColumns = "reservation_id,stage,record,(SELECT record FROM builder_seal_reservations WHERE id=builder_seal_preparations.reservation_id)"
const builderPreparationTimeout = 3 * time.Minute
const applicationBuilderPreparationTimeout = 30 * time.Minute

// GuestPreparationBinding identifies one fixed recipe on one reserved boot.
// Host storage identities are supplied by the checked runtime, not discovered
// or selected by guest code. Guest boot identity is independently checked.
type GuestPreparationBinding struct {
	ContainerPolicy string `json:"container_policy,omitempty" yaml:"container_policy,omitempty"`
	ReservationID   string `json:"reservation_id" yaml:"reservation_id"`
	MachineID       string `json:"machine_id" yaml:"machine_id"`
	RootID          string `json:"root_id" yaml:"root_id"`
	RootGUID        string `json:"root_guid" yaml:"root_guid"`
	AttemptID       string `json:"attempt_id" yaml:"attempt_id"`
	HostBootID      string `json:"host_boot_id" yaml:"host_boot_id"`
	GuestBootID     string `json:"guest_boot_id" yaml:"guest_boot_id"`
	InvocationID    string `json:"invocation_id" yaml:"invocation_id"`
	GuestUser       string `json:"guest_user" yaml:"guest_user"`
	StorageLayoutID string `json:"storage_layout_id,omitempty" yaml:"storage_layout_id,omitempty"`
	StorageSHA256   string `json:"storage_sha256,omitempty" yaml:"storage_sha256,omitempty"`
	RecipeSHA256    string `json:"recipe_sha256" yaml:"recipe_sha256"`
}

type PreparedCluster struct {
	Major string `json:"major" yaml:"major"`
	Name  string `json:"name" yaml:"name"`
}

// GuestPreparationReceipt acknowledges declared cleanup, not application data
// correctness, final filesystem cleanliness or immutable capture.
type GuestPreparationReceipt struct {
	Data                  *baseseal.Receipt       `json:"data,omitempty" yaml:"data,omitempty"`
	DatabaseStoppedSHA256 string                  `json:"database_stopped_sha256,omitempty" yaml:"database_stopped_sha256,omitempty"`
	Schema                int                     `json:"schema" yaml:"schema"`
	Binding               GuestPreparationBinding `json:"binding" yaml:"binding"`
	Clusters              []PreparedCluster       `json:"clusters" yaml:"clusters"`
}

type ApplicationPreparation struct {
	Inputs baseseal.Inputs        `json:"inputs" yaml:"inputs"`
	Review ApplicationInputReview `json:"review" yaml:"review"`
}

type BuilderSealPreparation struct {
	Storage       *SealingStorage          `json:"storage,omitempty" yaml:"storage,omitempty"`
	Application   *ApplicationPreparation  `json:"application,omitempty" yaml:"application,omitempty"`
	ReservationID string                   `json:"reservation_id" yaml:"reservation_id"`
	Binding       GuestPreparationBinding  `json:"binding" yaml:"binding"`
	ActorUID      uint32                   `json:"actor_uid" yaml:"actor_uid"`
	Stage         string                   `json:"stage" yaml:"stage"`
	Receipt       *GuestPreparationReceipt `json:"receipt,omitempty" yaml:"receipt,omitempty"`
	CreatedAt     time.Time                `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time                `json:"updated_at" yaml:"updated_at"`
	ErrorCode     string                   `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

var preparationUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)
var preparationMajorPattern = regexp.MustCompile(`^[0-9]{1,2}$`)
var preparationClusterPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)

func validatePreparationBinding(storage *SealingStorage, b GuestPreparationBinding) error {
	if err := validateSealingStorage(storage, b); err != nil {
		return err
	}
	if b.ContainerPolicy != "" && (!validContainerPolicy(b.ContainerPolicy) || storage == nil) {
		return errors.Join(ErrBuilderPreparation, errors.New("refused check: b.ContainerPolicy != \"\" && (!validContainerPolicy(b.ContainerPolicy) || storage == nil)"))
	}
	if !importIDPattern.MatchString(b.ReservationID) || !importIDPattern.MatchString(b.MachineID) || !importIDPattern.MatchString(b.RootID) || !validDiskGUID(b.RootGUID) || !importIDPattern.MatchString(b.AttemptID) || !bootIDPattern.MatchString(b.HostBootID) || !bootIDPattern.MatchString(b.GuestBootID) || !importIDPattern.MatchString(b.InvocationID) || !preparationUserPattern.MatchString(b.GuestUser) || b.GuestUser == "root" || !artifactDigestPattern.MatchString(b.RecipeSHA256) {
		return errors.Join(ErrBuilderPreparation, errors.New("refused check: !importIDPattern.MatchString(b.ReservationID) || !importIDPattern.MatchString(b.MachineID) || !importIDPattern.MatchString(b.RootID) || !validDiskGUID(b.RootGUID) || !importIDPattern.MatchString(b.AttemptID) || !bootIDPa"))
	}
	return nil
}

func validatePreparation(item BuilderSealPreparation) error {
	b := item.Binding
	if item.ReservationID != b.ReservationID || validatePreparationBinding(item.Storage, b) != nil {
		return errors.Join(ErrBuilderPreparation, errors.New("refused check: item.ReservationID != b.ReservationID || validatePreparationBinding(item.Storage, b) != nil"))
	}
	if err := validateApplicationPreparation(item); err != nil {
		return err
	}
	if item.Stage == "planned" && item.Receipt == nil {
		return nil
	}
	if item.Stage != "prepared" || item.Receipt == nil || (item.Application == nil && item.Receipt.Schema != 1) || item.Receipt.Binding != b || len(item.Receipt.Clusters) > 64 {
		return errors.Join(ErrBuilderPreparation, errors.New("refused check: item.Stage != \"prepared\" || item.Receipt == nil || (item.Application == nil && item.Receipt.Schema != 1) || item.Receipt.Binding != b || len(item.Receipt.Clusters) > 64"))
	}
	seen := make(map[PreparedCluster]bool)
	for _, cluster := range item.Receipt.Clusters {
		if !preparationMajorPattern.MatchString(cluster.Major) || !preparationClusterPattern.MatchString(cluster.Name) || seen[cluster] {
			return errors.Join(ErrBuilderPreparation, errors.New("refused check: !preparationMajorPattern.MatchString(cluster.Major) || !preparationClusterPattern.MatchString(cluster.Name) || seen[cluster]"))
		}
		seen[cluster] = true
	}
	return nil
}

func scanPreparation(row interface{ Scan(...any) error }) (BuilderSealPreparation, error) {
	var item BuilderSealPreparation
	var id, stage string
	var data, sealData []byte
	if err := row.Scan(&id, &stage, &data, &sealData); err != nil {
		return item, err
	}
	if err := json.Unmarshal(data, &item); err != nil {
		return item, err
	}
	if err := validatePreparation(item); err != nil {
		return item, err
	}
	var seal BuilderSealReservation
	if json.Unmarshal(sealData, &seal) != nil || validateBuilderSeal(seal) != nil || !preparationSealBinding(item, seal) {
		return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: json.Unmarshal(sealData, &seal) != nil || validateBuilderSeal(seal) != nil || !preparationSealBinding(item, seal)"))
	}
	if id != item.ReservationID || stage != item.Stage {
		return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: id != item.ReservationID || stage != item.Stage"))
	}
	return item, nil
}

func (r *Registry) BuilderSealPreparations(ctx context.Context) ([]BuilderSealPreparation, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT reservation_id FROM builder_seal_preparations ORDER BY reservation_id")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	items := []BuilderSealPreparation{}
	for _, id := range ids {
		item, err := r.builderPreparation(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

type preparationCheck struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
}

func preparationRecipe(seal BuilderSealReservation, storage *SealingStorage) (GuestPreparationBinding, []string, error) {
	checks := []preparationCheck{}
	for _, command := range guestcredentials.BaseChecks(seal.Machine.GuestUser) {
		checks = append(checks, preparationCheck{command.Name, command.Args})
	}
	encoded, err := json.Marshal(checks)
	if err != nil {
		return GuestPreparationBinding{}, nil, err
	}
	recipe, err := json.Marshal(struct {
		Program string             `json:"Program"`
		Checks  []preparationCheck `json:"Checks"`
	}{builderPreparationProgram, checks})
	if err != nil {
		return GuestPreparationBinding{}, nil, err
	}
	digest := sha256.Sum256(recipe)
	binding := GuestPreparationBinding{ReservationID: seal.ID, MachineID: seal.Machine.ID, RootID: seal.Root.ID, RootGUID: seal.Root.GUID, AttemptID: seal.AttemptID, HostBootID: seal.HostBootID, GuestBootID: seal.GuestBootID, InvocationID: seal.InvocationID, GuestUser: seal.Machine.GuestUser, RecipeSHA256: hex.EncodeToString(digest[:])}
	if storage != nil {
		binding.StorageLayoutID = storage.Layout.ID
		binding.StorageSHA256 = sealingDigest(storage)
		binding.RecipeSHA256 = sealingDigest(struct{ RecipeSHA256, StorageSHA256 string }{binding.RecipeSHA256, binding.StorageSHA256})
	}
	if seal.Storage == (SealStorageBinding{}) && storage != nil || seal.Storage != (SealStorageBinding{}) && (storage == nil || storage.Binding != seal.Storage) {
		return binding, nil, ErrBuilderPreparation
	}
	if err := validateSealingStorage(storage, binding); err != nil {
		return binding, nil, err
	}
	data, err := json.Marshal(binding)
	if err != nil {
		return binding, nil, err
	}
	argv := []string{"/usr/bin/python3", "-I", "-c", builderPreparationProgram, string(data), string(encoded)}
	if storage != nil {
		raw, err := json.Marshal(storage)
		if err != nil {
			return binding, nil, err
		}
		argv = append(argv, "null", string(raw))
	}
	return binding, argv, nil
}

func (r *Registry) savePreparation(ctx context.Context, item BuilderSealPreparation, insert bool) error {
	if err := validatePreparation(item); err != nil {
		return err
	}
	if err := r.checkPublicPreparation(ctx, item); err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if insert {
		_, err := r.db.ExecContext(ctx, "INSERT INTO builder_seal_preparations(reservation_id,stage,record) VALUES(?,?,?)", item.ReservationID, item.Stage, data)
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE builder_seal_preparations SET stage=?,record=? WHERE reservation_id=?", item.Stage, data, item.ReservationID)
	return diskJournalResult(result, err)
}

func (r *Registry) preparationSource(ctx context.Context, seal BuilderSealReservation) (LaunchAttempt, error) {
	attempt, err := r.launchAttempt(ctx, seal.AttemptID)
	if err != nil {
		return attempt, err
	}
	if attempt.MachineID != seal.Machine.ID || attempt.Plan.Spec != seal.Machine.Spec || attempt.Plan.Root != seal.Root || attempt.HostBootID != seal.HostBootID || attempt.Process.GuestBootID != seal.GuestBootID || attempt.Process.InvocationID != seal.InvocationID || attempt.Stage != "running" || attempt.Desired != "running" {
		return attempt, ErrBuilderPreparation
	}
	machine, err := r.Machine(ctx, seal.Machine.ID)
	if err != nil || machine != seal.Machine {
		return attempt, errors.Join(ErrBuilderPreparation, err)
	}
	root, err := r.rootDisk(ctx, machine.ID)
	if err != nil || root == nil || *root != seal.Root {
		return attempt, errors.Join(ErrBuilderPreparation, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.ID != root.StoreID || store.Stage != "ready" {
		return attempt, errors.Join(ErrBuilderPreparation, err)
	}
	_, err = r.inspectRootLineage(ctx, machine, *store, *root)
	return attempt, err
}

// PrepareBuilderSeal runs only the pinned recipe for an already held builder.
// Storage ownership serialises preparation and abandonment. Guest commands and
// native waits never retain launchMu, so other machines can still stop.
func (r *Registry) PrepareBuilderSeal(ctx context.Context, id string, actor uint32) (BuilderSealPreparation, error) {
	return r.prepareBuilderSeal(ctx, id, nil, actor)
}

func (r *Registry) PrepareApplicationBuilderSeal(ctx context.Context, id string, inputs baseseal.Inputs, actor uint32) (BuilderSealPreparation, error) {
	if err := inputs.Validate(); err != nil {
		return BuilderSealPreparation{}, err
	}
	inputs.Payload = bytes.Clone(inputs.Payload)
	return r.prepareBuilderSeal(ctx, id, &inputs, actor)
}

func (r *Registry) prepareBuilderSeal(ctx context.Context, id string, inputs *baseseal.Inputs, actor uint32) (BuilderSealPreparation, error) {
	if !importIDPattern.MatchString(id) {
		return BuilderSealPreparation{}, ErrBuilderPreparation
	}
	timeout := builderPreparationTimeout
	if inputs != nil {
		timeout = applicationBuilderPreparationTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	seal, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE id=?", id))
	if err != nil || seal.Stage != "held" {
		return BuilderSealPreparation{}, errors.Join(ErrBuilderPreparation, err)
	}
	item, previousErr := r.builderPreparation(ctx, id)
	if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
		return item, previousErr
	}
	if previousErr == nil {
		if !preparationSealBinding(item, seal) || (inputs == nil) != (item.Application == nil) {
			return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: !preparationSealBinding(item, seal) || (inputs == nil) != (item.Application == nil)"))
		}
		if inputs != nil && (item.Application.Inputs.SHA256 != inputs.SHA256 || !bytes.Equal(item.Application.Inputs.Payload, inputs.Payload)) {
			return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: inputs != nil && (item.Application.Inputs.SHA256 != inputs.SHA256 || !bytes.Equal(item.Application.Inputs.Payload, inputs.Payload))"))
		}
		// Completed evidence is read without executing a newer recipe or requiring
		// its retired guest/pinned verifier to be available after an upgrade.
		if item.Stage == "prepared" {
			return item, nil
		}
	}
	sourceReview, err := r.publicSealingReview(ctx, seal.Machine.ID, actor, seal.Storage.LayoutID, inputs)
	if err != nil {
		return item, err
	}
	var storage *SealingStorage
	if previousErr == nil {
		storage = item.Storage
	} else if seal.Storage != (SealStorageBinding{}) {
		a, err := r.preparationSource(ctx, seal)
		if err != nil {
			return item, err
		}
		storage, err = r.inspectSealingStorage(ctx, seal, a)
		if err != nil {
			return item, err
		}
	}
	if seal.Storage == (SealStorageBinding{}) && storage != nil || seal.Storage != (SealStorageBinding{}) && (storage == nil || storage.Binding != seal.Storage) {
		return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: seal.Storage == (SealStorageBinding{}) && storage != nil || seal.Storage != (SealStorageBinding{}) && (storage == nil || storage.Binding != seal.Storage)"))
	}
	var application *ApplicationPreparation
	var verifier *applicationVerifier
	if inputs != nil {
		retained := ""
		if previousErr == nil {
			if item.Application == nil || item.Application.Inputs.SHA256 != inputs.SHA256 || !bytes.Equal(item.Application.Inputs.Payload, inputs.Payload) {
				return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: item.Application == nil || item.Application.Inputs.SHA256 != inputs.SHA256 || !bytes.Equal(item.Application.Inputs.Payload, inputs.Payload)"))
			}
			retained = item.Application.Review.VerifierSHA256
		}
		verifier, err = selectApplicationVerifier(ctx, r.launcher, retained)
		if err != nil {
			return item, err
		}
		defer func() { _ = verifier.file.Close() }()
		review, err := verifier.inspectStorage(ctx, *inputs, storage)
		if err != nil {
			return item, err
		}
		if review.Data.MachineID != seal.Machine.ID || review.Data.RootID != seal.Root.ID || review.Data.RootGUID != seal.Root.GUID || review.Data.GuestUser != seal.Machine.GuestUser || review.Data.Platform != "linux-"+seal.Machine.Architecture || review.Data.KernelRelease != seal.Machine.KernelRelease {
			return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: review.Data.MachineID != seal.Machine.ID || review.Data.RootID != seal.Root.ID || review.Data.RootGUID != seal.Root.GUID || review.Data.GuestUser != seal.Machine.GuestUser || review.Data.Platform != \"linux-\"+seal.Machine"))
		}
		if sourceReview != nil && review.Data != *sourceReview {
			return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: sourceReview != nil && review.Data != *sourceReview"))
		}
		if previousErr == nil && item.Application.Review != review {
			return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: previousErr == nil && item.Application.Review != review"))
		}
		application = &ApplicationPreparation{Inputs: *inputs, Review: review}
	} else if previousErr == nil && item.Application != nil {
		return item, ErrBuilderPreparation
	}
	binding, argv, err := preparationRecipe(seal, storage)
	if err != nil {
		return item, err
	}
	if application != nil {
		binding.RecipeSHA256 = application.Review.RecipeSHA256
		binding.ContainerPolicy = application.Review.ContainerPolicy
		argv = []string{applicationGuestBinary(id), "internal", "prepare-application-builder", id}
	}
	if previousErr == nil {
		if item.Binding != binding {
			return item, errors.Join(ErrBuilderPreparation, errors.New("refused check: item.Binding != binding"))
		}
		if item.Stage == "prepared" {
			return item, nil
		}
	} else if errors.Is(previousErr, sql.ErrNoRows) {
		now := time.Now().UTC()
		item = BuilderSealPreparation{Storage: storage, Application: application, ReservationID: id, Binding: binding, ActorUID: actor, Stage: "planned", CreatedAt: now, UpdatedAt: now}
		if err := r.savePreparation(ctx, item, true); err != nil {
			return item, err
		}
	} else {
		return item, err
	}
	failureCode := "guest-preparation-incomplete"
	fail := func(cause error) (BuilderSealPreparation, error) {
		item.ErrorCode, item.UpdatedAt = failureCode, time.Now().UTC()
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		return item, errors.Join(ErrBuilderPreparation, cause, r.savePreparation(cleanup, item, false))
	}
	attempt, err := r.preparationSource(ctx, seal)
	if err != nil {
		return fail(err)
	}
	if storage != nil {
		current, err := r.inspectSealingStorage(ctx, seal, attempt)
		if err != nil || !sameSealingStorage(current, storage) {
			return fail(errors.Join(ErrBuilderPreparation, err))
		}
	}
	if application != nil {
		if err := r.deliverApplicationPreparation(ctx, attempt, item, verifier); err != nil {
			return fail(err)
		}
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		return fail(err)
	}
	var output preparationOutput
	var diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: seal.GuestBootID, User: "root", Directory: "/", Argv: argv, Environment: map[string]string{"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != binding.GuestBootID {
		failureCode = preparationFailureCode(diagnostic.Bytes())
		phase, line := preparationRefusal(diagnostic.Bytes())
		cause := fmt.Errorf("guest preparation recipe exited with status %d", result.ExitCode)
		if phase != "" {
			cause = fmt.Errorf("guest preparation recipe refused in phase %s", phase)
			if line != "" {
				cause = fmt.Errorf("guest preparation recipe refused in phase %s at builder_prepare.py line %s", phase, line)
			}
		}
		slog.Warn("builder seal preparation refused", "reservation_id", id, "exit_code", result.ExitCode, "code", failureCode, "cause", cause.Error(), "error", err)
		return fail(errors.Join(ErrBuilderPreparation, cause, err))
	}
	var receipt GuestPreparationReceipt
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		return fail(err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fail(ErrBuilderPreparation)
	}
	if storage != nil {
		currentAttempt, err := r.preparationSource(ctx, seal)
		if err != nil {
			return fail(err)
		}
		current, err := r.inspectSealingStorage(ctx, seal, currentAttempt)
		if err != nil || !sameSealingStorage(current, storage) {
			return fail(errors.Join(ErrBuilderPreparation, err))
		}
	}
	ready := item
	ready.Stage, ready.Receipt, ready.ErrorCode, ready.UpdatedAt = "prepared", &receipt, "", time.Now().UTC()
	if err := r.savePreparation(ctx, ready, false); err != nil {
		return fail(err)
	}
	return ready, nil
}

type preparationOutput struct{ bytes.Buffer }

func (w *preparationOutput) Write(data []byte) (int, error) {
	if w.Len()+len(data) > 16384 {
		return 0, ErrBuilderPreparation
	}
	return w.Buffer.Write(data)
}

// Only the fixed recipe's phase vocabulary may enter retained diagnostics.
// Arbitrary guest stderr, paths and command data are never journalled.
func preparationFailureCode(data []byte) string {
	phase, _ := preparationRefusal(data)
	if phase != "" {
		return "guest-preparation-" + phase
	}
	return "guest-preparation-incomplete"
}

// preparationRefusal reads the recipe's one diagnostic line: its phase from
// the fixed vocabulary and, when present, the line of the refusing check.
// Anything else on stderr is dropped unread.
func preparationRefusal(data []byte) (phase, line string) {
	text := strings.TrimSpace(string(data))
	if i := strings.LastIndex(text, "\n"); i >= 0 {
		text = text[i+1:]
	}
	rest, ok := strings.CutPrefix(text, "builder guest preparation refused: ")
	if !ok {
		return "", ""
	}
	phase, line, _ = strings.Cut(rest, " at line ")
	line, detail, _ := strings.Cut(line, " (")
	detail = strings.TrimSuffix(detail, ")")
	if detail != "" && (len(detail) > 80 || strings.Trim(detail, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -") != "") {
		detail = ""
	}
	if detail != "" && line != "" {
		line += " (" + detail + ")"
	}
	switch phase {
	case "preflight", "writers", "database", "containers", "identity", "verify", "receipt":
	default:
		return "", ""
	}
	digits, _, _ := strings.Cut(line, " ")
	if digits != "" && (len(digits) > 5 || strings.Trim(digits, "0123456789") != "") {
		line = ""
	}
	return phase, line
}

func preparationSealBinding(item BuilderSealPreparation, seal BuilderSealReservation) bool {
	b := item.Binding
	if item.ReservationID != seal.ID || b.MachineID != seal.Machine.ID || b.RootID != seal.Root.ID || b.RootGUID != seal.Root.GUID || b.AttemptID != seal.AttemptID || b.HostBootID != seal.HostBootID || b.GuestBootID != seal.GuestBootID || b.InvocationID != seal.InvocationID || b.GuestUser != seal.Machine.GuestUser {
		return false
	}
	if seal.Storage == (SealStorageBinding{}) {
		return item.Storage == nil && b.StorageSHA256 == "" && b.StorageLayoutID == ""
	}
	return item.Storage != nil && item.Storage.Binding == seal.Storage
}
