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
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

//go:embed guest_identity.py
var guestIdentitySource string

var guestIdentityProgram = withGuestServices(guestIdentitySource)

var ErrGuestIdentity = errors.New("guest identity activation requires inspection; retain the boot and retry or stop it")

type GuestInstanceBinding struct {
	MachineID string `json:"machine_id" yaml:"machine_id"`
	RootID    string `json:"root_id" yaml:"root_id"`
	RootGUID  string `json:"root_guid" yaml:"root_guid"`
	Name      string `json:"name" yaml:"name"`
}
type GuestInstanceIdentity struct {
	Binding        GuestInstanceBinding `json:"binding" yaml:"binding"`
	GuestMachineID string               `json:"guest_machine_id" yaml:"guest_machine_id"`
	PublicKeys     map[string]string    `json:"public_keys" yaml:"public_keys"`
}
type GuestActivationBinding struct {
	GuestInstanceBinding
	AttemptID    string `json:"attempt_id" yaml:"attempt_id"`
	HostBootID   string `json:"host_boot_id" yaml:"host_boot_id"`
	GuestBootID  string `json:"guest_boot_id" yaml:"guest_boot_id"`
	InvocationID string `json:"invocation_id" yaml:"invocation_id"`
	RecipeSHA256 string `json:"recipe_sha256" yaml:"recipe_sha256"`
}
type GuestActivationReceipt struct {
	Binding  GuestActivationBinding `json:"binding" yaml:"binding"`
	Identity GuestInstanceIdentity  `json:"identity" yaml:"identity"`
}
type GuestIdentityBoot struct {
	AttemptID string                  `json:"attempt_id" yaml:"attempt_id"`
	Binding   GuestActivationBinding  `json:"binding" yaml:"binding"`
	Stage     string                  `json:"stage" yaml:"stage"`
	Receipt   *GuestActivationReceipt `json:"receipt,omitempty" yaml:"receipt,omitempty"`
	CreatedAt time.Time               `json:"created_at" yaml:"created_at"`
	ErrorCode string                  `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt time.Time               `json:"updated_at" yaml:"updated_at"`
}

func validateInstanceIdentity(item GuestInstanceIdentity) error {
	b := item.Binding
	if !importIDPattern.MatchString(b.MachineID) || !importIDPattern.MatchString(b.RootID) || !validDiskGUID(b.RootGUID) || !machineNamePattern.MatchString(b.Name) || !importIDPattern.MatchString(item.GuestMachineID) || item.GuestMachineID == "00000000000000000000000000000000" || len(item.PublicKeys) != 3 {
		return ErrGuestIdentity
	}
	for _, key := range []string{"rsa", "ecdsa", "ed25519"} {
		if !artifactDigestPattern.MatchString(item.PublicKeys[key]) {
			return ErrGuestIdentity
		}
	}
	return nil
}

func validateIdentityBoot(item GuestIdentityBoot) error {
	b := item.Binding
	if item.ErrorCode != "" && item.ErrorCode != "preflight" && item.ErrorCode != "gate" && item.ErrorCode != "keys" && item.ErrorCode != "verify" {
		return ErrGuestIdentity
	}
	if item.AttemptID != b.AttemptID || !importIDPattern.MatchString(item.AttemptID) || !importIDPattern.MatchString(b.MachineID) || !importIDPattern.MatchString(b.RootID) || !validDiskGUID(b.RootGUID) || !machineNamePattern.MatchString(b.Name) || !bootIDPattern.MatchString(b.HostBootID) || !bootIDPattern.MatchString(b.GuestBootID) || !importIDPattern.MatchString(b.InvocationID) || !artifactDigestPattern.MatchString(b.RecipeSHA256) {
		return ErrGuestIdentity
	}
	if item.Stage == "planned" && item.Receipt == nil {
		return nil
	}
	if item.Stage != "ready" || item.ErrorCode != "" || item.Receipt == nil || item.Receipt.Binding != b || item.Receipt.Identity.Binding != b.GuestInstanceBinding {
		return ErrGuestIdentity
	}
	return validateInstanceIdentity(item.Receipt.Identity)
}

func scanIdentityBoot(row interface{ Scan(...any) error }) (GuestIdentityBoot, error) {
	var item GuestIdentityBoot
	var id, machine, root, stage string
	var identity sql.NullString
	var data []byte
	if err := row.Scan(&id, &machine, &root, &stage, &identity, &data); err != nil {
		return item, err
	}
	if err := json.Unmarshal(data, &item); err != nil {
		return item, err
	}
	if validateIdentityBoot(item) != nil || id != item.AttemptID || stage != item.Stage || machine != item.Binding.MachineID || root != item.Binding.RootID || identity.Valid != (stage == "ready") || identity.Valid && identity.String != machine {
		return item, ErrGuestIdentity
	}
	return item, nil
}

func (r *Registry) identityBoot(ctx context.Context, id string) (GuestIdentityBoot, error) {
	return scanIdentityBoot(r.db.QueryRowContext(ctx, "SELECT attempt_id,machine_id,root_id,stage,identity_machine_id,record FROM guest_identity_boots WHERE attempt_id=?", id))
}

func identityBinding(attempt LaunchAttempt) GuestActivationBinding {
	digest := sha256.Sum256([]byte(guestIdentityProgram))
	return GuestActivationBinding{GuestInstanceBinding: GuestInstanceBinding{MachineID: attempt.MachineID, RootID: attempt.Plan.Root.ID, RootGUID: attempt.Plan.Root.GUID, Name: attempt.Plan.Spec.Name}, AttemptID: attempt.ID, HostBootID: attempt.HostBootID, GuestBootID: attempt.Process.GuestBootID, InvocationID: attempt.Process.InvocationID, RecipeSHA256: hex.EncodeToString(digest[:])}
}

func (r *Registry) identityBootReady(ctx context.Context, attempt LaunchAttempt) (bool, error) {
	if attempt.ResumeGenerationID != "" {
		source, err := r.resumeIdentitySource(ctx, attempt)
		if err != nil {
			return false, err
		}
		attempt = source
	}
	if attempt.Plan.Spec.GuestIdentity == 0 {
		return true, nil
	}
	item, err := r.identityBoot(ctx, attempt.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	b := item.Binding
	if b.MachineID != attempt.MachineID || b.RootID != attempt.Plan.Root.ID || b.RootGUID != attempt.Plan.Root.GUID || b.Name != attempt.Plan.Spec.Name || b.HostBootID != attempt.HostBootID || b.GuestBootID != attempt.Process.GuestBootID || b.InvocationID != attempt.Process.InvocationID {
		return false, ErrGuestIdentity
	}
	if item.Stage != "ready" {
		return false, nil
	}
	stable, err := scanInstanceIdentity(r.db.QueryRowContext(ctx, "SELECT machine_id,root_id,guest_machine_id,ed25519_digest,record FROM guest_instance_identities WHERE machine_id=?", attempt.MachineID))
	if err != nil || !reflect.DeepEqual(stable, item.Receipt.Identity) {
		return false, errors.Join(ErrGuestIdentity, err)
	}
	return true, nil
}

// activateGuestBoot performs private guest work outside launchMu. A stop can
// win during the command; publication rechecks current desire and boot binding.
func (r *Registry) activateGuestBoot(ctx context.Context, attempt LaunchAttempt) error {
	if attempt.ResumeGenerationID != "" {
		return ErrGuestIdentity
	}
	r.guestIdentityMu.Lock()
	defer r.guestIdentityMu.Unlock()
	r.launchMu.Lock()
	current, err := r.launchAttempt(ctx, attempt.ID)
	if err != nil {
		r.launchMu.Unlock()
		return err
	}
	ready, err := r.identityBootReady(ctx, current)
	if err != nil || ready {
		r.launchMu.Unlock()
		return err
	}
	machine, machineErr := r.Machine(ctx, current.MachineID)
	root, rootErr := r.rootDisk(ctx, current.MachineID)
	if machineErr != nil || rootErr != nil || root == nil || machine.Spec != current.Plan.Spec || root.ID != current.Plan.Root.ID || root.GUID != current.Plan.Root.GUID {
		r.launchMu.Unlock()
		return ErrGuestIdentity
	}
	if current.Desired != "running" || current.Stage != "starting" || !current.Process.ControlReady || current.Plan.Spec.GuestIdentity != 1 {
		r.launchMu.Unlock()
		return ErrGuestIdentity
	}
	binding := identityBinding(current)
	item, err := r.identityBoot(ctx, current.ID)
	if errors.Is(err, sql.ErrNoRows) {
		now := time.Now().UTC()
		item = GuestIdentityBoot{AttemptID: current.ID, Binding: binding, Stage: "planned", CreatedAt: now, UpdatedAt: now}
		if err = validateIdentityBoot(item); err == nil {
			var data []byte
			data, err = json.Marshal(item)
			if err == nil {
				_, err = r.db.ExecContext(ctx, "INSERT INTO guest_identity_boots(attempt_id,machine_id,root_id,stage,record) VALUES(?,?,?,'planned',?)", current.ID, current.MachineID, current.Plan.Root.ID, data)
			}
		}
	}
	r.launchMu.Unlock()
	if err != nil || item.Binding != binding {
		return errors.Join(ErrGuestIdentity, err)
	}
	data, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	connection, err := r.launcher.OpenControl(ctx, current)
	if err != nil {
		return err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: binding.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", guestIdentityProgram, string(data), guestIdentityProgram}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != binding.GuestBootID {
		r.recordIdentityFailure(ctx, item, diagnostic.Bytes())
		return ErrGuestIdentity
	}
	var receipt GuestActivationReceipt
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		return ErrGuestIdentity
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrGuestIdentity
	}
	item.Stage, item.Receipt, item.UpdatedAt, item.ErrorCode = "ready", &receipt, time.Now().UTC(), ""
	if validateIdentityBoot(item) != nil {
		return ErrGuestIdentity
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	after, err := r.launchAttempt(ctx, current.ID)
	if err != nil || after.Desired != "running" || after.Stage != "starting" || identityBinding(after) != binding {
		return ErrGuestIdentity
	}
	return r.publishGuestIdentity(ctx, item)
}

func (r *Registry) publishGuestIdentity(ctx context.Context, item GuestIdentityBoot) error {
	data, err := json.Marshal(item.Receipt.Identity)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stored, err := scanInstanceIdentity(tx.QueryRowContext(ctx, "SELECT machine_id,root_id,guest_machine_id,ed25519_digest,record FROM guest_instance_identities WHERE machine_id=?", item.Binding.MachineID))
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, "INSERT INTO guest_instance_identities(machine_id,root_id,guest_machine_id,ed25519_digest,record) VALUES(?,?,?,?,?)", item.Binding.MachineID, item.Binding.RootID, item.Receipt.Identity.GuestMachineID, item.Receipt.Identity.PublicKeys["ed25519"], data)
	} else if err == nil && !reflect.DeepEqual(stored, item.Receipt.Identity) {
		return ErrGuestIdentity
	}
	if err != nil {
		return err
	}
	data, err = json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE guest_identity_boots SET stage='ready',identity_machine_id=?,record=? WHERE attempt_id=? AND stage='planned'", item.Binding.MachineID, data, item.AttemptID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Registry) GuestIdentityBoots(ctx context.Context) ([]GuestIdentityBoot, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT attempt_id,machine_id,root_id,stage,identity_machine_id,record FROM guest_identity_boots ORDER BY attempt_id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []GuestIdentityBoot{}
	for rows.Next() {
		item, err := scanIdentityBoot(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanInstanceIdentity(row interface{ Scan(...any) error }) (GuestInstanceIdentity, error) {
	var item GuestInstanceIdentity
	var machine, root, guest, digest string
	var data []byte
	if err := row.Scan(&machine, &root, &guest, &digest, &data); err != nil {
		return item, err
	}
	if json.Unmarshal(data, &item) != nil || validateInstanceIdentity(item) != nil || item.Binding.MachineID != machine || item.Binding.RootID != root || item.GuestMachineID != guest || item.PublicKeys["ed25519"] != digest {
		return item, ErrGuestIdentity
	}
	return item, nil
}

func (r *Registry) recordIdentityFailure(ctx context.Context, item GuestIdentityBoot, diagnostic []byte) {
	phase := strings.TrimSpace(string(diagnostic))
	switch phase {
	case "guest identity activation refused: preflight", "guest identity activation refused: gate", "guest identity activation refused: keys", "guest identity activation refused: verify":
		item.ErrorCode = strings.TrimPrefix(phase, "guest identity activation refused: ")
	default:
		return
	}
	item.UpdatedAt = time.Now().UTC()
	data, err := json.Marshal(item)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, _ = r.db.ExecContext(ctx, "UPDATE guest_identity_boots SET record=? WHERE attempt_id=? AND stage='planned'", data, item.AttemptID)
}
