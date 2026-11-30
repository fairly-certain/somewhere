// Package baserefresh composes the checked public application-base owners.
package baserefresh

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"golang.org/x/sys/unix"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Settings contains public inputs only. CredentialFile is a host source path,
// never its contents; credentials are resolved only by the live data protocol.
type Settings struct {
	Retained        *RetainedSettings             `json:"retained,omitempty"`
	Socket          string                        `json:"socket"`
	GitLabURL       string                        `json:"gitlab_url"`
	Builder         machined.MachineSpec          `json:"builder"`
	Data            []machined.BuilderStorageDisk `json:"data"`
	Guest           map[string]string             `json:"guest"`
	Gateway         gateway.Config                `json:"gateway"`
	Companion       string                        `json:"companion"`
	CompanionSHA256 string                        `json:"companion_sha256"`
	CredentialFile  string                        `json:"credential_file"`
	Provision       *baseinputs.ProvisionSource   `json:"provision,omitempty"`
	// InputDelivery is the source capture's delivery: empty for the host
	// mirror, or bundles, chosen explicitly when the mirror service is down.
	InputDelivery baseinputs.Delivery `json:"input_delivery,omitempty"`
}

// delivery is the capture's delivery and, for the mirror, the URL the builder
// fetches from: the bridge address the mirror service listens on.
func (s Settings) delivery() (baseinputs.Delivery, string) {
	if s.InputDelivery == baseinputs.DeliverBundles {
		return baseinputs.DeliverBundles, ""
	}
	return baseinputs.DeliverMirror, baseinputs.MirrorURL(s.Gateway.BridgeAddress)
}

type intent struct {
	Schema              int    `json:"schema"`
	ID                  string `json:"id"`
	ExpectedPublication string `json:"expected_publication"`
	// Gate is the public construction's verification gate. A schema 1 intent
	// retained before gates existed has none and keeps the complete campaign it
	// began with; a seed intent (schema 2) verifies with its own smoke clone.
	Gate     machined.BaseVerificationGate `json:"gate,omitempty"`
	Settings Settings                      `json:"settings"`
}

// gate is the verification gate this operation certifies with.
func (i intent) gate() machined.BaseVerificationGate { return i.Gate.Effective() }

// Progress contains acknowledgements, never approval claims. The runtime
// independently checks the entire construction graph before publication.
type progress struct {
	Seed             *seedProgress             `json:"seed,omitempty"`
	IntentSHA256     string                    `json:"intent_sha256"`
	Done             map[string]bool           `json:"done"`
	InputsSHA256     string                    `json:"inputs_sha256,omitempty"`
	Builder          *machined.BuilderStorage  `json:"builder,omitempty"`
	BuilderBootEpoch uint32                    `json:"builder_boot_epoch"`
	BuildSHA256      string                    `json:"build_sha256,omitempty"`
	BuildID          string                    `json:"build_id,omitempty"`
	DataSHA256       string                    `json:"data_sha256,omitempty"`
	DataID           string                    `json:"data_id,omitempty"`
	SealSHA256       string                    `json:"seal_sha256,omitempty"`
	SealID           string                    `json:"seal_id,omitempty"`
	CaptureID        string                    `json:"capture_id,omitempty"`
	CandidateID      string                    `json:"candidate_id,omitempty"`
	Clones           [2]string                 `json:"clones"`
	PlanID           string                    `json:"plan_id,omitempty"`
	Boots            [2][2]string              `json:"boots"`
	CampaignID       string                    `json:"campaign_id,omitempty"`
	Publication      *machined.BasePublication `json:"publication,omitempty"`
}

type workspace struct {
	root      *os.Root
	operation *os.Root
	lease     *os.File
	path      string
	intent    intent
	progress  progress
	// created records that this run started the operation rather than resuming it.
	created bool
}

func privateRoot(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return nil, errors.New("base refresh requires an ordinary user and a clean absolute private path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(stat.Uid) != os.Getuid() || info.Mode().Perm() != 0o700 {
		return nil, errors.New("base refresh workspace must be an owned mode-0700 directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	probe, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	actual, statErr := probe.Stat()
	_ = probe.Close()
	if statErr != nil || !os.SameFile(info, actual) {
		_ = root.Close()
		return nil, errors.Join(errors.New("base refresh workspace changed during open"), statErr)
	}
	return root, nil
}

func checkedFile(root *os.Root, name string, mode os.FileMode) (*os.File, error) {
	file, err := openMetadata(root, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ok || int(stat.Uid) != os.Getuid() || stat.Nlink != 1 || info.Mode().Perm() != mode || info.Size() > 4<<20 {
			err = errors.New("base refresh metadata ownership, mode or size changed")
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// os.Root resolves in-root symlinks before opening. Metadata requires a flat
// leaf and a kernel O_NOFOLLOW open so a link cannot be accepted as its target.
func openMetadata(root *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
	if name == "" || name == "." || filepath.Base(name) != name {
		return nil, errors.New("base refresh metadata requires one flat file name")
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = directory.Close() }()
	fd, err := unix.Openat(int(directory.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, uint32(mode.Perm()))
	if err != nil {
		return nil, fmt.Errorf("open base refresh metadata %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), filepath.Join(root.Name(), name)), nil
}

func readJSON(root *os.Root, name string, mode os.FileMode, value any) error {
	file, err := checkedFile(root, name, mode)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	decoder := json.NewDecoder(io.LimitReader(file, 4<<20+1))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return errors.New("base refresh metadata is not one checked document")
	}
	return nil
}

func syncDirectory(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Sync()
}

func writeJSON(root *os.Root, name string, mode os.FileMode, value any, replace bool) error {
	if replace {
		if old, err := checkedFile(root, name, mode); err == nil {
			_ = old.Close()
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.New("immutable base refresh metadata already exists")
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(raw) > 4<<20 {
		return errors.Join(errors.New("base refresh metadata exceeds its budget"), err)
	}
	pending := ".pending-" + name
	// An interrupted owned scratch file can be discarded; all acknowledged
	// state remains at the final name until the atomic rename and directory sync.
	if old, err := checkedFile(root, pending, 0o600); err == nil {
		_ = old.Close()
		if err := root.Remove(pending); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := openMetadata(root, pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(file, bytes.NewReader(append(raw, '\n'))); err != nil {
		_ = file.Close()
		return err
	}
	if err := errors.Join(file.Chmod(mode), file.Sync(), file.Close()); err != nil {
		return err
	}
	if replace {
		if err := root.Rename(pending, name); err != nil {
			return err
		}
	} else {
		if err := root.Link(pending, name); err != nil {
			return err
		}
		if err := root.Remove(pending); err != nil {
			return err
		}
	}
	return syncDirectory(root)
}

func intentDigest(value intent) string {
	raw, _ := json.Marshal(value)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func requestID(operation, stage string) string {
	hash := sha256.Sum256([]byte(operation + "\x00" + stage))
	return hex.EncodeToString(hash[:16])
}

func (w *workspace) close() {
	if w.operation != nil {
		_ = w.operation.Close()
	}
	if w.lease != nil {
		_ = w.lease.Close()
	}
	if w.root != nil {
		_ = w.root.Close()
	}
}

func openWorkspace(path string) (*workspace, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return nil, errors.New("base refresh requires an ordinary user and a clean absolute private path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	root, err := privateRoot(path)
	if err != nil {
		return nil, err
	}
	w := &workspace{root: root, path: path}
	fail := func(err error) (*workspace, error) { w.close(); return nil, err }
	file, err := openMetadata(root, "lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fail(err)
	}
	w.lease = file
	checked, err := checkedFile(root, "lock", 0o600)
	if err != nil {
		return fail(err)
	}
	_ = checked.Close()
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(fmt.Errorf("another application base refresh owns this workspace: %w", err))
	}
	return w, nil
}

func (w *workspace) load() (bool, error) {
	var active struct {
		ID string `json:"id"`
	}
	if err := readJSON(w.root, "active.json", 0o600, &active); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !idPattern.MatchString(active.ID) {
		return false, errors.New("base refresh active identity is invalid")
	}
	directory := filepath.Join(w.path, active.ID)
	operation, err := privateRoot(directory)
	if err != nil {
		return false, err
	}
	w.operation = operation
	if err := readJSON(operation, "intent.json", 0o400, &w.intent); err != nil {
		return false, err
	}
	if (w.intent.Schema != 1 && w.intent.Schema != 2) || (w.intent.Schema == 2) != (w.intent.Settings.Retained != nil) || !w.intent.Gate.Valid() || w.intent.Schema == 2 && w.intent.Gate != "" || w.intent.ID != active.ID || w.intent.ExpectedPublication != "" && !idPattern.MatchString(w.intent.ExpectedPublication) {
		return false, errors.New("base refresh immutable identity changed")
	}
	if err := readJSON(operation, "progress.json", 0o600, &w.progress); err != nil {
		return false, err
	}
	if w.progress.IntentSHA256 != intentDigest(w.intent) || w.progress.Done == nil {
		return false, errors.New("base refresh progress belongs to another immutable intent")
	}
	return true, nil
}

func (w *workspace) create(value intent) error {
	if !idPattern.MatchString(value.ID) || (value.Schema != 1 && value.Schema != 2) || (value.Schema == 2) != (value.Settings.Retained != nil) || !value.Gate.Valid() || value.Schema == 2 && value.Gate != "" {
		return errors.New("invalid application base refresh identity")
	}
	if err := w.root.Mkdir(value.ID, 0o700); err != nil {
		return err
	}
	if w.operation != nil {
		_ = w.operation.Close()
	}
	operation, err := w.root.OpenRoot(value.ID)
	if err != nil {
		return err
	}
	w.operation, w.intent, w.created = operation, value, true
	if err := w.retainCompanion(); err != nil {
		return err
	}
	value = w.intent
	if err := writeJSON(operation, "intent.json", 0o400, value, false); err != nil {
		return err
	}
	// Decode the committed bytes so the running operation cannot retain mutable
	// maps or slices from the caller's current configuration.
	w.intent = intent{}
	if err := readJSON(operation, "intent.json", 0o400, &w.intent); err != nil {
		return err
	}
	w.progress = progress{IntentSHA256: intentDigest(w.intent), Done: map[string]bool{}}
	if err := w.save(); err != nil {
		return err
	}
	return writeJSON(w.root, "active.json", 0o600, struct {
		ID string `json:"id"`
	}{value.ID}, true)
}

func companionDigest(path string) (string, error) {
	file, err := openCompanion(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 256<<20 {
		return "", errors.Join(errors.New("companion must be a bounded regular binary"), err)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, info.Size()+1))
	if err != nil || n != info.Size() {
		return "", errors.Join(errors.New("companion size changed"), err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func openCompanion(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("companion must use a clean absolute path")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return openMetadata(root, filepath.Base(path), os.O_RDONLY, 0)
}

func (w *workspace) retainCompanion() error {
	source, err := openCompanion(w.intent.Settings.Companion)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	target, err := openMetadata(w.operation, "companion", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(target, hash), io.LimitReader(source, 256<<20+1))
	if err := errors.Join(copyErr, target.Chmod(0o500), target.Sync(), target.Close()); err != nil {
		return err
	}
	if n <= 0 || n > 256<<20 || hex.EncodeToString(hash.Sum(nil)) != w.intent.Settings.CompanionSHA256 {
		return errors.New("companion changed while freezing the base refresh producer")
	}
	w.intent.Settings.Companion = w.directory("companion")
	return syncDirectory(w.operation)
}

func (w *workspace) save() error {
	return writeJSON(w.operation, "progress.json", 0o600, w.progress, true)
}

func (w *workspace) directory(name string) string {
	return filepath.Join(w.path, w.intent.ID, name)
}
