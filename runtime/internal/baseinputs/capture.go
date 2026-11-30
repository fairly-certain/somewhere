package baseinputs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
)

// Capture freezes the tracked default commits before exporting any repository.
// Retry uses the retained plan, even when source refs advance. A completed
// capture is independently checked and never refreshed in place.
func Capture(ctx context.Context, sourceRoot, directory, base string) (Checked, error) {
	if !filepath.IsAbs(sourceRoot) || filepath.Clean(sourceRoot) != sourceRoot {
		return Checked{}, errors.New("capture source must be a clean absolute path")
	}
	return capture(ctx, sourceRoot, nil, directory, base, DeliverBundles, "", nil)
}

// CaptureGitLab refreshes the host's Git mirrors from GitLab and freezes every
// default commit they then hold. With mirror delivery the plan names those
// commits and the mirror service's URL, and nothing else is exported: the
// builder fetches the commits itself. With bundle delivery each commit is
// bundled from its mirror. Host SSH authentication stays outside the captured
// inputs. Retry retains the original plan, delivery included; an unavailable
// pinned commit never selects a newer revision.
func CaptureGitLab(ctx context.Context, mirrors gitmirror.Store, directory string, delivery Delivery, mirrorURL string) (Checked, error) {
	return CaptureGitLabWithProvision(ctx, mirrors, directory, delivery, mirrorURL, nil)
}

// CaptureGitLabWithProvision selects the original preflight identity on retries.
func CaptureGitLabWithProvision(ctx context.Context, mirrors gitmirror.Store, directory string, delivery Delivery, mirrorURL string, source *ProvisionSource) (Checked, error) {
	return capture(ctx, "", &mirrors, directory, mirrors.Base, delivery, mirrorURL, source)
}

func capture(ctx context.Context, sourceRoot string, mirrors *gitmirror.Store, directory, base string, delivery Delivery, mirrorURL string, source *ProvisionSource) (Checked, error) {
	if err := ordinaryUser(); err != nil {
		return Checked{}, err
	}
	base = strings.TrimRight(base, "/")
	if err := ValidateGitLabSource(base); err != nil {
		return Checked{}, err
	}
	switch delivery {
	case DeliverBundles:
		if mirrorURL != "" {
			return Checked{}, errors.New("bundle delivery takes no mirror URL")
		}
	case DeliverMirror:
		if mirrors == nil {
			return Checked{}, errors.New("mirror delivery captures from the host mirrors, not local checkouts")
		}
		if err := ValidateMirrorURL(mirrorURL); err != nil {
			return Checked{}, err
		}
	default:
		return Checked{}, fmt.Errorf("unknown input delivery %q", delivery)
	}
	// A retained plan keeps its delivery; changing it needs a new capture.
	var pack *ProvisionPack
	if source != nil {
		pack = &source.Pack
	}
	sameSource := func(plan Plan) error {
		if plan.Delivered() != delivery || plan.MirrorURL != mirrorURL {
			return fmt.Errorf("the retained input plan delivers by %s; capture into a new directory to deliver by %s", plan.Delivered(), delivery)
		}
		if !sameProvisionPack(plan.Pack, pack) {
			return errors.New("retained input plan names a different provisioning pack")
		}
		return nil
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return Checked{}, errors.New("capture directory must be a clean absolute path")
	}
	createErr := os.Mkdir(directory, 0o700)
	if createErr != nil && !errors.Is(createErr, os.ErrExist) {
		return Checked{}, createErr
	}
	root, err := privateDirectory(directory)
	if err != nil {
		return Checked{}, err
	}
	defer func() { _ = root.Close() }()
	if createErr != nil {
		if _, err := root.Lstat("capture.lock"); err != nil {
			return Checked{}, fmt.Errorf("existing directory is not an owned input capture: %w", err)
		}
	}
	if err := checkCaptureNames(root); err != nil {
		return Checked{}, err
	}
	lease, err := lock(ctx, root, "capture.lock")
	if err != nil {
		return Checked{}, err
	}
	defer func() { _ = lease.Close() }()
	if err := clearPending(root, manifestName); err != nil {
		return Checked{}, err
	}
	if data, err := readSmall(root, manifestName); err == nil {
		checked, err := verify(ctx, root, data, nil)
		if err == nil && checked.Plan.GitLabBaseURL != base {
			return Checked{}, errors.New("completed input set has another GitLab source")
		}
		if err == nil {
			err = sameSource(checked.Plan)
		}
		return checked, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return Checked{}, err
	}
	if err := clearPending(root, planName); err != nil {
		return Checked{}, err
	}
	var plan Plan
	var provision []byte
	data, err := readSmall(root, planName)
	if errors.Is(err, os.ErrNotExist) {
		var catalogBytes []byte
		var catalog repository.Manifest
		var parseErr error
		provision, catalogBytes, catalog, parseErr = captureRecipe(source)
		if parseErr != nil {
			return Checked{}, parseErr
		}
		revisions, resolveErr := resolveInputs(ctx, sourceRoot, mirrors, base, catalog.Entries())
		if resolveErr != nil {
			return Checked{}, resolveErr
		}
		plan = Plan{Schema: 2, GitLabBaseURL: base, RepositoryManifest: string(catalogBytes), ProvisionSHA256: sum(provision), Delivery: delivery, MirrorURL: mirrorURL, Repositories: revisions, Pack: pack}
		if _, err := validatePlan(plan); err != nil {
			return Checked{}, err
		}
		if err := saveJSON(root, planName, plan); err != nil {
			return Checked{}, err
		}
	} else if err != nil {
		return Checked{}, err
	} else if err := decode(data, &plan); err != nil {
		return Checked{}, err
	}
	entries, err := validatePlan(plan)
	if err != nil {
		return Checked{}, err
	}
	if plan.GitLabBaseURL != base {
		return Checked{}, errors.New("pending input set has another GitLab source")
	}
	if err := sameSource(plan); err != nil {
		return Checked{}, err
	}
	if err := clearPending(root, provisionName); err != nil {
		return Checked{}, err
	}
	if file, err := hashFile(ctx, root, provisionName); errors.Is(err, os.ErrNotExist) {
		if provision == nil {
			var readErr error
			if source != nil {
				provision, readErr = source.read()
			} else {
				provision, readErr = provisionArchive()
			}
			if readErr != nil {
				return Checked{}, readErr
			}
		}
		if sum(provision) != plan.ProvisionSHA256 {
			return Checked{}, errors.New("pending input plan requires its original provisioning bundle")
		}
		if err := publishFile(root, provisionName, bytes.NewReader(provision)); err != nil {
			return Checked{}, err
		}
	} else if err != nil {
		return Checked{}, err
	} else if file.SHA256 != plan.ProvisionSHA256 {
		return Checked{}, errors.New("captured provisioning bytes changed")
	}
	var capturedBytes int64
	for _, name := range []string{planName, provisionName} {
		file, err := hashFile(ctx, root, name)
		if err != nil {
			return Checked{}, err
		}
		capturedBytes += file.Bytes
	}
	if plan.Delivered() == DeliverMirror {
		// Nothing is exported, but each pinned commit must still be in its
		// mirror, free of submodules and LFS, and served at the plan's URL.
		hold, err := mirrors.Hold(ctx)
		if err != nil {
			return Checked{}, err
		}
		defer func() { _ = hold.Close() }()
		if err := bounded(ctx, len(plan.Repositories), func(i int) error {
			_, served := plan.remotes(entries[i])
			if err := checkMirrorDelivery(ctx, mirrors.Path(entries[i]), served, plan.Repositories[i]); err != nil {
				return fmt.Errorf("capture %s: %w", plan.Repositories[i].Path, err)
			}
			return nil
		}); err != nil {
			return Checked{}, err
		}
	}
	var pending []int
	for i := range plan.bundles() {
		name := bundleName(i)
		if err := clearPending(root, name); err != nil {
			return Checked{}, err
		}
		if file, err := openFile(root, name, 0o400); err == nil {
			info, statErr := file.Stat()
			_ = file.Close()
			if statErr != nil {
				return Checked{}, statErr
			}
			capturedBytes += info.Size()
			if info.Size() <= 0 || info.Size() > fileLimit || capturedBytes > totalLimit {
				return Checked{}, errors.New("retained input files exceed their size budget")
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return Checked{}, err
		}
		pending = append(pending, i)
	}
	if mirrors != nil && len(pending) > 0 {
		hold, err := mirrors.Hold(ctx)
		if err != nil {
			return Checked{}, err
		}
		defer func() { _ = hold.Close() }()
	}
	var budget sync.Mutex
	if err := bounded(ctx, len(pending), func(n int) error {
		i := pending[n]
		revision := plan.Repositories[i]
		temporary, err := os.MkdirTemp("", "forge-base-input-export-")
		if err != nil {
			return err
		}
		exportErr := func() error {
			local := filepath.Join(temporary, "repository.bundle")
			if err := createBundle(ctx, sourceRoot, mirrors, base, entries[i], revision, "", local); err != nil {
				return err
			}
			info, err := os.Stat(local)
			if err != nil {
				return err
			}
			budget.Lock()
			if info.Size() <= 0 || info.Size() > fileLimit || capturedBytes+info.Size() > totalLimit {
				budget.Unlock()
				return errors.New("repository input exceeds the remaining size budget")
			}
			capturedBytes += info.Size()
			budget.Unlock()
			file, err := os.Open(local)
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			return publishFile(root, bundleName(i), contextReader{ctx: ctx, reader: file})
		}()
		_ = os.RemoveAll(temporary)
		if exportErr != nil {
			return fmt.Errorf("capture %s: %w", revision.Path, exportErr)
		}
		return nil
	}); err != nil {
		return Checked{}, err
	}
	manifest := Manifest{Schema: 1}
	names := []string{planName, provisionName}
	for i := range plan.bundles() {
		names = append(names, bundleName(i))
	}
	for _, name := range names {
		file, err := hashFile(ctx, root, name)
		if err != nil {
			return Checked{}, err
		}
		manifest.Files = append(manifest.Files, file)
	}
	data, err = json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Checked{}, err
	}
	data = append(data, '\n')
	checked, err := verify(ctx, root, data, nil)
	if err != nil {
		return Checked{}, err
	}
	if err := publishFile(root, manifestName, bytes.NewReader(data)); err != nil {
		return Checked{}, err
	}
	return checked, nil
}

// Verify checks private copies of the exact approved bytes. Git parses only
// those copies, so a source rename after hashing cannot retarget verification.
func Verify(ctx context.Context, directory, approved string) (Checked, error) {
	return approvedInputs(ctx, directory, approved, nil)
}

// The consumer runs before the checked snapshot is closed or removed.
func approvedInputs(ctx context.Context, directory, approved string, consume func(Checked, *os.Root, string) error) (Checked, error) {
	if err := ordinaryUser(); err != nil {
		return Checked{}, err
	}
	if !digestPattern.MatchString(approved) {
		return Checked{}, errors.New("an approved input manifest SHA-256 is required")
	}
	root, err := privateDirectory(directory)
	if err != nil {
		return Checked{}, err
	}
	defer func() { _ = root.Close() }()
	data, err := readSmall(root, manifestName)
	if err != nil {
		return Checked{}, err
	}
	if sum(data) != approved {
		return Checked{}, errors.New("input manifest differs from approved bytes")
	}
	return verify(ctx, root, data, consume)
}

func decodeInputManifest(data []byte) (Manifest, int64, error) {
	var manifest Manifest
	var total int64
	if err := decode(data, &manifest); err != nil {
		return manifest, 0, err
	}
	// A plan and a provisioning recipe, then a bundle per repository when the
	// plan delivers by bundles.
	if manifest.Schema != 1 || len(manifest.Files) < 2 || len(manifest.Files) > 258 {
		return manifest, 0, errors.New("invalid input manifest")
	}
	for i, file := range manifest.Files {
		name := bundleName(i - 2)
		if i == 0 {
			name = planName
		}
		if i == 1 {
			name = provisionName
		}
		if i == 0 && file.Bytes > 1<<20 || i == 1 && file.Bytes > 64<<20 {
			return manifest, 0, errors.New("input metadata or provisioning archive exceeds its limit")
		}
		if file.Name != name || file.Bytes <= 0 || file.Bytes > fileLimit || !digestPattern.MatchString(file.SHA256) {
			return manifest, 0, errors.New("invalid declared input file")
		}
		total += file.Bytes
	}
	if total > totalLimit {
		return manifest, 0, errors.New("application input set exceeds its limit")
	}
	return manifest, total, nil
}

func verify(ctx context.Context, root *os.Root, data []byte, consume func(Checked, *os.Root, string) error) (Checked, error) {
	checked := Checked{ManifestSHA256: sum(data)}
	manifest, total, err := decodeInputManifest(data)
	if err != nil {
		return checked, err
	}
	checked.TotalBytes = total
	expected := map[string]bool{manifestName: true, "capture.lock": true}
	for _, file := range manifest.Files {
		expected[file.Name] = true
	}
	directory, err := root.Open(".")
	if err != nil {
		return checked, err
	}
	names, readErr := directory.Readdirnames(-1)
	_ = directory.Close()
	if readErr != nil {
		return checked, readErr
	}
	for _, name := range names {
		if !expected[name] {
			return checked, errors.New("input set contains undeclared files")
		}
	}
	if _, err := root.Lstat("capture.lock"); err == nil {
		file, err := openFile(root, "capture.lock", 0o600)
		if err != nil {
			return checked, err
		}
		info, err := file.Stat()
		_ = file.Close()
		if err != nil || info.Size() != 0 {
			return checked, errors.New("invalid capture lock contents")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return checked, err
	}
	temporary, err := os.MkdirTemp("", "forge-base-input-snapshot-")
	if err != nil {
		return checked, err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	snapshot, err := os.OpenRoot(temporary)
	if err != nil {
		return checked, err
	}
	defer func() { _ = snapshot.Close() }()
	for _, file := range manifest.Files {
		source, err := openFile(root, file.Name, 0o400)
		if err != nil {
			return checked, err
		}
		err = publishFile(snapshot, file.Name, contextReader{ctx: ctx, reader: io.LimitReader(source, file.Bytes+1)})
		_ = source.Close()
		if err != nil {
			return checked, err
		}
		actual, err := hashFile(ctx, snapshot, file.Name)
		if err != nil || actual != file {
			return checked, errors.New("input file differs from declared bytes")
		}
	}
	planBytes, err := readSmall(snapshot, planName)
	if err != nil {
		return checked, err
	}
	if err := decode(planBytes, &checked.Plan); err != nil {
		return checked, err
	}
	if _, err := validatePlan(checked.Plan); err != nil {
		return checked, err
	}
	if checked.Plan.bundles()+2 != len(manifest.Files) || manifest.Files[1].SHA256 != checked.Plan.ProvisionSHA256 {
		return checked, errors.New("input files differ from their frozen plan")
	}
	if err := checkProvision(snapshot, checked.Plan); err != nil {
		return checked, err
	}
	// Mirror delivery carries no repository bytes to check: the commit IDs in
	// the plan are the inputs, and the builder's fetch verifies each object.
	if err := bounded(ctx, checked.Plan.bundles(), func(i int) error {
		revision := checked.Plan.Repositories[i]
		if err := verifyBundle(ctx, filepath.Join(temporary, bundleName(i)), revision); err != nil {
			return fmt.Errorf("verify %s: %w", revision.Path, err)
		}
		return nil
	}); err != nil {
		return checked, err
	}
	checked.Files = manifest.Files
	if consume != nil {
		return checked, consume(checked, snapshot, temporary)
	}
	return checked, nil
}
