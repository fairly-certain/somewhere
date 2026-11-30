package machined

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type nativeMemoryCleanup struct{ nativeLauncher }

func newMemoryCleanupHost(directory string) memoryCleanupHost {
	return nativeMemoryCleanup{nativeLauncher{directory: directory, runner: runner.ExecRunner{}}}
}

type memoryFileRule struct {
	path     string
	maximum  int64
	owners   []memoryFileOwner
	expected *SnapshotFile
	copied   *SnapshotFile
	content  []byte
	required bool
}
type memoryFileOwner struct{ uid, gid, mode uint32 }
type memoryScope struct {
	kind, id, attempt, root string
	removeRoot, closed      bool
	owners                  []memoryFileOwner
	files                   []memoryFileRule
}

func memoryScopeKey(kind, id string) string { return kind + ":" + id }

// Layout comes from the capture and restore producers, never deletion input.
func memoryScopes(resources memoryResources) ([]memoryScope, error) {
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return nil, err
	}
	service := func(mode uint32) memoryFileOwner { return memoryFileOwner{uid, gid, mode} }
	scopes := []memoryScope{}
	for _, entry := range resources.Captures {
		c, a := entry.Capture, entry.Source
		if c.MachineID != a.MachineID || !importIDPattern.MatchString(c.ID) || !importIDPattern.MatchString(a.ID) || a.Plan.Spec.MemoryMiB <= 0 {
			return nil, ErrMachineDestruction
		}
		root := "memory-captures/" + c.ID
		capture := memoryScope{kind: "capture", id: c.ID, attempt: a.ID, root: root, removeRoot: true, closed: true, owners: []memoryFileOwner{service(0o700)}}
		scratch := memoryScope{kind: "scratch", id: c.ID, attempt: a.ID, root: "j/firecracker/" + a.ID + "/root", owners: []memoryFileOwner{service(0o700), {a.Plan.Identity.UID, a.Plan.Identity.GID, 0o700}}}
		for _, name := range []string{"memory", "state"} {
			maximum := int64(a.Plan.Spec.MemoryMiB) << 20
			if name == "state" {
				maximum = 64 << 20
			}
			rule := memoryFileRule{path: root + "/" + name, maximum: maximum, owners: []memoryFileOwner{service(0o400), service(0o600)}}
			if c.Artifacts != nil {
				file := c.Artifacts.Memory
				if name == "state" {
					file = c.Artifacts.State
				}
				rule.expected = &file
				rule.required = true
				rule.owners = []memoryFileOwner{service(0o400)}
			}
			capture.files = append(capture.files, rule)
			scratch.files = append(scratch.files, memoryFileRule{path: scratch.root + "/save-" + c.ID + "-" + name, maximum: maximum, owners: []memoryFileOwner{service(0o400), service(0o600), {a.Plan.Identity.UID, a.Plan.Identity.GID, 0o600}}})
		}
		receipt := memoryFileRule{path: root + "/receipt.json", maximum: 64 << 10, owners: []memoryFileOwner{service(0o400)}}
		if c.Artifacts != nil {
			receipt.content, err = json.Marshal(c.Artifacts)
			if err != nil {
				return nil, err
			}
			receipt.required = true
		}
		capture.files = append(capture.files, receipt, memoryFileRule{path: root + "/.receipt.json.prepare", maximum: 64 << 10, owners: []memoryFileOwner{service(0o600), service(0o400)}})
		scopes = append(scopes, capture, scratch)
	}
	for _, entry := range resources.Resumes {
		resume, a := entry.Resume, entry.Attempt
		if resume.AttemptID != a.ID || resume.MachineID != a.MachineID || a.ResumeGenerationID != resume.GenerationID || resume.Files != nil && validateResumeFileManifest(*resume.Files) != nil || resume.Files == nil && (validateSavedGeneration(entry.Generation) != nil || entry.Generation.ID != resume.GenerationID || entry.Generation.Machine.ID != a.MachineID || entry.Generation.Machine.Spec != a.Plan.Spec || !generationMatchesLaunch(entry.Generation, a.Plan)) {
			return nil, ErrMachineDestruction
		}
		root := "j/firecracker/" + a.ID + "/root/saved"
		scope := memoryScope{kind: "mapping", id: resume.ID, attempt: a.ID, root: root, removeRoot: true, closed: true, owners: []memoryFileOwner{{uid, a.Plan.Identity.GID, 0o550}, service(0o700), {uid, a.Plan.Identity.GID, 0o700}}}
		for _, name := range []string{"memory", "state"} {
			var file SnapshotFile
			if resume.Files != nil {
				file = resume.Files.Memory
				if name == "state" {
					file = resume.Files.State
				}
			} else {
				file = entry.Generation.Artifacts.Memory
				if name == "state" {
					file = entry.Generation.Artifacts.State
				}
			}
			target := memoryFileOwner{uid, a.Plan.Identity.GID, 0o440}
			rule := memoryFileRule{path: root + "/" + name, maximum: file.Bytes, owners: []memoryFileOwner{target}}
			if resume.Files != nil {
				rule.expected, rule.required = &file, true
			} else {
				rule.copied = &file
			}
			scope.files = append(scope.files, rule, memoryFileRule{path: root + "/." + name + ".prepare", maximum: file.Bytes + 1, owners: []memoryFileOwner{service(0o600), {uid, a.Plan.Identity.GID, 0o600}, target}})
		}
		var content []byte
		if resume.Files != nil {
			content, err = json.Marshal(resume.Files)
			if err != nil {
				return nil, err
			}
		}
		parent := "j/firecracker/" + a.ID
		scope.files = append(scope.files, memoryFileRule{path: parent + "/resume-files.json", maximum: 16384, owners: []memoryFileOwner{service(0o400)}, content: content, required: resume.Files != nil}, memoryFileRule{path: parent + "/.resume-files.json.prepare", maximum: 16385, owners: []memoryFileOwner{service(0o600), service(0o400)}})
		scopes = append(scopes, scope)
	}
	slices.SortFunc(scopes, func(a, b memoryScope) int {
		return strings.Compare(memoryScopeKey(a.kind, a.id), memoryScopeKey(b.kind, b.id))
	})
	return scopes, nil
}
func matchesMemoryOwner(file CleanupFileIdentity, owners []memoryFileOwner) bool {
	return slices.Contains(owners, memoryFileOwner{file.UID, file.GID, file.Mode})
}

func inspectMemoryScope(ctx context.Context, root *os.Root, mount uint64, scope memoryScope, all []memoryScope, prior *MemoryCleanupSet) (MemoryCleanupSet, error) {
	if prior != nil {
		if prior.Root != nil && (prior.Root.Path != scope.root || prior.Root.Kind != "directory" || validateCleanupFile(*prior.Root) != nil || !matchesMemoryOwner(*prior.Root, scope.owners)) {
			return MemoryCleanupSet{}, ErrMachineDestruction
		}
		previous := ""
		for _, file := range prior.Files {
			index := slices.IndexFunc(scope.files, func(rule memoryFileRule) bool { return rule.path == file.Path })
			if index < 0 || file.Path <= previous || validateCleanupFile(file) != nil || file.Kind != "regular" || file.Bytes > scope.files[index].maximum || !matchesMemoryOwner(file, scope.files[index].owners) {
				return MemoryCleanupSet{}, ErrMachineDestruction
			}
			previous = file.Path
		}
	}
	set := MemoryCleanupSet{Kind: scope.kind, ID: scope.id, AttemptID: scope.attempt, Files: []CleanupFileIdentity{}}
	parent, err := inspectCleanupFileLimit(ctx, root, scope.root, mount, 0)
	if errors.Is(err, os.ErrNotExist) {
		if prior == nil {
			for _, rule := range scope.files {
				if rule.required {
					return set, ErrMachineDestruction
				}
			}
			return set, nil
		}
		if prior.Root != nil && !scope.removeRoot {
			return set, ErrMachineDestruction
		}
	} else if err != nil {
		return set, err
	} else {
		if parent.Kind != "directory" || !matchesMemoryOwner(parent, scope.owners) {
			return set, ErrMachineDestruction
		}
		set.Root = &parent
		if prior != nil && (prior.Root == nil || !sameCleanupFile(parent, *prior.Root)) {
			return set, ErrMachineDestruction
		}
		names, err := cleanupDirectoryNames(root, scope.root)
		if err != nil {
			return set, err
		}
		for _, name := range names {
			full := scope.root + "/" + name
			if scope.closed && !slices.ContainsFunc(scope.files, func(rule memoryFileRule) bool { return rule.path == full }) {
				return set, ErrMachineDestruction
			}
			if !scope.closed && strings.HasPrefix(name, "save-") && !slices.ContainsFunc(all, func(other memoryScope) bool {
				return other.kind == "scratch" && other.root == scope.root && slices.ContainsFunc(other.files, func(rule memoryFileRule) bool { return rule.path == full })
			}) {
				return set, ErrMachineDestruction
			}
		}
	}
	for _, rule := range scope.files {
		file, err := inspectCleanupFileLimit(ctx, root, rule.path, mount, rule.maximum)
		if errors.Is(err, os.ErrNotExist) {
			if prior == nil && rule.required {
				return set, ErrMachineDestruction
			}
			continue
		}
		if err != nil {
			return set, err
		}
		if set.Root == nil || file.Kind != "regular" || !matchesMemoryOwner(file, rule.owners) {
			return set, ErrMachineDestruction
		}
		if prior != nil {
			index := slices.IndexFunc(prior.Files, func(old CleanupFileIdentity) bool { return old.Path == file.Path })
			if index < 0 || !sameCleanupFile(file, prior.Files[index]) {
				return set, ErrMachineDestruction
			}
		} else {
			if expected := rule.expected; expected != nil && (file.Bytes != expected.Bytes || file.SHA256 != expected.SHA256 || file.Device != expected.Device || file.Inode != expected.Inode) {
				return set, ErrMachineDestruction
			}
			if expected := rule.copied; expected != nil && (file.Bytes != expected.Bytes || file.SHA256 != expected.SHA256) {
				return set, ErrMachineDestruction
			}
			if rule.content != nil && (file.Bytes != int64(len(rule.content)) || file.SHA256 != digest(rule.content)) {
				return set, ErrMachineDestruction
			}
		}
		set.Files = append(set.Files, file)
	}
	slices.SortFunc(set.Files, func(a, b CleanupFileIdentity) int { return strings.Compare(a.Path, b.Path) })
	return set, nil
}

func (n nativeMemoryCleanup) inactive(ctx context.Context, resources memoryResources) error {
	for _, a := range resources.Attempts {
		if err := n.requireInactiveFiles(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

// releasedWakeAttempt reports a wake that a machine stop released before it
// started a VMM. A later wake of the same generation deletes its resume record
// (resumes.go), so it may have no boot directory, like an early attempt. Files
// that do exist are still inspected.
func releasedWakeAttempt(a LaunchAttempt, resumes []memoryResumeResource) bool {
	if a.Mode != machineMode || a.ResumeGenerationID == "" || a.Stage != "stopped" || a.Desired != "stopped" || !reflect.DeepEqual(a.Process, LaunchObservation{}) {
		return false
	}
	return !slices.ContainsFunc(resumes, func(item memoryResumeResource) bool { return item.Attempt.ID == a.ID })
}

func (n nativeMemoryCleanup) inspect(ctx context.Context, resources memoryResources, prior []MemoryCleanupSet) ([]MemoryCleanupSet, error) {
	scopes, err := memoryScopes(resources)
	if err != nil {
		return nil, err
	}
	if prior != nil && len(prior) != len(scopes) {
		return nil, ErrMachineDestruction
	}
	root, err := os.OpenRoot(n.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	mount, err := cleanupRootMount(root)
	if err != nil {
		return nil, err
	}
	sets := []MemoryCleanupSet{}
	for _, a := range resources.Attempts {
		if unpreparedColdAttempt(a) {
			continue
		}
		early := releasedWakeAttempt(a, resources.Resumes) || slices.ContainsFunc(resources.Resumes, func(item memoryResumeResource) bool {
			return item.Attempt.ID == a.ID && item.Resume.Stage == "planned" && item.Resume.Files == nil
		})
		boot, err := openBootDirectory(n.directory, a.ID)
		if errors.Is(err, os.ErrNotExist) && early {
			continue
		}
		if err != nil {
			return nil, err
		}
		_ = boot.Close()
		directory, err := inspectCleanupFileLimit(ctx, root, "j/firecracker/"+a.ID+"/root", mount, 0)
		if errors.Is(err, os.ErrNotExist) && early {
			continue
		}
		if err != nil {
			return nil, err
		}
		uid, gid, err := snapshotFileOwner()
		if err != nil {
			return nil, err
		}
		if directory.Kind != "directory" || !matchesMemoryOwner(directory, []memoryFileOwner{{uid, gid, 0o700}, {a.Plan.Identity.UID, a.Plan.Identity.GID, 0o700}}) {
			return nil, ErrMachineDestruction
		}
	}
	if len(resources.Captures) > 0 {
		parent, err := inspectCleanupFileLimit(ctx, root, "memory-captures", mount, 0)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		uid, gid, ownerErr := snapshotFileOwner()
		if ownerErr != nil {
			return nil, ownerErr
		}
		if err == nil && (parent.Kind != "directory" || !matchesMemoryOwner(parent, []memoryFileOwner{{uid, gid, 0o700}})) {
			return nil, ErrMachineDestruction
		}
	}
	for i, scope := range scopes {
		var previous *MemoryCleanupSet
		if prior != nil {
			previous = &prior[i]
			if previous.Kind != scope.kind || previous.ID != scope.id || previous.AttemptID != scope.attempt {
				return nil, ErrMachineDestruction
			}
		}
		set, err := inspectMemoryScope(ctx, root, mount, scope, scopes, previous)
		if err != nil {
			return nil, err
		}
		sets = append(sets, set)
	}
	return sets, nil
}
func (n nativeMemoryCleanup) Review(ctx context.Context, resources memoryResources) ([]MemoryCleanupSet, error) {
	if err := n.inactive(ctx, resources); err != nil {
		return nil, err
	}
	return n.inspect(ctx, resources, nil)
}
func removeMemoryEntry(ctx context.Context, root *os.Root, mount uint64, entry CleanupFileIdentity) error {
	current, err := inspectCleanupFileLimit(ctx, root, entry.Path, mount, entry.Bytes)
	if errors.Is(err, os.ErrNotExist) {
		return syncCleanupParent(ctx, root, mount, entry.Path)
	}
	if err != nil {
		return err
	}
	if !sameCleanupFile(current, entry) {
		return ErrMachineDestruction
	}
	if err := root.Remove(entry.Path); err != nil {
		return err
	}
	return syncCleanupParent(ctx, root, mount, entry.Path)
}
func (n nativeMemoryCleanup) Remove(ctx context.Context, resources memoryResources, sets []MemoryCleanupSet) error {
	if err := n.inactive(ctx, resources); err != nil {
		return err
	}
	if _, err := n.inspect(ctx, resources, sets); err != nil {
		return err
	}
	scopes, err := memoryScopes(resources)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(n.directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	mount, err := cleanupRootMount(root)
	if err != nil {
		return err
	}
	for i, set := range sets {
		for _, file := range slices.Backward(set.Files) {
			if err := removeMemoryEntry(ctx, root, mount, file); err != nil {
				return err
			}
		}
		if scopes[i].removeRoot && set.Root != nil {
			if err := removeMemoryEntry(ctx, root, mount, *set.Root); err != nil {
				return err
			}
		}
	}
	remaining, err := n.inspect(ctx, resources, sets)
	if err != nil {
		return err
	}
	for i, set := range remaining {
		if len(set.Files) != 0 || scopes[i].removeRoot && set.Root != nil {
			return ErrMachineDestruction
		}
	}
	return n.inactive(ctx, resources)
}
