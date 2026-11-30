package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"io"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

func (n nativeResumes) savedDirectory(attempt LaunchAttempt, create bool) (*os.Root, error) {
	if err := n.validate(attempt); err != nil {
		return nil, err
	}
	parent, err := openBootDirectory(n.directory, attempt.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	jail, err := parent.OpenRoot("root")
	if err != nil {
		return nil, err
	}
	defer func() { _ = jail.Close() }()
	if create {
		if err := jail.Mkdir("saved", 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err := jail.Lstat("saved")
		if err != nil {
			return nil, err
		}
		var stat unix.Stat_t
		if err := unix.Lstat(attempt.Plan.JailRoot+"/saved", &stat); err != nil {
			return nil, err
		}
		if !info.IsDir() || stat.Uid != 0 || (stat.Gid != attempt.Plan.Identity.GID || info.Mode().Perm() != 0o550) && (int64(stat.Gid) != int64(os.Getegid()) || info.Mode().Perm() != 0o700) {
			return nil, ErrResume
		}
		if err := jail.Chown("saved", 0, int(attempt.Plan.Identity.GID)); err != nil {
			return nil, err
		}
		if err := jail.Chmod("saved", 0o550); err != nil {
			return nil, err
		}
	}
	info, err := jail.Lstat("saved")
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Lstat(attempt.Plan.JailRoot+"/saved", &stat); err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o550 || stat.Uid != 0 || stat.Gid != attempt.Plan.Identity.GID {
		return nil, ErrResume
	}
	return jail.OpenRoot("saved")
}

func (n nativeResumes) PrepareFiles(ctx context.Context, generation SavedGeneration, attempt LaunchAttempt) (ResumeFiles, error) {
	var files ResumeFiles
	if validateSavedGeneration(generation) != nil || attempt.ResumeGenerationID != generation.ID || attempt.MachineID != generation.Machine.ID {
		return files, ErrResume
	}
	target, err := n.savedDirectory(attempt, true)
	if err != nil {
		return files, err
	}
	defer func() { _ = target.Close() }()
	boot, err := openBootDirectory(n.directory, attempt.ID)
	if err != nil {
		return files, err
	}
	defer func() { _ = boot.Close() }()
	if file, err := openBootFile(boot, "resume-files.json", 0o400); err == nil {
		defer func() { _ = file.Close() }()
		if err := decodeResumeFiles(file, &files); err != nil {
			return files, err
		}
		return files, n.verifyResumeFiles(ctx, generation, attempt, files)
	} else if !errors.Is(err, os.ErrNotExist) {
		return files, err
	}
	source, err := n.openCaptureDirectory(generation.Artifacts.ID)
	if err != nil {
		return files, err
	}
	defer func() { _ = source.Close() }()
	if err := n.verifyCaptureFiles(ctx, generation.Artifacts); err != nil {
		return files, err
	}
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return files, err
	}
	for _, name := range []string{"memory", "state"} {
		expected := generation.Artifacts.Memory
		if name == "state" {
			expected = generation.Artifacts.State
		}
		file, err := openLaunchFile(source, name, uid, gid, 0o400)
		if err != nil {
			return files, err
		}
		err = installLaunchFile(ctx, target, name, file, bytesSnapshotFile(expected), 0, attempt.Plan.Identity.GID, 0o440)
		err = errors.Join(err, file.Close())
		if err != nil {
			return files, err
		}
	}
	memory, err := inspectSnapshotOwned(ctx, target, "memory", generation.Artifacts.Memory.Bytes, generation.Artifacts.Memory.Bytes, 0, attempt.Plan.Identity.GID, 0o440)
	if err != nil {
		return files, err
	}
	state, err := inspectSnapshotOwned(ctx, target, "state", generation.Artifacts.State.Bytes, generation.Artifacts.State.Bytes, 0, attempt.Plan.Identity.GID, 0o440)
	if err != nil {
		return files, err
	}
	files = ResumeFiles{GenerationID: generation.ID, AttemptID: attempt.ID, Memory: memory, State: state}
	if err := validateResumeFiles(files, generation, attempt.ID); err != nil {
		return files, err
	}
	data, err := json.Marshal(files)
	if err != nil {
		return files, err
	}
	err = installLaunchFile(ctx, boot, "resume-files.json", bytes.NewReader(data), bytesLaunchFile(data), uid, gid, 0o400)
	return files, err
}

func (n nativeResumes) verifyResumeFiles(ctx context.Context, generation SavedGeneration, attempt LaunchAttempt, files ResumeFiles) error {
	if validateResumeFiles(files, generation, attempt.ID) != nil || attempt.ResumeGenerationID != generation.ID {
		return ErrResume
	}
	root, err := n.savedDirectory(attempt, false)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	memory, err := inspectSnapshotOwned(ctx, root, "memory", files.Memory.Bytes, files.Memory.Bytes, 0, attempt.Plan.Identity.GID, 0o440)
	if err != nil || !reflect.DeepEqual(memory, files.Memory) {
		return errors.Join(ErrResume, err)
	}
	state, err := inspectSnapshotOwned(ctx, root, "state", files.State.Bytes, files.State.Bytes, 0, attempt.Plan.Identity.GID, 0o440)
	if err != nil || !reflect.DeepEqual(state, files.State) {
		return errors.Join(ErrResume, err)
	}
	return nil
}

func bytesSnapshotFile(file SnapshotFile) runtimeimage.File {
	return runtimeimage.File{SHA256: file.SHA256, Bytes: file.Bytes}
}
func decodeResumeFiles(reader io.Reader, files *ResumeFiles) error {
	decoder := json.NewDecoder(io.LimitReader(reader, 16385))
	decoder.DisallowUnknownFields()
	if decoder.Decode(files) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return ErrResume
	}
	return nil
}
