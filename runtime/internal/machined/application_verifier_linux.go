package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

type applicationVerifier struct {
	file   *os.File
	sha256 string
}

func selectApplicationVerifier(ctx context.Context, host launchHost, retained string) (*applicationVerifier, error) {
	if retained == "" {
		path, err := host.Supervisor(ctx)
		if err != nil {
			return nil, err
		}
		retained = filepath.Base(filepath.Dir(path))
	}
	if !artifactDigestPattern.MatchString(retained) {
		return nil, ErrBuilderPreparation
	}
	path := filepath.Join(supervisorDirectory, retained, "sw-machined")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		path = filepath.Join(supervisorDirectory, retained, "forge")
	}
	if err := verifySupervisor(ctx, path); err != nil {
		return nil, err
	}
	file, err := openBootFilePath(path, 0o755)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	_, err = io.Copy(hash, launchReader{ctx, file})
	if err != nil || hex.EncodeToString(hash.Sum(nil)) != retained {
		_ = file.Close()
		return nil, errors.Join(ErrBuilderPreparation, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &applicationVerifier{file: file, sha256: retained}, nil
}

func (v *applicationVerifier) inspectStorage(ctx context.Context, inputs baseseal.Inputs, storage *SealingStorage) (ApplicationInputReview, error) {
	var review ApplicationInputReview
	storageSHA := ""
	if storage != nil {
		storageSHA = sealingDigest(storage)
	}
	if err := v.inspectMetadataStorage(ctx, "inspect-sealing-inputs", inputs, &review, storageSHA); err != nil {
		return review, err
	}
	if review.Validate() != nil || review.VerifierSHA256 != v.sha256 || review.Data.SealingSHA256 != inputs.SHA256 || review.StorageSHA256 != storageSHA {
		return review, ErrBuilderPreparation
	}
	return review, nil
}
func (v *applicationVerifier) inspectClone(ctx context.Context, inputs baseseal.Inputs) (baseverify.Recipe, error) {
	return v.inspectCloneOperation(ctx, "inspect-clone-inputs", inputs)
}
func (v *applicationVerifier) inspectProbe(ctx context.Context, inputs baseseal.Inputs) (baseverify.Recipe, error) {
	return v.inspectCloneOperation(ctx, "inspect-probe-inputs", inputs)
}
func (v *applicationVerifier) inspectCloneOperation(ctx context.Context, operation string, inputs baseseal.Inputs) (baseverify.Recipe, error) {
	var recipe baseverify.Recipe
	if err := v.inspectMetadata(ctx, operation, inputs, &recipe); err != nil {
		return recipe, err
	}
	if recipe.Validate() != nil || recipe.VerifierSHA256 != v.sha256 || recipe.Data.SealingSHA256 != inputs.SHA256 {
		return recipe, errors.Join(baseverify.ErrInspection, errors.New("refused check: recipe.Validate() != nil || recipe.VerifierSHA256 != v.sha256 || recipe.Data.SealingSHA256 != inputs.SHA256"))
	}
	return recipe, nil
}
func (v *applicationVerifier) inspectMetadata(ctx context.Context, operation string, inputs baseseal.Inputs, result any) error {
	return v.inspectMetadataStorage(ctx, operation, inputs, result, "")
}
func (v *applicationVerifier) inspectMetadataStorage(ctx context.Context, operation string, inputs baseseal.Inputs, result any, storageSHA string) error {
	if storageSHA != "" && (operation != "inspect-sealing-inputs" || !artifactDigestPattern.MatchString(storageSHA)) {
		return ErrBuilderPreparation
	}
	if err := inputs.Validate(); err != nil {
		return err
	}
	return v.inspectApprovedMetadata(ctx, operation, inputs, result, storageSHA)
}

func (v *applicationVerifier) inspectBuildWork(ctx context.Context, inputs basework.Inputs) (basework.Review, error) {
	var review basework.Review
	if inputs.Validate() != nil {
		return review, basework.ErrWork
	}
	if err := v.inspectApprovedMetadata(ctx, "inspect-public-build-inputs", inputs, &review, ""); err != nil {
		return review, err
	}
	if review.Validate() != nil || review.InputsSHA256 != inputs.SHA256 {
		return review, basework.ErrWork
	}
	if review.CompanionSHA256 != v.sha256 {
		return review, companionPinRefusal(review.CompanionSHA256, v.sha256)
	}
	return review, nil
}

// companionPinRefusal says that retained work was planned for another
// companion than the one this runtime verifies with, so it cannot continue.
func companionPinRefusal(pinned, runtime string) error {
	return errors.Join(basework.ErrWork, fmt.Errorf("the plan pins companion sha256:%s; this runtime verifies with sha256:%s", pinned, runtime))
}

func (v *applicationVerifier) inspectDataWork(ctx context.Context, approval basework.DataApproval) (basework.DataReview, error) {
	var review basework.DataReview
	if approval.Inputs.Validate() != nil || approval.Build.Validate() != nil || approval.Completed.Validate(approval.Build.Review) != nil {
		return review, basework.ErrWork
	}
	if err := v.inspectApprovedMetadata(ctx, "inspect-public-data-inputs", approval, &review, ""); err != nil {
		return review, err
	}
	if review.Validate() != nil || review.InputsSHA256 != approval.Inputs.SHA256 {
		return review, basework.ErrWork
	}
	if review.CompanionSHA256 != v.sha256 {
		return review, companionPinRefusal(review.CompanionSHA256, v.sha256)
	}
	return review, nil
}

func (v *applicationVerifier) inspectApprovedMetadata(ctx context.Context, operation string, inputs any, result any, storageSHA string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := json.Marshal(inputs)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "internal", operation) //nolint:forbidigo // debt(process): re-executes forge from fd 3 to inspect metadata
	if storageSHA != "" {
		command.Args = append(command.Args, "--storage-sha256", storageSHA)
	}
	command.ExtraFiles = []*os.File{v.file}
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	command.Stdin = bytes.NewReader(raw)
	var output, diagnostic preparationOutput
	command.Stdout, command.Stderr = &output, &diagnostic
	if err := command.Run(); err != nil {
		// The companion is the host's own forge, so its last stderr line is
		// the refusal it printed, bounded like every retained detail.
		lines := strings.Split(strings.TrimSpace(diagnostic.String()), "\n")
		return errors.Join(ErrBuilderPreparation, fmt.Errorf("companion %s: %w: %s", operation, err, flattenRefusal(errors.New(lines[len(lines)-1]))), ctx.Err())
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(result) != nil {
		return ErrBuilderPreparation
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrBuilderPreparation
	}
	return nil
}
