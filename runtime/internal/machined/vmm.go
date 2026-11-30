package machined

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
)

const vmmCapability = "trusted-vmm"

type VMMStatus struct {
	Version           string `json:"version" yaml:"version"`
	Architecture      string `json:"architecture" yaml:"architecture"`
	ManifestSHA256    string `json:"manifest_sha256" yaml:"manifest_sha256"`
	Installed         bool   `json:"installed" yaml:"installed"`
	IntegrityVerified bool   `json:"integrity_verified" yaml:"integrity_verified"`
	BootTested        bool   `json:"boot_tested" yaml:"boot_tested"`
	ErrorCode         string `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

// VMMStatus checks the current native release's retained bytes. It never runs a
// program, opens KVM or chooses a replacement for a running machine's pin.
func (r *Registry) VMMStatus(ctx context.Context) (VMMStatus, error) {
	release, err := runtimevmm.Current(runtime.GOARCH)
	if err != nil {
		return VMMStatus{}, err
	}
	digest, err := release.ManifestSHA256()
	if err != nil {
		return VMMStatus{}, err
	}
	status := VMMStatus{Version: release.Version, Architecture: release.Architecture, ManifestSHA256: digest, ErrorCode: "approved-vmm-not-installed"}
	items, err := r.Artifacts(ctx)
	if err != nil {
		return status, err
	}
	for _, item := range items {
		if item.Description.Kind != runtimeimage.VMMKind || item.Description.ManifestSHA256 != digest {
			continue
		}
		status.Installed = true
		status.IntegrityVerified = verifyStoredArtifact(ctx, r.directory, item.Description) == nil
		if !status.IntegrityVerified {
			status.ErrorCode = "stored-vmm-failed-integrity"
			return status, nil
		}
		status.ErrorCode = ""
		return status, nil
	}
	return status, nil
}

func verifyStoredArtifact(ctx context.Context, directory string, description runtimeimage.Description) error {
	root, err := os.OpenRoot(filepath.Join(directory, "artifacts"))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	object, err := artifactObject(description)
	if err != nil {
		return err
	}
	info, err := root.Lstat(object)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o500 {
		return fmt.Errorf("stored artifact directory has unsafe permissions")
	}
	if err := checkStateOwner(filepath.Join(root.Name(), object)); err != nil {
		return err
	}
	bundle, err := runtimeimage.ReadBundle(filepath.Join(root.Name(), object), description.Kind)
	if err != nil {
		return err
	}
	if bundle.Description().ManifestSHA256 != description.ManifestSHA256 {
		return fmt.Errorf("stored artifact identity differs from the registry key")
	}
	if err := bundle.Verify(ctx, filepath.Join(root.Name(), object)); err != nil {
		return err
	}
	description = bundle.Description()
	manifest, err := description.Kind.ManifestName()
	if err != nil {
		return err
	}
	names := []string{manifest}
	for _, file := range description.Files {
		names = append(names, file.Path)
	}
	for _, name := range names {
		mode, err := description.StoredMode(name)
		if err != nil {
			return err
		}
		file, err := root.Lstat(object + "/" + name)
		if err != nil {
			return err
		}
		if !file.Mode().IsRegular() || file.Mode().Perm() != mode || file.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return fmt.Errorf("stored artifact member has unsafe permissions")
		}
		if err := checkStateOwner(filepath.Join(root.Name(), object, name)); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) VMMStatus(ctx context.Context) (VMMStatus, error) {
	var status VMMStatus
	err := c.request(ctx, http.MethodGet, "/v1/runtime/vmm", nil, &status)
	return status, err
}
