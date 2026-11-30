package machined

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

type lostBuilderImageReply struct {
	http.RoundTripper
	lost bool
}

func (h *lostBuilderImageReply) RoundTrip(q *http.Request) (*http.Response, error) {
	response, err := h.RoundTripper.RoundTrip(q)
	if err == nil && !h.lost && q.Method == http.MethodPost && q.URL.Path == "/v1/builder-storage" && response.StatusCode == http.StatusOK {
		h.lost = true
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		return nil, errors.New("builder acknowledgement lost")
	}
	return response, err
}

// Unix transport, definition, immutable request and retained manifest are real.
// Image import receipts, native allocation and guest formatting are declared
// components; this test does not claim a Docker build or boot qualification.
func TestReusableImageAdmissionPrecedesAllocationAndSurvivesLostAckAndReopen(t *testing.T) {
	t.Parallel()
	r, original, physical, _, _, _, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	failed, contacts := false, 0
	r.launcher = completeRestoreGuestHost(t, completeRestoreLaunch{physical}, directory, &failed, &contacts)
	disks := r.diskHost.(*diskHostDouble)
	effects := 0
	disks.hook = func(string, ImageTemplate, RootDisk) { effects++ }
	client := registryTestClient(t, r)
	defer client.Close()
	q := BuilderStorageRequest{Profile: ReusableBuilderProfile, RequestID: strings.Repeat("a", 32), Spec: original.Spec,
		Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}, {Key: "containers", CapacityBytes: 32 << 20}}}
	q.Spec.Name, q.Spec.CPUs, q.Spec.MemoryMiB = "image-reviewed-builder", 3, 768
	var definitions int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machines").Scan(&definitions); err != nil {
		t.Fatal(err)
	}
	checkNoEffects := func() {
		t.Helper()
		var builders, machines int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_storage").Scan(&builders); err != nil {
			t.Fatal(err)
		}
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machines").Scan(&machines); err != nil || builders != 0 || machines != definitions || effects != 0 || contacts != 0 {
			t.Fatal("image refusal crossed definition, allocation or guest admission", builders, machines, effects, contacts, err)
		}
	}
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, reusableImageCapability)
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
		t.Fatal("older service received reusable creation")
	}
	client.http.Transport = transport
	checkNoEffects()
	for _, edit := range []struct {
		name, detail string
		change       func(*runtimeimage.Manifest)
	}{
		{"extra private input", "private.env image sha256:" + strings.Repeat("e", 64) + " runtime absent", func(m *runtimeimage.Manifest) { m.Inputs.Context["private.env"] = strings.Repeat("e", 64) }},
		{"changed recipe", "configure.sh image sha256:" + strings.Repeat("e", 64) + " runtime sha256:", func(m *runtimeimage.Manifest) { m.Inputs.Context["configure.sh"] = strings.Repeat("e", 64) }},
		{"missing recipe", "build.py image absent runtime sha256:", func(m *runtimeimage.Manifest) { delete(m.Inputs.Context, "build.py") }},
		{"changed unit", "sw-guestd.service image sha256:" + strings.Repeat("e", 64), func(m *runtimeimage.Manifest) { m.Inputs.Context["sw-guestd.service"] = strings.Repeat("e", 64) }},
		{"other pinned OS", "pins image sha256:", func(m *runtimeimage.Manifest) {
			m.Inputs.Pins.UbuntuImage = "ubuntu:24.04@sha256:" + strings.Repeat("e", 64)
		}},
	} {
		changed := q
		changed.Spec.ImageSHA256 = retainImageVariant(t, r, q.Spec.ImageSHA256, edit.change)
		_, err := client.CreateBuilderStorage(t.Context(), changed)
		var refusal *RuntimeError
		if !errors.As(err, &refusal) || refusal.Code != "reusable-image-rejected" || !strings.Contains(refusal.Message, "canonical closed bootstrap recipe") {
			t.Fatal("noncanonical image did not report recipe admission refusal", edit.name, err)
		}
		if refusal.Step != "image-admission" || !strings.Contains(refusal.Detail, "does not match this runtime's recipe") || !strings.Contains(refusal.Detail, edit.detail) || strings.Contains(refusal.Detail, ErrBuilderStorage.Error()) {
			t.Fatalf("%s refusal did not name its step and digests: step %q detail %q", edit.name, refusal.Step, refusal.Detail)
		}
		checkNoEffects()
	}
	_, unknown := client.CreateBuilderStorage(t.Context(), BuilderStorageRequest{Profile: q.Profile, RequestID: q.RequestID, Spec: MachineSpec{}, Data: q.Data})
	var invalid *RuntimeError
	if errors.As(unknown, &invalid) {
		t.Fatal("client validation should refuse an empty definition before contact", invalid)
	}
	missing := q
	missing.Spec.ImageSHA256 = strings.Repeat("f", 64)
	_, err := client.CreateBuilderStorage(t.Context(), missing)
	var refusal *RuntimeError
	if !errors.As(err, &refusal) || refusal.Step != "image-admission" || !strings.Contains(refusal.Detail, "is not an imported artifact") {
		t.Fatal("unimported image refusal did not name its step and cause", err)
	}
	checkNoEffects()
	if err := client.request(t.Context(), http.MethodPost, "/v1/builder-storage", map[string]any{"profile": q.Profile, "request_id": q.RequestID, "spec": q.Spec, "image": map[string]string{"policy": runtimeimage.ReusableImagePolicy}}, nil); err == nil {
		t.Fatal("caller selected its own image approval")
	}
	checkNoEffects()
	lost := &lostBuilderImageReply{RoundTripper: transport}
	client.http.Transport = lost
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil || !lost.lost {
		t.Fatal("lost acknowledgement did not reach completed builder", err)
	}
	client.http.Transport = transport
	items, err := client.BuilderStorages(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "ready" || items[0].Image == nil || items[0].Request.ImagePolicy != "forge-bootstrap-recipe-v1" {
		t.Fatal("completed builder lost image admission", err)
	}
	ready := items[0]
	imagePath := filepath.Join(r.directory, "artifacts", "objects", "image", q.Spec.ImageSHA256, "image.json")
	rawManifest, err := os.ReadFile(imagePath)
	if err != nil || !bytes.Equal(rawManifest, ready.Image.Manifest) || ready.Image.ManifestSHA256 != q.Spec.ImageSHA256 {
		t.Fatal("builder did not retain exact approved image bytes", err)
	}
	var pristine []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_storage WHERE id=?", ready.ID).Scan(&pristine); err != nil {
		t.Fatal(err)
	}
	beforeEffects, beforeContacts := effects, contacts
	for _, mode := range []string{"missing image", "downgrade request", "substituted bytes"} {
		var changed BuilderStorage
		if err := json.Unmarshal(pristine, &changed); err != nil {
			t.Fatal(err)
		}
		switch mode {
		case "missing image":
			changed.Image = nil
		case "downgrade request":
			changed.Image = nil
			changed.Request.ImagePolicy = ""
			if err := validateBuilderStorage(changed); err != nil {
				t.Fatal("downgrade did not reach the immutable request binding", err)
			}
		case "substituted bytes":
			changed.Image.Manifest = append(changed.Image.Manifest, '\n')
		}
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_storage SET record=? WHERE id=?", raw, ready.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := client.BuilderStorages(t.Context()); err == nil {
			t.Fatal("passive reader accepted changed image admission", mode)
		}
		var after []byte
		if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_storage WHERE id=?", ready.ID).Scan(&after); err != nil || !bytes.Equal(after, raw) || effects != beforeEffects || contacts != beforeContacts {
			t.Fatal("passive refusal repaired evidence or contacted native state", mode, err)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_storage SET record=? WHERE id=?", pristine, ready.ID); err != nil {
			t.Fatal(err)
		}
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// Completed replay and passive reads need neither the original artifact file
	// nor native adapters after a manager upgrade/restart.
	if err := os.Rename(imagePath, imagePath+".retired"); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	client = registryTestClient(t, r)
	defer client.Close()
	replayed, err := client.CreateBuilderStorage(t.Context(), q)
	if err != nil || !reflect.DeepEqual(replayed, ready) || effects != beforeEffects || contacts != beforeContacts {
		t.Fatal("completed replay reapproved the image or repeated native work", err)
	}
}

// These retained metadata variants are structurally valid image bundles. Their
// import/physical bytes are declared separately from this admission contract.
func retainImageVariant(t *testing.T, r *Registry, original string, edit func(*runtimeimage.Manifest)) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.directory, "artifacts", "objects", "image", original, "image.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m runtimeimage.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	edit(&m)
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sha := digest(raw)
	object := filepath.Join(r.directory, "artifacts", "objects", "image", sha)
	if err := os.MkdirAll(object, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(object, "image.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := runtimeimage.ReadBundle(object, runtimeimage.ImageKind)
	if err != nil {
		t.Fatal("negative image did not reach recipe admission", err)
	}
	description, err := json.Marshal(bundle.Description())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "INSERT INTO artifacts(kind,digest,description,imported_at,actor_uid) VALUES('image',?,?,'2026-10-31T00:00:00Z',1000)", sha, description); err != nil {
		t.Fatal(err)
	}
	return sha
}
