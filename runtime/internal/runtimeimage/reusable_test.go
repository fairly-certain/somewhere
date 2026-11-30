package runtimeimage

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
)

// The actual producer selects and renders its context in a private directory.
// Docker, CA download, filesystem packing and embedded binaries are not exercised.
func TestShippedImageProducerClosedContextAgreesWithReusableAdmission(t *testing.T) {
	t.Parallel()
	recipe, context := filepath.Join(t.TempDir(), "recipe"), filepath.Join(t.TempDir(), "context")
	for _, directory := range []string{recipe, context} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := fs.WalkDir(assets.RuntimeBundle, "runtime/image", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := assets.RuntimeBundle.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(recipe, entry.Name()), data, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(recipe, "private.env"), []byte("synthetic-private-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	program := `import hashlib,json,pathlib,runpy,sys
r,c=map(pathlib.Path,sys.argv[1:])
p=json.loads((r/'pins.json').read_text())
n=runpy.run_path(str(r/'build.py'))
n['materialize_context'](r,c,p)
assert not (c/'private.env').exists() and not (c/'README.md').exists()
print(json.dumps({f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in c.iterdir()}))
`
	command := exec.CommandContext(t.Context(), "python3", "-I", "-c", program, recipe, context)
	output, err := command.Output()
	if err != nil {
		t.Fatal("shipped context materialisation failed", err)
	}
	var selected map[string]string
	if err := json.Unmarshal(output, &selected); err != nil {
		t.Fatal(err)
	}
	// Supply only the separate non-context producer components. All recipe
	// members and rendered bytes come from the actual Python selection above.
	directory, m := fixture(t, map[string][]byte{"somewhere": []byte("declared companion"), "sw-guestd": []byte("declared agent")})
	if err := json.Unmarshal(artifactfixture.ImageInputs(t, m.Architecture, m.GuestUser, m.Files["somewhere"].SHA256, m.Files["agent"].SHA256), &m.Inputs); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"somewhere", "sw-guestd", "bootstrap-ca.deb", "sw-guestd.service"} {
		selected[role] = m.Inputs.Context[role]
	}
	m.Inputs.Context = selected
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "image.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := ReadBundle(directory, ImageKind)
	if err != nil {
		t.Fatal(err)
	}
	review, err := bundle.ReviewReusableImage()
	if err != nil || review.ManifestSHA256 != sum(raw) || review.Policy != "forge-bootstrap-recipe-v1" || string(review.Manifest) != string(raw) {
		t.Fatal("actual producer context and admission disagree", err)
	}
}

// A refused image names every recipe input that differs, by digest on each
// side, and still answers errors.Is for the historical sentinel.
func TestReusableAdmissionNamesTheRecipeDigestsThatDiffer(t *testing.T) {
	t.Parallel()
	directory, m := fixture(t, map[string][]byte{"somewhere": []byte("declared companion"), "sw-guestd": []byte("declared agent")})
	m.Inputs.Context["retired-input"] = strings.Repeat("c", 64)
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "image.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := ReadBundle(directory, ImageKind)
	if err != nil {
		t.Fatal(err)
	}
	_, refusal := bundle.ReviewReusableImage()
	var mismatch *RecipeMismatch
	if !errors.Is(refusal, ErrReusableImage) || !errors.As(refusal, &mismatch) {
		t.Fatalf("recipe refusal lost its type: %v", refusal)
	}
	pins, context, err := currentImageRecipe()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]RecipeDifference{
		"pins":          {Input: "pins", Image: pinsDigest(m.Inputs.Pins), Runtime: pinsDigest(pins)},
		"Containerfile": {Input: "Containerfile", Image: "sha256:" + strings.Repeat("a", 64), Runtime: "sha256:" + context["Containerfile"]},
		"retired-input": {Input: "retired-input", Image: "sha256:" + strings.Repeat("c", 64), Runtime: "absent"},
	}
	for _, d := range mismatch.Differences {
		if expected, found := want[d.Input]; found && d != expected {
			t.Errorf("difference %s = %+v, want %+v", d.Input, d, expected)
		}
		delete(want, d.Input)
		if d.Input == "somewhere" || d.Input == "sw-guestd" || d.Input == "bootstrap-ca.deb" && d.Image == d.Runtime {
			t.Errorf("matching input %s was reported", d.Input)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing differences %v in %v", want, mismatch.Differences)
	}
	if text := refusal.Error(); !strings.Contains(text, "does not match this runtime's recipe") || !strings.Contains(text, "Containerfile image sha256:"+strings.Repeat("a", 64)) {
		t.Fatalf("refusal text does not name the digests: %s", text)
	}
}
