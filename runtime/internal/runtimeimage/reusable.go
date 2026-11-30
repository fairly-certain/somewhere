package runtimeimage

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

const ReusableImagePolicy = "forge-bootstrap-recipe-v1"

var ErrReusableImage = errors.New("reusable builders require an approved image with the canonical closed bootstrap recipe")

// ReusableImage retains exact operator-approved manifest bytes. Recipe
// correspondence is not attestation that the producer ran or a live boot proof.
type ReusableImage struct {
	Policy         string `json:"policy" yaml:"policy"`
	ManifestSHA256 string `json:"manifest_sha256" yaml:"manifest_sha256"`
	Manifest       []byte `json:"manifest" yaml:"manifest"`
}

// Validate checks retained evidence without consulting today's image recipe.
func (r ReusableImage) Validate(approved, architecture, user string) error {
	var m Manifest
	if r.Policy != ReusableImagePolicy || !digestPattern.MatchString(approved) || r.ManifestSHA256 != approved || len(r.Manifest) > 1<<20 || sum(r.Manifest) != approved || decode(r.Manifest, &m) != nil || m.validate() != nil || m.Architecture != architecture || m.GuestUser != user {
		return ErrReusableImage
	}
	return nil
}

// ReviewReusableImage is active admission for new reusable builders only. The
// bundle must already identify imported, independently approved artifact bytes.
func (b Bundle) ReviewReusableImage() (ReusableImage, error) {
	var m Manifest
	if b.description.Kind != ImageKind || decode(b.manifest, &m) != nil || m.validate() != nil {
		return ReusableImage{}, ErrReusableImage
	}
	pins, context, err := currentImageRecipe()
	if err != nil {
		return ReusableImage{}, errors.Join(ErrReusableImage, err)
	}
	context["somewhere"], context["sw-guestd"] = m.Files["somewhere"].SHA256, m.Files["agent"].SHA256
	context["bootstrap-ca.deb"] = pins.BootstrapCA.SHA256
	if mismatch := recipeMismatch(m.Inputs, pins, context); mismatch != nil {
		return ReusableImage{}, mismatch
	}
	r := ReusableImage{Policy: ReusableImagePolicy, ManifestSHA256: b.description.ManifestSHA256, Manifest: bytes.Clone(b.manifest)}
	return r, r.Validate(b.description.ManifestSHA256, m.Architecture, m.GuestUser)
}

// RecipeMismatch names each bootstrap recipe input that an image recorded
// differently from this runtime's embedded recipe. It is an ErrReusableImage.
type RecipeMismatch struct {
	Differences []RecipeDifference
}

// RecipeDifference compares one input by digest: "pins" is the digest of the
// pinned sources, any other input is a build-context file. "absent" means
// that side has no such input.
type RecipeDifference struct {
	Input   string
	Image   string
	Runtime string
}

func (e *RecipeMismatch) Error() string {
	parts := make([]string, 0, len(e.Differences))
	for _, d := range e.Differences {
		parts = append(parts, d.Input+" image "+d.Image+" runtime "+d.Runtime)
	}
	return "the image's bootstrap recipe does not match this runtime's recipe: " + strings.Join(parts, "; ")
}

func (e *RecipeMismatch) Is(target error) bool { return target == ErrReusableImage }

func recipeMismatch(recorded Inputs, pins Pins, context map[string]string) error {
	var differences []RecipeDifference
	if recorded.Pins != pins {
		differences = append(differences, RecipeDifference{Input: "pins", Image: pinsDigest(recorded.Pins), Runtime: pinsDigest(pins)})
	}
	names := slices.Collect(maps.Keys(context))
	for name := range recorded.Context {
		if _, found := context[name]; !found {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		image, runtime := recorded.Context[name], context[name]
		if image != runtime {
			differences = append(differences, RecipeDifference{Input: name, Image: recipeDigest(image), Runtime: recipeDigest(runtime)})
		}
	}
	if len(differences) == 0 {
		return nil
	}
	return &RecipeMismatch{Differences: differences}
}

func pinsDigest(p Pins) string {
	raw, err := json.Marshal(p)
	if err != nil {
		return "unreadable"
	}
	return "sha256:" + sum(raw)
}

func recipeDigest(value string) string {
	if value == "" {
		return "absent"
	}
	return "sha256:" + value
}

func currentImageRecipe() (Pins, map[string]string, error) {
	var pins Pins
	var catalogue struct {
		Schema int      `json:"schema"`
		Files  []string `json:"files"`
	}
	raw, err := assets.RuntimeBundle.ReadFile("runtime/image/pins.json")
	if err != nil || decode(raw, &pins) != nil || pins.validate() != nil {
		return pins, nil, errors.Join(ErrReusableImage, err)
	}
	raw, err = assets.RuntimeBundle.ReadFile("runtime/image/context.json")
	if err != nil || decode(raw, &catalogue) != nil || catalogue.Schema != 1 || len(catalogue.Files) == 0 {
		return pins, nil, errors.Join(ErrReusableImage, err)
	}
	context := map[string]string{}
	for _, name := range catalogue.Files {
		if filepath.Base(name) != name || name == "." || name == ".." || context[name] != "" {
			return pins, nil, ErrReusableImage
		}
		data, err := assets.RuntimeBundle.ReadFile("runtime/image/" + name)
		if err != nil {
			return pins, nil, err
		}
		if name == "Containerfile" {
			data = bytes.Replace(data, []byte("ARG BASE_IMAGE\n"), []byte("ARG BASE_IMAGE="+pins.UbuntuImage+"\n"), 1)
		}
		context[name] = sum(data)
	}
	unit, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-guestd.service")
	if err != nil {
		return pins, nil, err
	}
	context["sw-guestd.service"] = sum(unit)
	return pins, context, nil
}
