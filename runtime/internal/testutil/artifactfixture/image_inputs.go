package artifactfixture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

// ImageInputs supplies canonical producer metadata, not built filesystem bytes.
// The actual Python producer has separate executable context-selection proof.
func ImageInputs(t *testing.T, architecture, user, forge, agent string) []byte {
	t.Helper()
	read := func(name string) []byte {
		t.Helper()
		data, err := assets.RuntimeBundle.ReadFile("runtime/image/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var pins struct {
		UbuntuImage string `json:"ubuntu_image"`
		CA          struct {
			SHA256 string `json:"sha256"`
		} `json:"bootstrap_ca"`
	}
	pinned := read("pins.json")
	if err := json.Unmarshal(pinned, &pins); err != nil {
		t.Fatal(err)
	}
	var catalogue struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(read("context.json"), &catalogue); err != nil {
		t.Fatal(err)
	}
	context := map[string]string{"somewhere": forge, "sw-guestd": agent, "bootstrap-ca.deb": pins.CA.SHA256}
	for _, name := range catalogue.Files {
		data := read(name)
		if name == "Containerfile" {
			data = bytes.Replace(data, []byte("ARG BASE_IMAGE\n"), []byte("ARG BASE_IMAGE="+pins.UbuntuImage+"\n"), 1)
		}
		sum := sha256.Sum256(data)
		context[name] = hex.EncodeToString(sum[:])
	}
	unit, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-guestd.service")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(unit)
	context["sw-guestd.service"] = hex.EncodeToString(sum[:])
	data, err := json.Marshal(map[string]any{"schema": 1, "architecture": architecture, "guest_user": user, "pins": json.RawMessage(pinned), "context": context})
	if err != nil {
		t.Fatal(err)
	}
	return data
}
