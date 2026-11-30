package assets

import (
	"encoding/json"
	"errors"
	"strings"
)

// PinnedFile is one download provision.sh checks by digest.
type PinnedFile struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// PinnedEntry is one pinned tool: its exact version and its files per architecture.
type PinnedEntry struct {
	Version string                `json:"version"`
	Files   map[string]PinnedFile `json:"files"`
}

// ToolchainPins is provision/guest/toolchains.json: every download and package
// version the guest provisioning installs. A toolchain.* configuration key
// selects a pin here; the pin, not the selection, is exact.
type ToolchainPins struct {
	Schema    int                    `json:"schema"`
	Downloads map[string]PinnedEntry `json:"downloads"`
	Maven     map[string]PinnedEntry `json:"maven"`
	Java      map[string]PinnedEntry `json:"java"`
	Node      map[string]PinnedEntry `json:"node"`
	NPM       map[string]string      `json:"npm"`
	Images    map[string][]string    `json:"images"`
}

// ReadToolchainPins decodes the embedded pins file.
func ReadToolchainPins() (ToolchainPins, error) {
	data, err := ProvisionBundle.ReadFile("provision/guest/toolchains.json")
	if err != nil {
		return ToolchainPins{}, err
	}
	var pins ToolchainPins
	if err := json.NewDecoder(strings.NewReader(string(data))).Decode(&pins); err != nil {
		return ToolchainPins{}, err
	}
	if pins.Schema != 1 {
		return ToolchainPins{}, errors.New("toolchains.json: unsupported schema")
	}
	return pins, nil
}

// SelectsNPM reports whether a configured selection, exact or a major prefix,
// names the pinned version of an npm package, as provision.sh's pin_matches does.
func (p ToolchainPins) SelectsNPM(name, selected string) bool {
	pinned, ok := p.NPM[name]
	return ok && selected != "" && (pinned == selected || strings.HasPrefix(pinned, selected+"."))
}
