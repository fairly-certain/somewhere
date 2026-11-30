package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

// TestAppleImageInstallsTheToolchainDefaults keeps guest/images/apple-base/Containerfile
// in step with the guest toolchain defaults. Apple machines take their JDKs and
// Maven from that image rather than provision.sh, so a JDK added to the config
// alone never reaches them (INT-9243 lacked Java 25 this way).
func TestAppleImageInstallsTheToolchainDefaults(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "guest", "images", "apple-base", "Containerfile"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := yaml.Unmarshal(assets.DefaultConfig, &cfg); err != nil {
		t.Fatal(err)
	}
	image := string(data)
	javas := append([]string{cfg.Toolchain.JavaServices}, cfg.Toolchain.JavaServicesExtra...)
	for _, version := range javas {
		if !strings.Contains(image, "sdk install java "+version+" ") {
			t.Errorf("Containerfile does not install java %s from toolchain defaults", version)
		}
	}
	if !strings.Contains(image, "sdk install maven "+cfg.Toolchain.Maven+" ") {
		t.Errorf("Containerfile does not install maven %s from toolchain defaults", cfg.Toolchain.Maven)
	}
}
