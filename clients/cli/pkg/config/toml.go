package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"gopkg.in/yaml.v3"
)

func normalizeConfigDocument(path string, data []byte) ([]byte, error) {
	if !strings.EqualFold(filepath.Ext(path), ".toml") {
		return data, nil
	}
	var parsed map[string]any
	if _, err := toml.Decode(string(data), &parsed); err != nil {
		return nil, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot parse TOML configuration %s", path)).WithCause(err)
	}
	if len(parsed) == 0 {
		return nil, nil
	}
	out, err := yaml.Marshal(parsed)
	if err != nil {
		return nil, clierror.New("SW_CONFIG_INVALID", fmt.Sprintf("cannot encode configuration %s", path)).WithCause(err)
	}
	return out, nil
}
