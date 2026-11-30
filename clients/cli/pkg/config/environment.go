package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// applyEnvironment overrides fields from their SOMEWHERE_* variables, in table
// order so a load that fails names the same variable every time. Each override
// that applied is recorded in sources. Guest callers exclude host-only fields.
func applyEnvironment(cfg *Config, lookup func(string) (string, bool), sources map[string]Source, guest bool) error {
	for _, field := range fieldTable {
		if field.Env == "" || guest && field.Scope == ScopeHost {
			continue
		}
		name := field.Env
		value, ok := lookup(name)
		if !ok {
			continue
		}
		if err := field.set(cfg, value, name); err != nil {
			return err
		}
		if sources != nil {
			sources[field.Key] = Source{Kind: SourceEnvironment, Location: name}
		}
	}
	return nil
}

// set parses text from variable name into the field.
func (f Field) set(cfg *Config, value, name string) error {
	switch target := f.ptr(cfg).(type) {
	case *string:
		*target = value
	case *int:
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return clierror.New("SW_CONFIG_ENV_INVALID", fmt.Sprintf("%s must be an integer", name)).WithCause(err)
		}
		*target = parsed
	case *float64:
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return clierror.New("SW_CONFIG_ENV_INVALID", fmt.Sprintf("%s must be a number", name)).WithCause(err)
		}
		*target = parsed
	case *bool:
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return clierror.New("SW_CONFIG_ENV_INVALID", fmt.Sprintf("%s must be true or false", name)).WithCause(err)
		}
		*target = parsed
	case *[]string:
		*target = strings.Fields(strings.ReplaceAll(value, ",", " "))
	}
	return nil
}

// environmentNames is every variable applyEnvironment reads, Forge names first.
func environmentNames() []string {
	names := make([]string, 0, len(fieldTable))
	for _, field := range fieldTable {
		if field.Env != "" {
			names = append(names, field.Env)
		}
	}
	return names
}
