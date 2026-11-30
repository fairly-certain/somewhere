// Package credentials loads secret process configuration without exposing values.
package credentials

import (
	"bufio"
	"io"
	"os"
	"strings"
)

func mergeDotenv(values map[string]string, path string) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	_ = mergeDotenvValues(values, file)
}

func mergeDotenvValues(values map[string]string, input io.Reader) error {
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		_, selected := values[name]
		if !ok || !selected || values[name] != "" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		values[name] = value
	}
	return scanner.Err()
}
