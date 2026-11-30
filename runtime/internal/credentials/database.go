package credentials

import (
	"errors"
	"strings"
)

// LoadDatabasePassword reads SOMEWHERE_DB_PASSWORD from the selected files
// without evaluating shell assignments. Callers defer this operation until the
// guest's bound preflight.
func LoadDatabasePassword(paths ...string) (string, error) {
	values := map[string]string{"SOMEWHERE_DB_PASSWORD": ""}
	for _, path := range paths {
		if path != "" {
			mergeDotenv(values, path)
		}
		if values["SOMEWHERE_DB_PASSWORD"] != "" {
			break
		}
	}
	value := values["SOMEWHERE_DB_PASSWORD"]
	if value == "" || value == "replace-me" || len(value) > 4096 || strings.ContainsRune(value, 0) {
		return "", errors.New("SOMEWHERE_DB_PASSWORD is required in the selected private source")
	}
	return value, nil
}
