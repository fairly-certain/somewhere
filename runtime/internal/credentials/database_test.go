package credentials

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDatabasePasswordUsesSelectedLiteralSourceOnly(t *testing.T) {
	directory := t.TempDir()
	first, second := filepath.Join(directory, "secrets.env"), filepath.Join(directory, ".env")
	value := "$(touch " + filepath.Join(directory, "must-not-exist") + ")"
	if err := os.WriteFile(first, []byte("export SOMEWHERE_DB_PASSWORD='"+value+"'\nOTHER_TOKEN=unrelated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("SOMEWHERE_DB_PASSWORD=fallback\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	password, err := LoadDatabasePassword(first, second)
	if err != nil || password != value {
		t.Fatal("literal source precedence changed", err)
	}
	if _, err := os.Lstat(filepath.Join(directory, "must-not-exist")); !os.IsNotExist(err) {
		t.Fatal("credential loader evaluated shell syntax")
	}
	if err := os.WriteFile(first, []byte("OTHER_TOKEN=unrelated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	password, err = LoadDatabasePassword(first, second)
	if err != nil || password != "fallback" {
		t.Fatal("missing selected name did not use the fallback", err)
	}
}
