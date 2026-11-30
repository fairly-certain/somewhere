package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDesktopLauncherRequiresExplicitInstall(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux desktop integration")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".local", "share", "applications", "somewhere-dashboard.desktop")
	command := newDesktopCommand()
	command.SetArgs([]string{})
	var buffer bytes.Buffer
	command.SetOut(&buffer)
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buffer.String(), "Type=Application") || !strings.Contains(buffer.String(), "dashboard") {
		t.Fatalf("preview=%s", buffer.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("preview installed the launcher")
	}
	command = newDesktopCommand()
	command.SetArgs([]string{"--install"})
	command.SetOut(&buffer)
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("launcher=%v err=%v", info, err)
	}
}
