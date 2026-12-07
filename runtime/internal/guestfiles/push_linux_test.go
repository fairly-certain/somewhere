package guestfiles

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPushRefusesFIFOWithoutBlockingOrOpeningGuest(t *testing.T) {
	t.Parallel()
	source := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(source, 0o600); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	opened := make(chan struct{}, 1)
	go func() {
		finished <- Push(t.Context(), func(context.Context) (net.Conn, error) {
			opened <- struct{}{}
			return nil, errors.New("unexpected guest connection")
		}, source, "/home/developer/file", 0o600)
	}()
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(err.Error(), "regular file") || len(opened) != 0 {
			t.Fatal("FIFO was not refused before guest access", err)
		}
	case <-time.After(time.Second):
		// Release a regressed blocking open before failing, so no test goroutine
		// survives cleanup or holds a descriptor on the deleted test directory.
		unblock, err := os.OpenFile(source, os.O_RDWR|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unblock.Close() }()
		select {
		case _ = <-finished:
		case <-time.After(time.Second):
			t.Fatal("FIFO upload did not release its local reader")
		}
		t.Fatal("upload blocked opening a non-regular source")
	}
}

func TestPushDirectoryRefusesUnsupportedSourcesBeforeGuestAccess(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"root-link", "file-link", "fifo", "special-mode"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			source := t.TempDir()
			file := filepath.Join(source, "entry")
			switch fault {
			case "root-link":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(source, link); err != nil {
					t.Fatal(err)
				}
				source = link
			case "file-link":
				if err := os.Symlink("/etc/passwd", file); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(file, 0o600); err != nil {
					t.Fatal(err)
				}
			case "special-mode":
				if err := os.WriteFile(file, []byte("ordinary file"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(file, 0o600|os.ModeSetuid); err != nil {
					t.Fatal(err)
				}
			}
			opened := false
			err := PushDirectory(t.Context(), func(context.Context) (net.Conn, error) {
				opened = true
				return nil, errors.New("unexpected guest access")
			}, source, "/home/developer/directory")
			if err == nil || opened {
				t.Fatal("unsupported source reached the guest", err)
			}
		})
	}
}
