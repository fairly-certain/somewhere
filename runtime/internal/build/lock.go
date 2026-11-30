package build

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

type slotLease struct {
	file *os.File
}

func (lease *slotLease) close() {
	// An explicit LOCK_UN would also unlock copies inherited by a surviving
	// build. Closing only this copy keeps the slot until its final owner exits.
	_ = lease.file.Close()
}

// acquire takes one build slot, waiting while every slot is held. The flock
// survives until its last inherited descriptor closes. The recorded PID and
// build name describe who started it; only the kernel lock decides admission.
func acquire(ctx context.Context, spec Spec) (*slotLease, time.Duration, error) {
	slots := spec.Slots
	if slots <= 0 {
		slots = 1
	}
	directory := filepath.Join(spec.StateDir, "builds")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, 0, clierror.New("SW_BUILD_FAILED", "cannot create the build state directory").WithCause(err)
	}
	files := make([]*os.File, 0, slots)
	for _, path := range slotFiles(spec.StateDir, slots) {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, 0, clierror.New("SW_BUILD_FAILED", "cannot open the build lock").WithCause(err)
		}
		files = append(files, file)
	}
	closeAll := func(except *os.File) {
		for _, file := range files {
			if file != except {
				_ = file.Close()
			}
		}
	}
	start := time.Now()
	announced := false
	for {
		for _, file := range files {
			if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
				_ = file.Truncate(0)
				_, _ = file.WriteAt([]byte(strconv.Itoa(os.Getpid())+" "+spec.Name+"\n"), 0)
				closeAll(file)
				return &slotLease{file: file}, time.Since(start), nil
			}
		}
		if spec.NoWait {
			who := holders(files)
			closeAll(nil)
			return nil, 0, clierror.New("SW_BUILD_BUSY", "another build holds this machine's build slot: "+who).
				WithHint("Wait for it, or run without --no-wait to queue behind it.")
		}
		if !announced && spec.Wait != nil {
			_, _ = fmt.Fprintf(spec.Wait, "forge build: waiting for %s\n", holders(files))
			announced = true
		}
		select {
		case <-ctx.Done():
			closeAll(nil)
			return nil, 0, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// holders describes who holds the slots, from what they wrote into the files.
func holders(files []*os.File) string {
	var names []string
	for _, file := range files {
		buffer := make([]byte, 128)
		n, _ := file.ReadAt(buffer, 0)
		if text := strings.TrimSpace(string(buffer[:max(n, 0)])); text != "" {
			pid, name, _ := strings.Cut(text, " ")
			names = append(names, fmt.Sprintf("%s build (pid %s)", name, pid))
		}
	}
	if len(names) == 0 {
		return "another build"
	}
	return strings.Join(names, ", ")
}
