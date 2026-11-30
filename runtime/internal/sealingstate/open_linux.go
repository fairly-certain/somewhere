// Package sealingstate opens the fixed root-owned guest preparation directory.
package sealingstate

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

func Open(id string) (*os.Root, error) { return open("forge-sealing", id) }

// OpenInspection admits only the fixed namespace for clone inspection steps.
func OpenInspection(id string) (*os.Root, error) { return open("forge-verification", id) }

func OpenPublicBuild(id string) (*os.Root, error) { return open("forge-base-build", id) }

func open(namespace, id string) (*os.Root, error) {
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, errors.New("invalid guest sealing reservation")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	fail := func() (*os.Root, error) {
		_ = root.Close()
		return nil, errors.New("guest sealing directory ownership or permissions differ")
	}
	var filesystem unix.Stat_t
	if unix.Stat("/", &filesystem) != nil {
		return fail()
	}
	for index, part := range []string{"var", "lib", namespace, id} {
		file, err := strictfile.Open(root, part, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return fail()
		}
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return fail()
		}
		observed, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || !ok || observed.Uid != 0 || observed.Dev != filesystem.Dev || info.Mode().Perm()&0o022 != 0 || index >= 2 && info.Mode().Perm() != 0o700 {
			_ = file.Close()
			return fail()
		}
		next, err := os.OpenRoot("/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10))
		_ = file.Close()
		if err != nil {
			return fail()
		}
		_ = root.Close()
		root = next
	}
	return root, nil
}
