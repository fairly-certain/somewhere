package machined

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestRegistryCloseReleasesOwnershipWhileForkCopyRemainsOpen(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	registry, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	// fork inherits the same open file description until exec closes CLOEXEC
	// descriptors. Dup models that kernel lifetime deterministically, without a
	// production hook or timing a child between fork and exec.
	duplicate, err := unix.FcntlInt(registry.lock.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		_ = registry.Close()
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(duplicate) }()
	if err := registry.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatalf("closed owner retained its lock through a fork copy: %v", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
