package build

import (
	"errors"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCapacityUsesKernelAffinity(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var capacity Capacity
	var err error
	if unix.Gettid() == os.Getpid() {
		// Keep the leader unrestricted: /proc/self/status describes that thread.
		done := make(chan struct{})
		go func() {
			capacity, err = restrictedAffinityProbe()
			close(done)
		}()
		<-done
	} else {
		capacity, err = restrictedAffinityProbe()
	}
	if errors.Is(err, unix.EPERM) {
		t.Skipf("kernel does not permit restricting this test thread: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if capacity.AffinityCPUs != 1 || capacity.EffectiveCPUs > 1 {
		t.Fatalf("the restricted thread was credited with extra CPUs: %+v", capacity)
	}
}

func restrictedAffinityProbe() (capacity Capacity, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var original unix.CPUSet
	if err := unix.SchedGetaffinity(0, &original); err != nil {
		return capacity, err
	}
	var restricted unix.CPUSet
	for cpu := range 1024 {
		if original.IsSet(cpu) {
			restricted.Set(cpu)
			break
		}
	}
	if err := unix.SchedSetaffinity(0, &restricted); err != nil {
		return capacity, err
	}
	defer func() {
		err = errors.Join(err, unix.SchedSetaffinity(0, &original))
	}()
	return ProbeCapacity()
}
