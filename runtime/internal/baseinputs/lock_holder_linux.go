package baseinputs

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	procLocksChunkSize = 64 * 1024
	procLocksMaxBytes  = 4 * 1024 * 1024
	procLocksRetries   = 5
)

// lockHolder reads the flock holder of file from /proc/locks. When the
// recorded process has exited, an inherited descriptor holds the lock, so it
// names a live process that still has the file open. It reports an unknown
// holder when /proc cannot be read.
func lockHolder(file *os.File) LockHolder {
	info, err := file.Stat()
	if err != nil {
		return LockHolder{}
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return LockHolder{}
	}
	// /proc/locks is a Linux seq_file that flushes in PAGE_SIZE chunks and resumes by numeric
	// offset across read(2) calls, so concurrent lock churn can shift an entry across a page
	// boundary and omit it from a single pass. Retry a few times before reporting unknown.
	var pid int
	for range procLocksRetries {
		data, err := readProcLocks()
		if err != nil {
			return LockHolder{}
		}
		if pid = flockHolder(data, stat.Dev, stat.Ino); pid > 0 {
			break
		}
	}
	if pid <= 0 {
		return LockHolder{}
	}
	holder := describeProcess(pid)
	if holder.Exited {
		if open := openedBy(stat.Dev, stat.Ino); open > 0 {
			inheritor := describeProcess(open)
			inheritor.From = pid
			return inheritor
		}
	}
	return holder
}

func readProcLocks() ([]byte, error) {
	f, err := os.Open("/proc/locks")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 0, procLocksChunkSize)
	chunk := make([]byte, procLocksChunkSize)
	for len(buf) < procLocksMaxBytes {
		n, err := f.Read(chunk)
		if n > 0 {
			remaining := procLocksMaxBytes - len(buf)
			if n > remaining {
				n = remaining
			}
			buf = append(buf, chunk[:n]...)
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// openedBy returns another live process with a descriptor on the inode. A
// guest command can read every process's descriptors as root, or its own.
func openedBy(device, inode uint64) int {
	proc, err := os.Open("/proc")
	if err != nil {
		return 0
	}
	names, err := proc.Readdirnames(4096)
	_ = proc.Close()
	if err != nil {
		return 0
	}
	self := os.Getpid()
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid == self {
			continue
		}
		descriptors, err := os.ReadDir("/proc/" + name + "/fd")
		if err != nil {
			continue
		}
		for _, descriptor := range descriptors {
			info, err := os.Stat("/proc/" + name + "/fd/" + descriptor.Name())
			if err != nil {
				continue
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Dev == device && stat.Ino == inode {
				return pid
			}
		}
	}
	return 0
}

// describeProcess names a process by its argument vector, bounded and on one
// line. Work commands carry no credential in their arguments.
func describeProcess(pid int) LockHolder {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return LockHolder{PID: pid}
	}
	defer func() { _ = proc.Close() }()
	data, err := proc.ReadFile(strconv.Itoa(pid) + "/cmdline")
	if err != nil || len(data) == 0 {
		return LockHolder{PID: pid, Exited: errors.Is(err, os.ErrNotExist) || len(data) == 0}
	}
	command := strings.Join(strings.Fields(strings.ReplaceAll(string(data), "\x00", " ")), " ")
	if len(command) > 200 {
		command = command[:200] + "..."
	}
	return LockHolder{PID: pid, Command: strings.ToValidUTF8(command, "?")}
}

// flockHolder returns the pid of the granted FLOCK on the inode, preferring an
// exact device match. Waiting entries ("->") are not holders.
func flockHolder(data []byte, device, inode uint64) int {
	exact, loose := 0, 0
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 || fields[1] == "->" || fields[1] != "FLOCK" {
			continue
		}
		pid, err := strconv.Atoi(fields[4])
		if err != nil || pid <= 0 {
			continue
		}
		parts := strings.Split(fields[5], ":")
		if len(parts) != 3 {
			continue
		}
		number, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil || number != inode {
			continue
		}
		major, errMajor := strconv.ParseUint(parts[0], 16, 32)
		minor, errMinor := strconv.ParseUint(parts[1], 16, 32)
		if errMajor == nil && errMinor == nil && unix.Mkdev(uint32(major), uint32(minor)) == device {
			exact = pid
		} else if loose == 0 {
			loose = pid
		}
	}
	if exact != 0 {
		return exact
	}
	return loose
}
