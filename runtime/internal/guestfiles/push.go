package guestfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Push opens and hashes one regular local file before obtaining a guest stream.
// It never stages its contents on the host runtime or starts a stopped guest.
// The caller supplies the runtime's machine-bound connection operation.
func Push(ctx context.Context, open func(context.Context) (net.Conn, error), local, target string, mode os.FileMode) error {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return errors.New("guest file destination must be a clean absolute path")
	}
	// Nonblocking open lets the regular-file check reject FIFOs without
	// waiting for a writer. It has no effect on ordinary file reads.
	file, err := os.OpenFile(local, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return pushOpened(ctx, open, file, target, mode, "receive-file")
}

func pushOpened(ctx context.Context, open func(context.Context) (net.Conn, error), file *os.File, target string, mode os.FileMode, receiver string) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("file upload source must be a regular file")
	}
	hash := sha256.New()
	if _, err := io.CopyN(hash, contextReader{ctx, file}, info.Size()); err != nil {
		return err
	}
	metadata := Metadata{Size: info.Size(), SHA256: hex.EncodeToString(hash.Sum(nil)), Mode: mode}
	if err := metadata.validate(); err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil {
		return err
	}
	if after.Size() != info.Size() || after.ModTime() != info.ModTime() {
		return errors.New("file upload source changed while hashing")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	connection, err := open(ctx)
	if err != nil {
		return err
	}
	return send(ctx, connection, file, target, metadata, receiver, "", "")
}

// SendFile delivers one already checked source through the fixed receiver. A
// privileged owner supplies the exact guest identity, not caller-shaped argv.
func SendFile(ctx context.Context, connection net.Conn, input io.Reader, target string, metadata Metadata, user, boot string) error {
	return send(ctx, connection, input, target, metadata, "receive-file", user, boot)
}

func send(ctx context.Context, connection net.Conn, input io.Reader, target string, metadata Metadata, receiver, user, boot string) error {
	if err := metadata.validate(); err != nil {
		_ = connection.Close()
		return err
	}
	request := guestcontrol.Request{Method: "exec", User: user, ExpectedBootID: boot, Argv: []string{"/usr/local/bin/somewhere", "internal", receiver, target, "--size", strconv.FormatInt(metadata.Size, 10), "--sha256", metadata.SHA256, "--mode", strconv.FormatUint(uint64(metadata.Mode), 8)}}
	result, err := guestcontrol.Execute(ctx, connection, request, guestcontrol.Streams{Input: input})
	if err != nil {
		return fmt.Errorf("guest transfer acknowledgement failed; inspect the destination before retrying: %w", err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("guest receiver exited with code %d; check the guest companion, destination permissions and source stability", result.ExitCode)
	}
	if boot != "" && result.Ready.BootID != boot {
		return errors.New("guest receiver acknowledged another boot")
	}
	return nil
}
