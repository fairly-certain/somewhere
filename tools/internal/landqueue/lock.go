package landqueue

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// lock is an exclusive flock on a file of the queue's folder. The kernel frees it when the
// process ends, however it ends.
type lock struct{ f *os.File }

// queueLock is land.lock, which a land holds while it moves main.
func (s state) queueLock() string { return s.path(lockFile) }

// branchLock is the lock a land and a check hold for the whole of their work on branch, so
// that neither changes a branch the other is working on.
func (s state) branchLock(branch string) string {
	name := url.PathEscape(strings.TrimPrefix(branch, "refs/heads/"))
	return filepath.Join(s.dir, branchLocks, name+".lock")
}

func openLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- shared by every worktree of the repository.
		return nil, err
	}
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644) // #nosec G302 G304 -- the queue's own lock file, shared by every worktree.
}

// tryLock takes the lock at path if it is free; ok is false when another holds it.
func tryLock(path string) (l *lock, ok bool, err error) { return tryLockMode(path, syscall.LOCK_EX) }

// tryLockMode is tryLock for an exclusive (LOCK_EX) or a shared (LOCK_SH) lock.
func tryLockMode(path string, how int) (l *lock, ok bool, err error) {
	f, err := openLock(path)
	if err != nil {
		return nil, false, err
	}
	err = syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB) // #nosec G115 -- a file descriptor fits an int.
	if err == nil {
		return &lock{f}, true, nil
	}
	cerr := f.Close()
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, false, cerr
	}
	return nil, false, errors.Join(err, cerr)
}

// takeLock takes the lock at path, first without waiting and then waiting for it, and answers
// how long it waited. An ended context stops the wait.
func takeLock(ctx context.Context, path string, waiting func()) (*lock, time.Duration, error) {
	return takeLockMode(ctx, path, syscall.LOCK_EX, waiting)
}

// takeLockMode is takeLock for an exclusive (LOCK_EX) or a shared (LOCK_SH) lock.
func takeLockMode(ctx context.Context, path string, how int, waiting func()) (*lock, time.Duration, error) {
	l, ok, err := tryLockMode(path, how)
	if err != nil || ok {
		return l, 0, err
	}
	f, err := openLock(path)
	if err != nil {
		return nil, 0, err
	}
	waiting()
	began := time.Now()
	got := make(chan error, 1)
	go func() { got <- syscall.Flock(int(f.Fd()), how) }() // #nosec G115 -- a file descriptor fits an int.
	select {
	case err := <-got:
		if err != nil {
			return nil, time.Since(began), errors.Join(err, f.Close())
		}
		return &lock{f}, time.Since(began), nil
	case <-ctx.Done():
		waited := time.Since(began)
		// The blocked flock holds the file open; when it returns, give the lock straight back.
		go func() {
			_ = <-got
			_ = f.Close()
		}()
		return nil, waited, ctx.Err()
	}
}

func (l *lock) release() error {
	return errors.Join(syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN), l.f.Close()) // #nosec G115 -- a file descriptor fits an int.
}
