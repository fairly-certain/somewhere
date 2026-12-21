package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/power"
	"github.com/fairly-certain/somewhere-net/pkg/router"
)

func defaultNonRootTSStateDir(stateDir string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		legacyDir := filepath.Join(home, ".local", "state", "somewhere", "vpns", "tsgateway")
		if fi, statErr := os.Stat(legacyDir); statErr == nil && fi.IsDir() {
			return legacyDir
		}
	}
	return filepath.Join(stateDir, "tsgateway")
}

func defaultNonRootBaseDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "somewhere", "netd")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "state", "somewhere", "netd")
	}
	return filepath.Join(os.TempDir(), "somewhere", "netd")
}

func defaultCompatSocketPath(runDir string) string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "somewhere", "vpns", "control.sock")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "state", "somewhere", "vpns", "control.sock")
	}
	return filepath.Join(runDir, "vpns", "control.sock")
}

func resolveOwnerGID(groupName string) (gid int, hasGID bool, err error) {
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		return -1, false, nil
	}
	grp, err := user.LookupGroup(groupName)
	if err != nil {
		return -1, false, driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("unknown --owner-group %q: %v", groupName, err),
			"supply an existing OS group name",
		)
	}
	parsed, err := strconv.Atoi(grp.Gid)
	if err != nil || parsed < 0 {
		return -1, false, driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("invalid GID %q for group %q", grp.Gid, groupName),
			"supply a valid OS group name",
		)
	}
	return parsed, true, nil
}

func selfBinarySHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Clean(exe)) // #nosec G304 -- hashing current process executable
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

type daemonEventSink struct {
	inner         driver.EventSink
	assertion     power.Assertion
	ctx           context.Context
	mu            sync.Mutex
	r             *router.Router
	onStateChange func(driver.SessionEvent)
}

func (s *daemonEventSink) setRouter(r *router.Router) {
	s.mu.Lock()
	s.r = r
	s.mu.Unlock()
}

func (s *daemonEventSink) setOnStateChange(fn func(driver.SessionEvent)) {
	s.mu.Lock()
	s.onStateChange = fn
	s.mu.Unlock()
}

func (s *daemonEventSink) Emit(ev driver.SessionEvent) {
	if s.inner != nil {
		s.inner.Emit(ev)
	}
	s.mu.Lock()
	r := s.r
	onStateChange := s.onStateChange
	s.mu.Unlock()
	if s.assertion != nil && r != nil {
		anyConnected := false
		for _, p := range r.ListProfiles() {
			if st, ok := r.ProfileState(p.ID); ok && st == driver.StateConnected {
				anyConnected = true
				break
			}
		}
		if anyConnected {
			_ = s.assertion.Acquire(s.ctx, "active_tunnel")
		} else {
			_ = s.assertion.Release()
		}
	}
	if onStateChange != nil {
		onStateChange(ev)
	}
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func appendUniquePrefix(dst []netip.Prefix, pfx netip.Prefix) []netip.Prefix {
	for _, cur := range dst {
		if cur == pfx {
			return dst
		}
	}
	return append(dst, pfx)
}

func appendUniqueAddr(dst []netip.Addr, addr netip.Addr) []netip.Addr {
	for _, cur := range dst {
		if cur == addr {
			return dst
		}
	}
	return append(dst, addr)
}

func appendUniqueStr(dst []string, s string) []string {
	for _, cur := range dst {
		if strings.EqualFold(cur, s) {
			return dst
		}
	}
	return append(dst, s)
}

type connDatagramAdapter struct {
	conn net.Conn
}

func (c *connDatagramAdapter) ReadDatagram(b []byte) (int, error) {
	return c.conn.Read(b)
}

func (c *connDatagramAdapter) WriteDatagram(b []byte) error {
	_, err := c.conn.Write(b)
	return err
}

func (c *connDatagramAdapter) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *connDatagramAdapter) Close() error {
	return c.conn.Close()
}
