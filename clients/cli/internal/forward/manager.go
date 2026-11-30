// Package forward owns loopback-only SSH ControlMaster sessions, not arbitrary processes.
package forward

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

var hostPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}$`)
var machinePattern = regexp.MustCompile(`^(?:(?:firecracker|apple)/)?[a-z0-9][a-z0-9-]{0,62}$`)

type Port struct {
	Local int    `json:"local"`
	Guest int    `json:"guest"`
	Label string `json:"label"`
}
type Session struct {
	Host    string `json:"host"`
	Machine string `json:"machine"`
	Address string `json:"address"`
	Ports   []Port `json:"ports"`
	Running bool   `json:"running"`
}
type Manager struct {
	Runner runner.Runner
	Dir    string
}

func Defaults() []Port {
	return []Port{{Local: 38080, Guest: 8080, Label: "api"}, {Local: 39000, Guest: 30000, Label: "web"}, {Local: 35432, Guest: 5432, Label: "postgres"}}
}
func validate(host, name string) error {
	if !hostPattern.MatchString(host) || !machinePattern.MatchString(name) {
		return fmt.Errorf("invalid forwarding destination")
	}
	return nil
}
func (m Manager) paths(host, name string) (string, string) {
	sum := sha256.Sum256([]byte(host + "\x00" + name))
	key := hex.EncodeToString(sum[:12])
	return filepath.Join(m.Dir, key+".sock"), filepath.Join(m.Dir, key+".json")
}
func (m Manager) lock(host, name string) (func(), error) {
	if !filepath.IsAbs(m.Dir) {
		return nil, fmt.Errorf("owned forward state directory must be absolute")
	}
	if err := validate(host, name); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return nil, err
	}
	_, state := m.paths(host, name)
	file, err := os.OpenFile(state+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("forward operation is already running: %w", err)
	}
	_ = file.Close()
	return func() { _ = os.Remove(state + ".lock") }, nil
}
func (m Manager) Status(ctx context.Context, host, name string) (Session, error) {
	result := Session{Host: host, Machine: name}
	if !filepath.IsAbs(m.Dir) {
		return result, fmt.Errorf("owned forward state directory must be absolute")
	}
	if err := validate(host, name); err != nil {
		return result, err
	}
	socket, state := m.paths(host, name)
	data, err := os.ReadFile(state)
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(data, &result); err != nil {
		return result, err
	}
	_, err = m.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-S", socket, "-O", "check", "--", host}})
	result.Running = err == nil
	return result, nil
}
func (m Manager) Start(ctx context.Context, session Session) (Session, error) {
	unlock, err := m.lock(session.Host, session.Machine)
	if err != nil {
		return session, err
	}
	defer unlock()
	if net.ParseIP(session.Address) == nil {
		return session, fmt.Errorf("forward target must be the guest inventory IP")
	}
	if len(session.Ports) < 1 || len(session.Ports) > 12 {
		return session, fmt.Errorf("choose 1 to 12 forwarded ports")
	}
	seen := map[int]bool{}
	for _, port := range session.Ports {
		if port.Local < 1024 || port.Local > 65535 || port.Guest < 1 || port.Guest > 65535 || seen[port.Local] {
			return session, fmt.Errorf("invalid or duplicate forwarding port")
		}
		seen[port.Local] = true
	}
	existing, err := m.Status(ctx, session.Host, session.Machine)
	if err != nil {
		return session, err
	}
	if existing.Running {
		a, _ := json.Marshal(existing.Ports)
		b, _ := json.Marshal(session.Ports)
		if existing.Address != session.Address || string(a) != string(b) {
			return session, fmt.Errorf("a different connection exists; stop it explicitly first")
		}
		return existing, nil
	}
	socket, state := m.paths(session.Host, session.Machine)
	if err = os.Remove(socket); err != nil && !os.IsNotExist(err) {
		return session, err
	}
	args := []string{"-M", "-S", socket, "-fN", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3"}
	for _, port := range session.Ports {
		args = append(args, "-L", net.JoinHostPort("127.0.0.1", strconv.Itoa(port.Local))+":"+net.JoinHostPort(session.Address, strconv.Itoa(port.Guest)))
	}
	args = append(args, "--", session.Host)
	if _, err = m.Runner.Run(ctx, runner.Command{Name: "ssh", Args: args}); err != nil {
		return session, fmt.Errorf("cannot establish owned SSH forwards (check port conflicts and SSH login): %w", err)
	}
	session.Running = true
	if err = saveSession(state, session); err != nil {
		_, _ = m.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-S", socket, "-O", "exit", "--", session.Host}})
	}
	return session, err
}
func (m Manager) Stop(ctx context.Context, host, name string) (Session, error) {
	unlock, err := m.lock(host, name)
	if err != nil {
		return Session{}, err
	}
	defer unlock()
	session, err := m.Status(ctx, host, name)
	if err != nil {
		return session, err
	}
	socket, state := m.paths(host, name)
	if session.Running {
		if _, err = m.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-S", socket, "-O", "exit", "--", host}}); err != nil {
			return session, err
		}
	}
	if err = os.Remove(state); err != nil && !os.IsNotExist(err) {
		return session, err
	}
	session.Running = false
	return session, nil
}

// saveSession records a started session for Status, which reads it without
// the lock, so the file is replaced whole rather than rewritten in place.
func saveSession(path string, session Session) error {
	data, err := json.Marshal(session)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0o600, 0o700)
}
