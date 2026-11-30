package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// Server answers one client user's commands. Fields other than Config default to the
// real system when nil, and tests replace them.
type Server struct {
	Config Config
	// Run runs route(8).
	Run runner.Runner
	// Lookup finds a network interface by name.
	Lookup func(name string) (Link, error)
	// Command builds the OpenVPN process.
	Command func(name string, args ...string) *exec.Cmd
	// Log receives OpenVPN's output.
	Log io.Writer

	mu      sync.Mutex
	state   State
	process *exec.Cmd
	exited  chan struct{}
}

// Link is the part of a network interface the helper needs.
type Link struct {
	Index      int
	HasAddress bool
}

func lookupLink(name string) (Link, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return Link{}, err
	}
	addrs, err := iface.Addrs()
	return Link{Index: iface.Index, HasAddress: err == nil && len(addrs) > 0}, nil
}

func (s *Server) defaults() {
	if s.Run == nil {
		s.Run = runner.ExecRunner{}
	}
	if s.Lookup == nil {
		s.Lookup = lookupLink
	}
	if s.Command == nil {
		s.Command = exec.Command //nolint:forbidigo // debt(process): default for the helper's command seam
	}
	if s.Log == nil {
		s.Log = os.Stderr
	}
}

// Serve listens until ctx ends, then stops OpenVPN and removes its socket.
func (s *Server) Serve(ctx context.Context) error {
	s.defaults()
	if err := s.Config.Validate(); err != nil {
		return err
	}
	if info, err := os.Lstat(s.Config.Socket); err == nil {
		if info.Mode().Type() != fs.ModeSocket {
			return fmt.Errorf("%s exists and is not a socket", s.Config.Socket)
		}
		_ = os.Remove(s.Config.Socket)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "unix", s.Config.Socket)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(s.Config.Socket) }()
	// The peer check below is what admits the client; the mode keeps everyone else from connecting at all.
	if err := os.Chmod(s.Config.Socket, 0o600); err != nil {
		_ = listener.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(s.Config.Socket, s.Config.ClientUID, -1); err != nil {
			_ = listener.Close()
			return err
		}
	}
	go func() { <-ctx.Done(); _ = listener.Close() }()
	for {
		conn, err := listener.Accept()
		if err != nil {
			s.stop()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serveConn(conn)
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	uid, err := peerUID(conn)
	if err != nil || (uid != 0 && uid != s.Config.ClientUID) {
		return
	}
	var request Request
	if err := json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&request); err != nil {
		return
	}
	response := Response{Version: Version}
	if request.Version != Version {
		response.Error = fmt.Sprintf("protocol %d is not supported; this helper speaks %d", request.Version, Version)
	} else if err := s.handle(request.Command); err != nil {
		response.Error = err.Error()
	}
	response.State = s.snapshot()
	response.Build = version.CurrentBuild().Commit
	_ = json.NewEncoder(conn).Encode(response)
}

func (s *Server) handle(command string) error {
	switch command {
	case CommandStatus:
		return nil
	case CommandStart:
		return s.start()
	case CommandStop:
		s.stop()
		return nil
	case CommandRoutes:
		return s.routes()
	case CommandFlushDNS:
		return s.flushDNS()
	}
	return fmt.Errorf("unknown command %q", command)
}

// flushDNS clears the host DNS responder's negative cache (e.g. macOS mDNSResponder)
// using fixed system binaries with no client-supplied arguments.
func (s *Server) flushDNS() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		_, err1 := s.Run.Run(ctx, runner.Command{Name: "/usr/bin/dscacheutil", Args: []string{"-flushcache"}})
		_, err2 := s.Run.Run(ctx, runner.Command{Name: "/usr/bin/killall", Args: []string{"-HUP", "mDNSResponder"}})
		if err1 != nil {
			return err1
		}
		return err2
	case "linux":
		_, err := s.Run.Run(ctx, runner.Command{Name: "resolvectl", Args: []string{"flush-caches"}})
		return err
	default:
		return nil
	}
}

// snapshot returns the state with the tunnel's current interface index.
func (s *Server) snapshot() State {
	s.mu.Lock()
	state := s.state
	s.mu.Unlock()
	state.Routes = append([]string(nil), state.Routes...)
	if state.Tunnel != "" {
		if link, err := s.Lookup(state.Tunnel); err == nil {
			state.Index = link.Index
		}
	}
	return state
}

// start runs OpenVPN on the first free utun from utun10, so the helper always knows
// the tunnel's name. OpenVPN waits on its management socket for the client to
// release the hold and answer the password query, as the cloud gateway's service does.
func (s *Server) start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Running {
		return fmt.Errorf("OpenVPN is already running on %s", s.state.Tunnel)
	}
	tunnel := ""
	for n := 10; n < 100 && tunnel == ""; n++ {
		if _, err := s.Lookup("utun" + strconv.Itoa(n)); err != nil {
			tunnel = "utun" + strconv.Itoa(n)
		}
	}
	if tunnel == "" {
		return errors.New("no free utun device between utun10 and utun99")
	}
	client, err := user.LookupId(strconv.Itoa(s.Config.ClientUID))
	if err != nil {
		return fmt.Errorf("client user %d: %w", s.Config.ClientUID, err)
	}
	cmd := s.Command(s.Config.OpenVPN,
		"--config", s.Config.Profile,
		// On macOS --dev-node picks the utun unit; --dev utunN would scan every unit.
		"--dev", "tun", "--dev-node", tunnel,
		// Routes come from the helper's own list, never from the server.
		"--route-noexec", "--route-nopull",
		// No scripts run as root, whatever the profile says.
		"--script-security", "1",
		"--management", s.Config.Management, "unix",
		"--management-client-user", client.Username,
		"--management-query-passwords", "--management-hold", "--management-signal",
	)
	cmd.Stdout, cmd.Stderr = s.Log, s.Log
	if info, err := os.Lstat(s.Config.Management); err == nil && info.Mode().Type() == fs.ModeSocket {
		_ = os.Remove(s.Config.Management)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start OpenVPN: %w", err)
	}
	exited := make(chan struct{})
	s.process, s.exited = cmd, exited
	s.state = State{Running: true, Tunnel: tunnel, Management: s.Config.Management}
	go s.handOverManagement(exited)
	go func() {
		err := cmd.Wait()
		s.mu.Lock()
		defer s.mu.Unlock()
		exit := "exited"
		if err != nil {
			exit = err.Error()
		}
		// The utun and its scoped routes disappear with the process.
		s.state = State{Exit: exit}
		s.process = nil
		close(exited)
	}()
	return nil
}

// handOverManagement gives the client user OpenVPN's management socket, which
// OpenVPN creates as root. --management-client-user still checks every connection.
func (s *Server) handOverManagement(exited <-chan struct{}) {
	if os.Geteuid() != 0 {
		return
	}
	for range 100 {
		if info, err := os.Lstat(s.Config.Management); err == nil && info.Mode().Type() == fs.ModeSocket {
			if err := os.Lchown(s.Config.Management, s.Config.ClientUID, -1); err != nil {
				_, _ = fmt.Fprintf(s.Log, "hand over %s: %v\n", s.Config.Management, err)
			}
			_ = os.Chmod(s.Config.Management, 0o600)
			return
		}
		select {
		case <-exited:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	_, _ = fmt.Fprintf(s.Log, "OpenVPN did not create %s within ten seconds\n", s.Config.Management)
}

// stop asks OpenVPN to exit and kills it if it has not after ten seconds.
func (s *Server) stop() {
	s.mu.Lock()
	process, exited := s.process, s.exited
	s.mu.Unlock()
	if process == nil {
		return
	}
	_ = process.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		_ = process.Process.Kill()
		<-exited
	}
}

// routes adds a scoped route on the tunnel for each configured prefix and a scoped
// default. Scoped routes serve only sockets bound to the tunnel, so the computer's own
// traffic and its main routing table are unchanged.
func (s *Server) routes() error {
	s.mu.Lock()
	tunnel := s.state.Tunnel
	s.mu.Unlock()
	if tunnel == "" {
		return errors.New("OpenVPN is not running")
	}
	if link, err := s.Lookup(tunnel); err != nil || !link.HasAddress {
		return fmt.Errorf("%s has no address yet; connect first", tunnel)
	}
	prefixes, err := s.Config.Prefixes()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var added []string
	// Hostname rules reach servers at any address, so a scoped default sends every bound
	// socket into the tunnel, as SO_BINDTODEVICE does on the cloud gateway. macOS keeps a
	// scoped default per interface; it serves only sockets bound to that interface.
	prefixes = append(prefixes, netip.MustParsePrefix("0.0.0.0/0"))
	for _, prefix := range prefixes {
		// A repeated call replaces the route instead of failing on "File exists".
		_, _ = s.Run.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "delete", "-net", prefix.String(), "-interface", tunnel, "-ifscope", tunnel}})
		if result, err := s.Run.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "add", "-net", prefix.String(), "-interface", tunnel, "-ifscope", tunnel}}); err != nil {
			if stderr := strings.TrimSpace(string(result.Stderr)); stderr != "" {
				return fmt.Errorf("route %s: %s: %w", prefix, stderr, err)
			}
			return fmt.Errorf("route %s: %w", prefix, err)
		}
		added = append(added, prefix.String())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Tunnel == tunnel {
		s.state.Routes = added
	}
	return nil
}
