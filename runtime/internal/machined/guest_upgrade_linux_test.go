package machined

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"golang.org/x/crypto/ssh"
)

func awaitCondition(timeout time.Duration, cond func() bool) bool {
	if cond() {
		return true
	}
	const step = 5 * time.Millisecond
	deadline := time.Now().Add(timeout)
	timer := time.NewTimer(step)
	defer timer.Stop()
	for time.Now().Before(deadline) {
		<-timer.C
		if cond() {
			return true
		}
		timer.Reset(step)
	}
	return cond()
}

const testGuestMetaSection = ".forge.testmeta"

// buildTestGuestAgentELF builds a real static Linux ELF64 binary with the mandatory
// .sw.guestd read-only identity section plus a .forge.testmeta section carrying
// behavior metadata (e.g. "version=v1.0.0" or "crash=v1.1.0") for real-process tests.
func buildTestGuestAgentELF(t *testing.T, machine elf.Machine, meta string) []byte {
	t.Helper()
	if machine == 0 {
		machine = elf.EM_X86_64
	}
	idData := append([]byte(version.GuestAgentIdentity), 0)
	metaData := append([]byte(meta), 0)

	progs := []elf.Prog64{
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Align: 0x1000},
	}

	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0)
	addName := func(name string) uint32 {
		off := uint32(shstrtab.Len())
		shstrtab.WriteString(name)
		shstrtab.WriteByte(0)
		return off
	}
	shstrName := addName(".shstrtab")
	idName := addName(version.GuestAgentIdentitySection)
	metaName := addName(testGuestMetaSection)

	const headerSize = 64
	const progSize = 56
	const sectionSize = 64

	phoff := uint64(headerSize)
	dataStart := headerSize + len(progs)*progSize
	shstrBytes := shstrtab.Bytes()
	shstrOff := uint64(dataStart)
	idOff := shstrOff + uint64(len(shstrBytes))
	metaOff := idOff + uint64(len(idData))
	shoff := metaOff + uint64(len(metaData))

	sections := []elf.Section64{
		{},
		{Name: shstrName, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstrBytes)), Addralign: 1},
		{Name: idName, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Off: idOff, Size: uint64(len(idData)), Addralign: 1},
		{Name: metaName, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Off: metaOff, Size: uint64(len(metaData)), Addralign: 1},
	}

	header := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT), byte(elf.ELFOSABI_NONE),
		},
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     phoff,
		Shoff:     shoff,
		Ehsize:    headerSize,
		Phentsize: progSize,
		Phnum:     uint16(len(progs)),
		Shentsize: sectionSize,
		Shnum:     uint16(len(sections)),
		Shstrndx:  1,
	}

	var out bytes.Buffer
	mustWrite := func(v any) {
		if err := binary.Write(&out, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(header)
	for _, p := range progs {
		mustWrite(p)
	}
	out.Write(shstrBytes)
	out.Write(idData)
	out.Write(metaData)
	for _, s := range sections {
		mustWrite(s)
	}
	return out.Bytes()
}

type guestTestSigner struct {
	priv          ed25519.PrivateKey
	pub           ssh.PublicKey
	principal     string
	allowedSigner string
}

func newGuestTestSigner(t *testing.T, principal string) guestTestSigner {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return guestTestSigner{
		priv:          priv,
		pub:           pub,
		principal:     principal,
		allowedSigner: principal + ` namespaces="sw-release" ` + pubLine,
	}
}

func (s guestTestSigner) trustRoots(now time.Time) *updater.TrustRootsConfig {
	return &updater.TrustRootsConfig{
		SchemaVersion: 1,
		Namespace:     updater.ReleaseNamespace,
		Signers: []updater.TrustRootSigner{{
			KeyID:         "test-key-1",
			Principal:     s.principal,
			Status:        "active",
			ValidFrom:     now.Add(-time.Hour).UTC().Format(time.RFC3339),
			ValidUntil:    now.Add(24 * time.Hour).UTC().Format(time.RFC3339),
			AllowedSigner: s.allowedSigner,
		}},
	}
}

func (s guestTestSigner) sign(t *testing.T, message []byte, namespace string) []byte {
	t.Helper()
	sum := sha512.Sum512(message)
	signedPayload := struct {
		Namespace string
		Reserved  []byte
		HashAlg   string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  nil,
		HashAlg:   "sha512",
		Hash:      sum[:],
	}
	signedData := append([]byte("SSHSIG"), ssh.Marshal(signedPayload)...)
	signer, err := ssh.NewSignerFromKey(s.priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, signedData)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString("SSHSIG")
	_ = binary.Write(&buf, binary.BigEndian, uint32(1))
	writeLenBytes := func(b []byte) {
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(b)))
		buf.Write(b)
	}
	writeLenBytes(s.pub.Marshal())
	writeLenBytes([]byte(namespace))
	writeLenBytes(nil)
	writeLenBytes([]byte("sha512"))
	writeLenBytes(ssh.Marshal(sig))
	return pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: buf.Bytes()})
}

func signedGuestManifest(t *testing.T, signer guestTestSigner, releaseVersion, platform string, binaryBytes []byte) ([]byte, []byte, string) {
	t.Helper()
	sum := sha256.Sum256(binaryBytes)
	m := updater.ReleaseManifest{
		SchemaVersion: updater.ManifestSchemaVersion,
		Version:       releaseVersion,
		Channel:       updater.ChannelLocal,
		Commit:        "abcdef1234567890",
		BuildDate:     "2026-11-26T20:00:00Z",
		Protocols:     updater.DefaultProtocols(),
		Platforms: map[string]updater.PlatformRelease{
			platform: {
				Components: map[string]updater.ComponentRelease{
					"sw-guestd": {
						Binary:       "sw-guestd",
						BinarySHA256: hex.EncodeToString(sum[:]),
						Size:         int64(len(binaryBytes)),
					},
				},
			},
		},
	}
	canonical, err := updater.EncodeReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	_, _, digest, _, err := updater.ParseReleaseManifest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sig := signer.sign(t, canonical, updater.ReleaseNamespace)
	return canonical, sig, digest
}

type fakeUpgradeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeUpgradeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeUpgradeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	t := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- t
	return ch
}

// TestGuestUpgradeHelperProcess acts as a real OS sw-guestd child process when
// SOMEWHERE_TEST_GUESTD_HELPER=1 is set in the environment. It reads its behavior from the
// ELF .forge.testmeta section at SOMEWHERE_TEST_AGENT_PATH and serves guestcontrol v1 over
// SOMEWHERE_TEST_SOCKET, exiting cleanly on SIGTERM without touching detached siblings.
func TestGuestUpgradeHelperProcess(t *testing.T) {
	if os.Getenv("SOMEWHERE_TEST_GUESTD_HELPER") != "1" {
		return
	}
	stopFile := os.Getenv("SOMEWHERE_TEST_STOP_FILE")
	allPIDsFile := os.Getenv("SOMEWHERE_TEST_ALL_PIDS_FILE")
	agentPIDFile := os.Getenv("SOMEWHERE_TEST_AGENT_PIDFILE")
	myPID := strconv.Itoa(os.Getpid()) + "\n"
	if allPIDsFile != "" {
		if f, err := os.OpenFile(allPIDsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.WriteString(myPID)
			_ = f.Close()
		}
	}
	shouldStop := func() bool {
		if stopFile == "" {
			return false
		}
		if _, err := os.Stat(stopFile); err == nil {
			return true
		}
		if _, err := os.Stat(filepath.Dir(stopFile)); err != nil {
			return true
		}
		return false
	}
	if shouldStop() {
		os.Exit(0)
	}
	agentPath := os.Getenv("SOMEWHERE_TEST_AGENT_PATH")
	socketPath := os.Getenv("SOMEWHERE_TEST_SOCKET")
	meta, err := readTestGuestMeta(agentPath)
	if err != nil {
		os.Exit(41)
	}
	if strings.HasPrefix(meta, "crash=") {
		os.Exit(42)
	}
	ver := strings.TrimPrefix(meta, "version=")
	if ver == "" {
		ver = "v0.0.0"
	}
	bootBytes, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		os.Exit(43)
	}
	bootID := strings.TrimSpace(string(bootBytes))

	if agentPIDFile != "" {
		_ = os.WriteFile(agentPIDFile, []byte(myPID), 0o600)
	}
	if shouldStop() {
		os.Exit(0)
	}

	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		os.Exit(44)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			_ = ln.Close()
		})
	}
	go func() {
		<-sigCh
		stop()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			serveHelperGuestConn(c, ver, bootID)
		}(conn)
	}
	wg.Wait()
	stop()
	os.Exit(0)
}

func readTestGuestMeta(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sec := f.Section(testGuestMetaSection)
	if sec == nil {
		return "", errors.New("missing test metadata section")
	}
	data, err := sec.Data()
	if err != nil {
		return "", err
	}
	return string(bytes.TrimRight(data, "\x00")), nil
}

func serveHelperGuestConn(conn net.Conn, ver, bootID string) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	kind, data, err := readStreamFrame(conn)
	if err != nil || kind != 1 {
		_ = writeStreamFrame(conn, 8, []byte("invalid request"))
		return
	}
	var req guestcontrol.Request
	if err := json.Unmarshal(data, &req); err != nil {
		_ = writeStreamFrame(conn, 8, []byte("invalid request json"))
		return
	}
	if req.ExpectedBootID != "" && req.ExpectedBootID != bootID {
		_ = writeStreamFrame(conn, 8, []byte("boot_id mismatch"))
		return
	}
	readyBytes, _ := json.Marshal(guestcontrol.Ready{
		Protocol: guestcontrol.ProtocolVersion,
		Version:  ver,
		BootID:   bootID,
	})
	if err := writeStreamFrame(conn, 7, readyBytes); err != nil {
		return
	}
	if req.Method == "ping" {
		return
	}
	if req.Method != "exec" || len(req.Argv) == 0 {
		_ = writeStreamFrame(conn, 8, []byte("unsupported method"))
		return
	}
	_ = conn.SetDeadline(time.Time{})

	var stdinBuf bytes.Buffer
	for {
		k, payload, err := readStreamFrame(conn)
		if err != nil {
			return
		}
		if k == 3 {
			break
		}
		if k == 2 {
			_, _ = stdinBuf.Write(payload)
		}
	}

	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Stdin = bytes.NewReader(stdinBuf.Bytes())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	env := os.Environ()
	for k, v := range req.Environment {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	err = cmd.Run()
	if stdout.Len() > 0 {
		_ = writeStreamFrame(conn, 4, stdout.Bytes())
	}
	if stderr.Len() > 0 {
		_ = writeStreamFrame(conn, 5, stderr.Bytes())
	}
	exitCode := 0
	if err != nil {
		exitCode = 1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		}
	}
	_ = writeStreamFrame(conn, 6, []byte(strconv.Itoa(exitCode)))
}

// realGuestHarness runs a real OS child agent process (restarted via a systemd-like
// KillMode=process script) alongside a detached real sibling background process.
// t.Cleanup kills and reaps every process spawned by the harness.
type realGuestHarness struct {
	dir             string
	socketPath      string
	agentPath       string
	prevPath        string
	commitPath      string
	stopFile        string
	agentPIDFile    string
	allPIDsFile     string
	restartPIDsFile string
	watchdogPIDFile string
	restartScript   string
	siblingCmd      *exec.Cmd
	siblingPID      int
	siblingDone     chan error
}

func newRealGuestHarness(t *testing.T, initialELF []byte) *realGuestHarness {
	t.Helper()
	// Keep Unix socket path short (< 103 bytes).
	dir, err := os.MkdirTemp("", "fgu-")
	if err != nil {
		t.Fatal(err)
	}
	h := &realGuestHarness{
		dir:             dir,
		socketPath:      filepath.Join(dir, "a.sock"),
		agentPath:       filepath.Join(dir, "sw-guestd"),
		prevPath:        filepath.Join(dir, "sw-guestd.previous"),
		commitPath:      filepath.Join(dir, "commit"),
		stopFile:        filepath.Join(dir, "stop"),
		agentPIDFile:    filepath.Join(dir, "agent.pid"),
		allPIDsFile:     filepath.Join(dir, "all-agent.pids"),
		restartPIDsFile: filepath.Join(dir, "restart.pids"),
		watchdogPIDFile: filepath.Join(dir, "watchdog.pid"),
		restartScript:   filepath.Join(dir, "restart.sh"),
	}
	if err := os.WriteFile(h.agentPath, initialELF, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}

	// restart.sh models systemd KillMode=process: sends SIGTERM only to the single
	// agent PID, waits briefly for exit, then spawns the updated binary in its own session.
	script := fmt.Sprintf(`#!/bin/sh
set -eu
stopfile=%q
restartfile=%q
pidfile=%q
allfile=%q
sock=%q
printf '%%s\n' "$$" >> "$restartfile"
if [ -f "$stopfile" ]; then exit 0; fi
if [ -f "$pidfile" ]; then
  old=$(cat "$pidfile" 2>/dev/null || true)
  if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
    kill -TERM "$old" 2>/dev/null || true
    i=0
    while [ "$i" -lt 100 ] && kill -0 "$old" 2>/dev/null; do
      sleep 0.01
      i=$((i + 1))
    done
    if kill -0 "$old" 2>/dev/null; then
      kill -KILL "$old" 2>/dev/null || true
    fi
  fi
fi
if [ -f "$stopfile" ]; then exit 0; fi
rm -f "$sock"
SOMEWHERE_TEST_GUESTD_HELPER=1 SOMEWHERE_TEST_AGENT_PATH=%q SOMEWHERE_TEST_SOCKET=%q SOMEWHERE_TEST_AGENT_PIDFILE=%q SOMEWHERE_TEST_ALL_PIDS_FILE=%q SOMEWHERE_TEST_STOP_FILE=%q setsid %q -test.run=^TestGuestUpgradeHelperProcess$ </dev/null >/dev/null 2>&1 &
newpid=$!
printf '%%s\n' "$newpid" >> "$allfile"
`, h.stopFile, h.restartPIDsFile, h.agentPIDFile, h.allPIDsFile, h.socketPath, h.agentPath, h.socketPath, h.agentPIDFile, h.allPIDsFile, h.stopFile, selfExe)
	if err := os.WriteFile(h.restartScript, []byte(script), 0o755); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}

	// Start a real detached sibling background process representing a live guest service.
	sibling := exec.Command("sleep", "120")
	sibling.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := sibling.Start(); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	h.siblingCmd = sibling
	h.siblingPID = sibling.Process.Pid
	h.siblingDone = make(chan error, 1)
	go func() { h.siblingDone <- sibling.Wait() }()

	// Guarantee zero leaked child/grandchild processes on every test exit path.
	t.Cleanup(func() {
		// Prevent any in-flight watchdog or restart.sh from launching new agents.
		_ = os.WriteFile(h.stopFile, []byte("stop\n"), 0o600)
		selfPGID, _ := syscall.Getpgid(os.Getpid())
		killPID := func(pid int) {
			if pid <= 1 || pid == os.Getpid() {
				return
			}
			if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		killFiles := func(files ...string) bool {
			allDead := true
			for _, pidFile := range files {
				raw, err := os.ReadFile(pidFile)
				if err != nil {
					continue
				}
				for _, line := range strings.Split(string(raw), "\n") {
					pid, err := strconv.Atoi(strings.TrimSpace(line))
					if err != nil || pid <= 1 || pid == os.Getpid() {
						continue
					}
					if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
						killPID(pid)
						allDead = false
					}
				}
			}
			return allDead
		}
		// 1. Kill watchdog and any in-flight restart.sh first, and wait until all are gone.
		awaitCondition(2*time.Second, func() bool {
			return killFiles(h.watchdogPIDFile, h.restartPIDsFile)
		})
		// 2. Kill and reap direct sibling process.
		killPID(h.siblingPID)
		_ = <-h.siblingDone
		// 3. Kill all recorded agent PIDs (including any launched right before stopFile) and wait until gone.
		awaitCondition(3*time.Second, func() bool {
			return killFiles(h.watchdogPIDFile, h.restartPIDsFile, h.agentPIDFile, h.allPIDsFile)
		})
		_ = os.RemoveAll(dir)
	})

	// Launch initial vN agent via restart.sh and wait until it answers ping.
	if out, err := exec.Command(h.restartScript).CombinedOutput(); err != nil {
		t.Fatalf("start initial guest agent: %v\n%s", err, out)
	}
	if !awaitCondition(5*time.Second, func() bool {
		ready, err := pingGuestControl(t.Context(), h.openControl, "")
		return err == nil && ready.BootID != "" && ready.Version != ""
	}) {
		t.Fatal("initial guest agent did not answer ping")
	}
	return h
}

func (h *realGuestHarness) openControl(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "unix", h.socketPath)
}

func (h *realGuestHarness) currentAgentPID(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(h.agentPIDFile)
	if err != nil {
		t.Fatalf("read agent pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid agent pid %q: %v", raw, err)
	}
	return pid
}

func TestGuestUpgradeArtifactVerificationRejectsInvalidManifestAndBinary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 20, 0, 0, 0, time.UTC)
	clk := &fakeUpgradeClock{now: now}
	signer := newGuestTestSigner(t, "release@forge.test")
	wrongSigner := newGuestTestSigner(t, "untrusted@forge.test")

	validELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "version=v1.1.0")
	validPath := filepath.Join(dir, "sw-guestd")
	if err := os.WriteFile(validPath, validELF, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestRaw, sigRaw, _ := signedGuestManifest(t, signer, "v1.1.0", "linux-amd64", validELF)

	dummyOpen := func(context.Context) (net.Conn, error) {
		return nil, errors.New("must not dial guest on rejected artifact")
	}

	// 1. Tampered manifest fails OpenSSH signature verification.
	tampered := bytes.Replace(manifestRaw, []byte("v1.1.0"), []byte("v1.1.9"), 1)
	if _, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath:   validPath,
		ManifestJSON: tampered,
		SignaturePEM: string(sigRaw),
		TrustRoots:   signer.trustRoots(now),
	}, GuestUpgradeOptions{OpenControl: dummyOpen, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_INVALID") {
		t.Fatalf("tampered manifest: got %v", err)
	}

	// 2. Wrong signature namespace rejected.
	wrongNS := signer.sign(t, manifestRaw, "wrong-namespace")
	if _, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath:   validPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: string(wrongNS),
		TrustRoots:   signer.trustRoots(now),
	}, GuestUpgradeOptions{OpenControl: dummyOpen, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_NAMESPACE") {
		t.Fatalf("wrong namespace: got %v", err)
	}

	// 3. Untrusted signer rejected.
	untrustedSig := wrongSigner.sign(t, manifestRaw, updater.ReleaseNamespace)
	if _, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath:   validPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: string(untrustedSig),
		TrustRoots:   signer.trustRoots(now),
	}, GuestUpgradeOptions{OpenControl: dummyOpen, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_UNKNOWN") {
		t.Fatalf("untrusted signer: got %v", err)
	}

	// 4. SHA-256 mismatch between binary and signed manifest rejected.
	otherELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "version=v1.2.0")
	otherPath := filepath.Join(dir, "sw-guestd-other")
	if err := os.WriteFile(otherPath, otherELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath:   otherPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: string(sigRaw),
		TrustRoots:   signer.trustRoots(now),
	}, GuestUpgradeOptions{OpenControl: dummyOpen, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUM_MISMATCH") {
		t.Fatalf("sha256 mismatch: got %v", err)
	}

	// 5. Wrong ELF architecture against requested platform rejected.
	if _, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath: validPath,
		Platform:   "linux-arm64",
	}, GuestUpgradeOptions{OpenControl: dummyOpen, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_BINARY_MISMATCH") {
		t.Fatalf("arch mismatch: got %v", err)
	}

	// 6. Non-ELF / Go binary rejected by version.VerifyGuestAgentFile.
	scriptPath := filepath.Join(dir, "not-elf")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath: scriptPath,
	}, GuestUpgradeOptions{OpenControl: dummyOpen, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_AGENT_IDENTITY_MISMATCH") {
		t.Fatalf("non-ELF accepted: got %v", err)
	}
}

func TestGuestUpgradeHotSwapPreservesBootIDAndSiblingProcess(t *testing.T) {
	t.Parallel()
	v1ELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "version=v1.0.0")
	v2ELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "version=v1.1.0")
	h := newRealGuestHarness(t, v1ELF)

	beforeReady, err := pingGuestControl(t.Context(), h.openControl, "")
	if err != nil {
		t.Fatalf("initial ping: %v", err)
	}
	if beforeReady.Version != "v1.0.0" {
		t.Fatalf("initial version = %q, want v1.0.0", beforeReady.Version)
	}
	beforeAgentPID := h.currentAgentPID(t)

	// Stage v2 binary with signed manifest.
	dir := t.TempDir()
	v2Path := filepath.Join(dir, "sw-guestd-v2")
	if err := os.WriteFile(v2Path, v2ELF, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	signer := newGuestTestSigner(t, "release@forge.test")
	manifestRaw, sigRaw, wantDigest := signedGuestManifest(t, signer, "v1.1.0", "linux-amd64", v2ELF)
	evidenceHome := t.TempDir()

	res, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath:   v2Path,
		ManifestJSON: manifestRaw,
		SignaturePEM: string(sigRaw),
		TrustRoots:   signer.trustRoots(now),
	}, GuestUpgradeOptions{
		MachineID:        "firecracker/int-9313",
		OpenControl:      h.openControl,
		HealthTimeout:    3 * time.Second,
		PollInterval:     15 * time.Millisecond,
		CommitDeadline:   3 * time.Second,
		EvidenceHome:     evidenceHome,
		AgentPath:        h.agentPath,
		PreviousPath:     h.prevPath,
		CommitMarkerPath: h.commitPath,
		WatchdogPIDFile:  h.watchdogPIDFile,
		RestartCommand:   h.restartScript,
	})
	if err != nil {
		t.Fatalf("UpgradeGuestAgent v1->v2 failed: %v (result=%+v)", err, res)
	}
	if !res.Upgraded || res.RolledBack || res.BootID != beforeReady.BootID ||
		res.FromVersion != "v1.0.0" || res.ToVersion != "v1.1.0" || res.ManifestDigest != wantDigest {
		t.Fatalf("unexpected upgrade result: %+v", res)
	}

	// Verify live ping answers v1.1.0 with identical boot_id and new agent PID.
	afterReady, err := pingGuestControl(t.Context(), h.openControl, beforeReady.BootID)
	if err != nil {
		t.Fatalf("post-swap ping: %v", err)
	}
	if afterReady.BootID != beforeReady.BootID || afterReady.Version != "v1.1.0" {
		t.Fatalf("post-swap ready = %+v, want boot_id=%s version=v1.1.0", afterReady, beforeReady.BootID)
	}
	afterAgentPID := h.currentAgentPID(t)
	if afterAgentPID == beforeAgentPID {
		t.Fatalf("agent PID did not change across hot-swap (%d)", afterAgentPID)
	}

	// Verify detached sibling background process survived untouched with the exact same PID.
	if err := syscall.Kill(h.siblingPID, 0); err != nil {
		t.Fatalf("sibling process PID %d died during hot-swap: %v", h.siblingPID, err)
	}
	select {
	case err := <-h.siblingDone:
		t.Fatalf("sibling process exited unexpectedly during hot-swap: %v", err)
	default:
	}

	// Watchdog should see the commit marker and exit promptly.
	if !awaitCondition(2*time.Second, func() bool {
		raw, err := os.ReadFile(h.watchdogPIDFile)
		if err != nil {
			return true
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 1 {
			return true
		}
		return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
	}) {
		t.Fatal("commit-deadline watchdog did not exit after commit")
	}

	// No rollback evidence should be emitted on a clean upgrade.
	if _, err := os.Stat(updater.UpgradeEvidencePath(evidenceHome)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected rollback evidence file on successful upgrade: %v", err)
	}
}

func TestGuestUpgradeCrashingV2RollsBackAndEmitsEvidence(t *testing.T) {
	t.Parallel()
	v1ELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "version=v1.0.0")
	badV2ELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "crash=v1.1.0")
	h := newRealGuestHarness(t, v1ELF)

	beforeReady, err := pingGuestControl(t.Context(), h.openControl, "")
	if err != nil {
		t.Fatalf("initial ping: %v", err)
	}

	dir := t.TempDir()
	badPath := filepath.Join(dir, "sw-guestd-crash")
	if err := os.WriteFile(badPath, badV2ELF, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	signer := newGuestTestSigner(t, "release@forge.test")
	manifestRaw, sigRaw, wantDigest := signedGuestManifest(t, signer, "v1.1.0", "linux-amd64", badV2ELF)
	evidenceHome := t.TempDir()

	res, err := UpgradeGuestAgent(t.Context(), GuestUpgradeRequest{
		BinaryPath:   badPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: string(sigRaw),
		TrustRoots:   signer.trustRoots(now),
	}, GuestUpgradeOptions{
		MachineID:             "firecracker/int-9313",
		OpenControl:           h.openControl,
		HealthTimeout:         80 * time.Millisecond,
		PollInterval:          10 * time.Millisecond,
		CommitDeadline:        100 * time.Millisecond,
		RollbackVerifyTimeout: 3 * time.Second,
		EvidenceHome:          evidenceHome,
		AgentPath:             h.agentPath,
		PreviousPath:          h.prevPath,
		CommitMarkerPath:      h.commitPath,
		WatchdogPIDFile:       h.watchdogPIDFile,
		RestartCommand:        h.restartScript,
	})
	if err == nil || !strings.Contains(err.Error(), "SW_GUEST_UPGRADE_HEALTH_FAILED") {
		t.Fatalf("expected SW_GUEST_UPGRADE_HEALTH_FAILED, got err=%v result=%+v", err, res)
	}
	if res.Upgraded || !res.RolledBack || res.BootID != beforeReady.BootID {
		t.Fatalf("unexpected rollback result: %+v", res)
	}

	// Verify v1.0.0 is running again with identical boot_id.
	restoredReady, err := pingGuestControl(t.Context(), h.openControl, beforeReady.BootID)
	if err != nil {
		t.Fatalf("post-rollback ping failed: %v", err)
	}
	if restoredReady.BootID != beforeReady.BootID || restoredReady.Version != "v1.0.0" {
		t.Fatalf("restored ready = %+v, want boot_id=%s version=v1.0.0", restoredReady, beforeReady.BootID)
	}

	// Sibling background process must still be alive with the same PID.
	if err := syscall.Kill(h.siblingPID, 0); err != nil {
		t.Fatalf("sibling process PID %d died during rollback: %v", h.siblingPID, err)
	}

	// Verify guest.upgrade.rolled_back NDJSON evidence packet.
	raw, err := os.ReadFile(updater.UpgradeEvidencePath(evidenceHome))
	if err != nil {
		t.Fatalf("read upgrade evidence: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 evidence line, got %d:\n%s", len(lines), raw)
	}
	var packet updater.UpgradeEvidence
	if err := json.Unmarshal([]byte(lines[0]), &packet); err != nil {
		t.Fatalf("decode evidence packet: %v", err)
	}
	if packet.SchemaVersion != updater.EvidenceSchemaVersion ||
		packet.Kind != updater.EvidenceKindGuestRolled ||
		packet.FromVersion != "v1.0.0" ||
		packet.ToVersion != "v1.1.0" ||
		packet.ManifestDigest != wantDigest ||
		packet.Target != "firecracker/int-9313" ||
		packet.BootID != beforeReady.BootID ||
		!packet.RollbackOK {
		t.Fatalf("unexpected guest rollback evidence packet: %+v", packet)
	}
}

func TestGuestUpgradeHTTPRouteOnMachinedRegistry(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	initial, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	currentVersion := "v1.0.0"
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		client, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(5 * time.Second))
			kind, data, err := readStreamFrame(agent)
			if err != nil || kind != 1 {
				return
			}
			var req guestcontrol.Request
			if err := json.Unmarshal(data, &req); err != nil {
				return
			}
			mu.Lock()
			ver := currentVersion
			mu.Unlock()
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: ver, BootID: attempt.Process.GuestBootID})
			if err := writeStreamFrame(agent, 7, ready); err != nil {
				return
			}
			if req.Method == "ping" {
				return
			}
			for {
				k, _, err := readStreamFrame(agent)
				if err != nil {
					return
				}
				if k == 3 {
					break
				}
			}
			if _, isSwap := req.Environment["SOMEWHERE_EXPECTED_SIZE"]; isSwap {
				mu.Lock()
				currentVersion = "v1.1.0"
				mu.Unlock()
			}
			_ = writeStreamFrame(agent, 6, []byte("0"))
		}()
		return client, nil
	}}

	dir := t.TempDir()
	v2ELF := buildTestGuestAgentELF(t, elf.EM_X86_64, "version=v1.1.0")
	v2Path := filepath.Join(dir, "sw-guestd")
	if err := os.WriteFile(v2Path, v2ELF, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	signer := newGuestTestSigner(t, "release@forge.test")
	manifestRaw, sigRaw, wantDigest := signedGuestManifest(t, signer, "v1.1.0", "linux-amd64", v2ELF)

	client := registryTestClient(t, r)
	res, err := client.UpgradeGuestAgent(t.Context(), machine.ID, GuestUpgradeRequest{
		BinaryPath:      v2Path,
		ManifestJSON:    manifestRaw,
		SignaturePEM:    string(sigRaw),
		TrustRoots:      signer.trustRoots(now),
		ExpectedAttempt: initial.ID,
		HealthTimeoutMS: 2000,
		PollIntervalMS:  10,
	})
	if err != nil {
		t.Fatalf("POST /v1/machines/{id}/guest-upgrade failed: %v", err)
	}
	if !res.Upgraded || res.BootID != initial.Process.GuestBootID || res.FromVersion != "v1.0.0" || res.ToVersion != "v1.1.0" || res.ManifestDigest != wantDigest {
		t.Fatalf("unexpected HTTP upgrade result: %+v", res)
	}

	// Verify active launch record updated its observed guest_version.
	launches, err := r.Launches(t.Context())
	if err != nil || len(launches) == 0 || launches[0].Process.GuestVersion != "v1.1.0" {
		t.Fatalf("launch guest_version not updated: launches=%+v err=%v", launches, err)
	}
}
