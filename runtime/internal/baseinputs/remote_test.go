package baseinputs

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"golang.org/x/crypto/ssh"
)

// This server supplies Git's real upload-pack protocol. It never assembles a
// capture, advertises synthetic refs or returns a prebuilt bundle.
type gitSSHFixture struct {
	listener net.Listener
	config   *ssh.ServerConfig
	workers  sync.WaitGroup

	// mu guards calls, failAt and paths: the serving goroutines and the test
	// both use them while connections are live.
	mu     sync.Mutex
	calls  int
	failAt int
	paths  map[string]string
}

// setRoute makes an exec command serve the repository at directory.
func (s *gitSSHFixture) setRoute(command, directory string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paths[command] = directory
}

// route returns the directory an exec command serves, or "" when none.
func (s *gitSSHFixture) route(command string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paths[command]
}

// callCount returns the number of accepted exec requests so far.
func (s *gitSSHFixture) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// recordCall counts an accepted exec request and reports whether it must fail.
func (s *gitSSHFixture) recordCall() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.calls == s.failAt
}

func serveGitSSH(t *testing.T, sources string, failAt int) *gitSSHFixture {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &gitSSHFixture{listener: listener, config: &ssh.ServerConfig{NoClientAuth: true}, paths: map[string]string{}, failAt: failAt}
	server.config.AddHostKey(signer)
	catalog := testCatalog(t)
	for _, entry := range catalog.Entries() {
		directory := filepath.Join(sources, entry.Path)
		server.setRoute("git-upload-pack '/"+entry.GitLabPath+".git'", directory)
	}
	sshBinary, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	tools := t.TempDir()
	port := listener.Addr().(*net.TCPAddr).Port
	knownHosts := filepath.Join(tools, "known_hosts")
	if err := os.WriteFile(knownHosts, append([]byte(fmt.Sprintf("[127.0.0.1]:%d ", port)), ssh.MarshalAuthorizedKey(signer.PublicKey())...), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(tools, "config")
	settings := "Host *\n  StrictHostKeyChecking yes\n  UserKnownHostsFile " + strconv.Quote(knownHosts) + "\n  GlobalKnownHostsFile /dev/null\n  IdentityAgent none\n  PubkeyAuthentication no\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  ControlMaster no\n"
	if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	// Only SSH configuration is redirected. Git, SSH and upload-pack are real
	// programs; this test touches neither the user's SSH files nor their agent.
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	if err := os.WriteFile(filepath.Join(tools, "ssh"), []byte("#!/bin/sh\nexec "+quote(sshBinary)+" -F "+quote(config)+" \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	server.workers.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			server.workers.Go(func() { server.serve(t, connection) })
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		server.workers.Wait()
	})
	return server
}

func (s *gitSSHFixture) serve(t *testing.T, connection net.Conn) {
	t.Helper()
	peer, channels, requests, err := ssh.NewServerConn(connection, s.config)
	if err != nil {
		_ = connection.Close()
		return
	}
	defer func() { _ = peer.Close() }()
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			_ = incoming.Reject(ssh.UnknownChannelType, "session required")
			continue
		}
		channel, requests, err := incoming.Accept()
		if err != nil {
			return
		}
		for request := range requests {
			var payload struct{ Command string }
			var directory string
			if request.Type == "exec" && ssh.Unmarshal(request.Payload, &payload) == nil {
				directory = s.route(payload.Command)
			}
			if directory == "" {
				_ = request.Reply(false, nil)
				continue
			}
			fail := s.recordCall()
			_ = request.Reply(true, nil)
			status := uint32(1)
			if !fail {
				command := exec.CommandContext(t.Context(), "git", "upload-pack", directory)
				command.Stdin, command.Stdout, command.Stderr = channel, channel, channel.Stderr()
				if err := command.Run(); err == nil {
					status = 0
				}
			}
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			_ = channel.Close()
			break
		}
	}
}

func TestGitLabCaptureBundlesFromMirrorsAndRetriesFrozenCommits(t *testing.T) {
	sources, seed, original := inputSources(t)
	catalog := testCatalog(t)
	server := serveGitSSH(t, sources, 0)
	base := "ssh://git@" + server.listener.Addr().String()
	mirrors := gitmirror.DefaultStore(t.TempDir(), base)
	// A caller may run Forge inside a repository with URL rewrites. Direct
	// capture must use its declared GitLab source, not that repository's config.
	caller := filepath.Join(t.TempDir(), "caller")
	fixtureGit(t, "", "init", "--template=", caller)
	fixtureGit(t, caller, "config", "url.file:///nonexistent-forge-source/.insteadOf", base+"/")
	t.Chdir(caller)
	directory := filepath.Join(t.TempDir(), "capture")
	checked, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverBundles, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, revision := range checked.Plan.Repositories {
		if revision.Commit != original || revision.Branch != "master" {
			t.Fatal("discovery did not freeze every repository's mirror default", revision)
		}
	}
	for _, entry := range catalog.Entries() {
		if record, err := mirrors.Read(entry); err != nil || record.State != gitmirror.Current || record.Head != original {
			t.Fatal("capture did not refresh every mirror", entry.Path, record, err)
		}
	}
	bundles := server.callCount()

	// Interrupt it after the plan: drop the manifest and two bundles. Then
	// advance a default and change its symbolic branch, and let the mirrors
	// follow. The retry must bundle the old commit from the plan.
	for _, name := range []string{manifestName, bundleName(0), bundleName(1)} {
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(seed, "new-default"), []byte("new default\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, seed, "add", "new-default")
	fixtureGit(t, seed, "commit", "-qm", "advance default")
	first := filepath.Join(sources, catalog.Entries()[0].Path)
	fixtureGit(t, first, "fetch", seed, "master:refs/heads/new-default")
	fixtureGit(t, first, "symbolic-ref", "HEAD", "refs/heads/new-default")
	fixtureGit(t, first, "update-ref", "refs/heads/master", fixtureGit(t, seed, "rev-parse", "HEAD"))
	if _, err := mirrors.Refresh(t.Context(), catalog.Entries()[:1]); err != nil {
		t.Fatal(err)
	}
	// A mirror that lost the pinned commit fails the retry; nothing newer is chosen.
	if err := os.Rename(mirrors.Path(catalog.Entries()[0]), mirrors.Path(catalog.Entries()[0])+".aside"); err != nil {
		t.Fatal(err)
	}
	if _, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverBundles, ""); err == nil {
		t.Fatal("a capture without the pinned commit's mirror succeeded")
	}
	if _, err := os.Stat(filepath.Join(directory, manifestName)); !os.IsNotExist(err) {
		t.Fatal("refused pinned commit published a manifest", err)
	}
	if err := os.Rename(mirrors.Path(catalog.Entries()[0])+".aside", mirrors.Path(catalog.Entries()[0])); err != nil {
		t.Fatal(err)
	}
	retried, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverBundles, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(retried, checked) {
		t.Fatal("retry re-resolved GitLab defaults or changed the bundles")
	}
	if server.callCount() != bundles+2 {
		t.Fatal("bundling contacted GitLab", server.callCount()-bundles)
	}
	consumer := filepath.Join(t.TempDir(), "consumer")
	fixtureGit(t, "", "clone", filepath.Join(directory, bundleName(0)), consumer)
	if fixtureGit(t, consumer, "rev-parse", "HEAD") != original {
		t.Fatal("consumer received a newer default")
	}
	if _, err := os.Stat(filepath.Join(consumer, "new-default")); !os.IsNotExist(err) {
		t.Fatal("later branch entered original bundle", err)
	}
	_ = server.listener.Close()
	replayed, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverBundles, "")
	if err != nil || !reflect.DeepEqual(checked, replayed) {
		t.Fatal("completed capture needed GitLab or changed", err)
	}
	if _, err := CaptureGitLab(t.Context(), gitmirror.DefaultStore(t.TempDir(), fixtureBase), directory, DeliverBundles, ""); err == nil {
		t.Fatal("completed capture accepted a different GitLab source")
	}
}

func TestRefreshRemoteObservationPrefersMasterAndRetainsFailures(t *testing.T) {
	sources, seed, commit := inputSources(t)
	catalog := testCatalog(t)
	first := filepath.Join(sources, catalog.Entries()[0].Path)
	second := filepath.Join(sources, catalog.Entries()[1].Path)
	fixtureGit(t, first, "branch", "main", commit)
	fixtureGit(t, first, "symbolic-ref", "HEAD", "refs/heads/main")
	fixtureGit(t, second, "branch", "-m", "master", "main")
	// The third repository refuses every connection.
	server := serveGitSSH(t, sources, 0)
	server.setRoute("git-upload-pack '/"+catalog.Entries()[2].GitLabPath+".git'", filepath.Join(t.TempDir(), "absent"))
	base := "ssh://git@" + server.listener.Addr().String()
	revisions, err := ObserveDefaults(t.Context(), base)
	if err != nil || len(revisions) != catalog.Len() || revisions[0].Branch != "master" || revisions[1].Branch != "main" || revisions[2].Error == "" || revisions[2].Commit != "" || revisions[3].Commit != commit {
		t.Fatal(revisions, err)
	}
	mirrors := gitmirror.DefaultStore(t.TempDir(), base)
	full, err := ExportRefreshRevision(t.Context(), mirrors, t.TempDir(), revisions[0].Revision, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyBundle(t.Context(), full, revisions[0].Revision); err != nil {
		t.Fatal(err)
	}

	// The builder holds commit; the default advanced. The export is the thin
	// range from commit, verified against the mirror, and applies on top of it.
	if err := os.WriteFile(filepath.Join(seed, "next"), []byte("next\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, seed, "add", "next")
	fixtureGit(t, seed, "commit", "-qm", "next")
	advanced := fixtureGit(t, seed, "rev-parse", "HEAD")
	fixtureGit(t, first, "fetch", seed, "master:refs/heads/master")
	next := Revision{Path: revisions[0].Path, Branch: "master", Commit: advanced}
	work := t.TempDir()
	thin, err := ExportRefreshRevision(t.Context(), mirrors, work, next, commit)
	if err != nil {
		t.Fatal(err)
	}
	if required, err := bundlePrerequisites(thin); err != nil || len(required) != 1 || required[0] != commit {
		t.Fatal("export is not the thin range from the installed commit", required, err)
	}
	builder := filepath.Join(t.TempDir(), "builder")
	fixtureGit(t, "", "clone", "--quiet", full, builder)
	fixtureGit(t, builder, "fetch", "--no-tags", thin, "refs/heads/master:refs/remotes/origin/master")
	if fixtureGit(t, builder, "rev-parse", "refs/remotes/origin/master") != advanced {
		t.Fatal("thin bundle did not apply on the installed commit")
	}
	// A retry finds and re-verifies the retained thin bundle.
	if again, err := ExportRefreshRevision(t.Context(), mirrors, work, next, commit); err != nil || again != thin {
		t.Fatal("retained thin bundle not reused", err)
	}
	if _, err := ExportRefreshRevision(t.Context(), mirrors, work, next, advanced); err == nil {
		t.Fatal("retained bundle reused for another installed commit")
	}
}
