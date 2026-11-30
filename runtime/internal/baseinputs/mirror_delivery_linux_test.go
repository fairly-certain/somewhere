package baseinputs

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
)

// serveMirrors runs the real git daemon over root on a loopback port, as
// forge host mirror serve does on the bridge address. It returns the mirror
// base URL and a function that stops the service.
func serveMirrors(t *testing.T, root string) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	_ = listener.Close()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	daemon := exec.Command("git", "daemon", "--reuseaddr", "--export-all", "--base-path="+root, "--listen=127.0.0.1", "--port="+port,
		"--disable=receive-pack", "--forbid-override=receive-pack", root)
	daemon.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	// git runs git-daemon as a child: stop the whole process group.
	daemon.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = syscall.Kill(-daemon.Process.Pid, syscall.SIGKILL)
			_ = daemon.Wait()
		})
	}
	t.Cleanup(stop)
	if !wait.ForEvery(10*time.Second, 50*time.Millisecond, func() bool {
		var connection net.Conn
		if connection, err = net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second); err == nil {
			_ = connection.Close()
		}
		return err == nil
	}) {
		t.Fatal("git daemon did not start", err)
	}
	return "git://127.0.0.1:" + port, stop
}

func TestMirrorDeliveryPinsCommitsAndInstallsBloblessClones(t *testing.T) {
	sources, seed, original := inputSources(t)
	catalog := testCatalog(t)
	// The first repository gets history, so its checkout lacks an old blob.
	if err := os.WriteFile(filepath.Join(seed, "README"), []byte("a later default\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, seed, "commit", "-qam", "later default")
	pinned := fixtureGit(t, seed, "rev-parse", "HEAD")
	oldBlob := fixtureGit(t, seed, "rev-parse", original+":README")
	first := filepath.Join(sources, catalog.Entries()[0].Path)
	fixtureGit(t, first, "fetch", seed, "master:refs/heads/master")

	server := serveGitSSH(t, sources, 0)
	base := "ssh://git@" + server.listener.Addr().String()
	mirrors := gitmirror.DefaultStore(t.TempDir(), base)
	served, stop := serveMirrors(t, mirrors.Root)

	// A mirror service that does not answer fails the capture by name; the
	// retained plan keeps its delivery, so bundles need a new directory.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "git://" + closed.Addr().String()
	_ = closed.Close()
	refused := filepath.Join(t.TempDir(), "refused")
	if _, err := CaptureGitLab(t.Context(), mirrors, refused, DeliverMirror, down); err == nil || !strings.Contains(err.Error(), "does not answer") || !strings.Contains(err.Error(), "--input-delivery bundles") {
		t.Fatal("capture did not name the unreachable mirror service", err)
	}
	if _, err := os.Stat(filepath.Join(refused, manifestName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a capture whose mirror is down published a manifest", err)
	}
	if _, err := CaptureGitLab(t.Context(), mirrors, refused, DeliverBundles, ""); err == nil || !strings.Contains(err.Error(), "delivers by mirror") {
		t.Fatal("a retained mirror plan changed its delivery silently", err)
	}

	directory := filepath.Join(t.TempDir(), "capture")
	checked, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverMirror, served)
	if err != nil {
		t.Fatal(err)
	}
	if checked.Plan.Schema != 2 || checked.Plan.Delivered() != DeliverMirror || checked.Plan.MirrorURL != served || len(checked.Files) != 2 || checked.Plan.Repositories[0].Commit != pinned || checked.Plan.Repositories[1].Commit != original {
		t.Fatal("the plan does not pin the mirror's commits by delivery", checked.Plan.Schema, checked.Plan.Delivery, checked.Files)
	}
	if checked.TotalBytes > 1<<20 {
		t.Fatal("mirror delivery captured repository bytes", checked.TotalBytes)
	}
	names, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name.Name(), ".bundle") {
			t.Fatal("mirror delivery wrote a bundle", name.Name())
		}
	}
	if replayed, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverMirror, served); err != nil || replayed.ManifestSHA256 != checked.ManifestSHA256 {
		t.Fatal("a completed mirror capture did not replay", err)
	}
	if _, err := CaptureGitLab(t.Context(), mirrors, directory, DeliverBundles, ""); err == nil {
		t.Fatal("a completed mirror capture was replayed as bundles")
	}
	// The builder reaches its host at 172.31.240.1, not at this mirror.
	if _, err := PrepareBuild(t.Context(), directory, checked.ManifestSHA256, filepath.Join(t.TempDir(), "plan"), exactBuildRequest(t)); err == nil || !strings.Contains(err.Error(), "builder reaches its host") {
		t.Fatal("a build approved inputs whose mirror its builder cannot reach", err)
	}

	// The mirror moves on after capture; the builder still installs the pin.
	if err := os.WriteFile(filepath.Join(seed, "README"), []byte("after the capture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, seed, "commit", "-qam", "after the capture")
	fixtureGit(t, first, "fetch", seed, "master:refs/heads/master")
	if _, err := mirrors.Refresh(t.Context(), catalog.Entries()[:1]); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(t.TempDir(), "stack")
	if err := os.Chmod(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	gitlab := server.callCount()
	installed, err := Materialize(t.Context(), directory, checked.ManifestSHA256, target)
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(target, installed.Repositories[0].Path)
	entry := catalog.Entries()[0]
	if fixtureGit(t, repo, "rev-parse", "HEAD") != pinned || fixtureGit(t, repo, "rev-parse", "@{upstream}") != pinned {
		t.Fatal("the builder installed the mirror's tip, not the pinned commit")
	}
	if fixtureGit(t, repo, "config", "--get", "remote.origin.url") != base+"/"+entry.GitLabPath+".git" || fixtureGit(t, repo, "config", "--get", "remote.mirror.url") != served+"/"+entry.GitLabPath+".git" {
		t.Fatal("the clone lost its GitLab origin or its mirror")
	}
	if fixtureGit(t, repo, "rev-list", "--count", "HEAD") != "2" {
		t.Fatal("the clone lost history")
	}
	if missing := fixtureGit(t, repo, "rev-list", "--objects", "--missing=print", "HEAD"); !strings.Contains(missing, "?"+oldBlob) {
		t.Fatal("the clone is not blobless: the old README blob is present")
	}
	if _, err := VerifyMaterialized(t.Context(), directory, checked.ManifestSHA256, target); err != nil {
		t.Fatal("a blobless clone failed verification", err)
	}
	// Log and blame read old blobs on demand from the mirror.
	if output, err := gitFetching(t.Context(), repo, "log", "-p", "--format=%H", "HEAD"); err != nil || !strings.Contains(output, "-controlled default input") {
		t.Fatal("log -p did not fetch the old blob from the mirror", err)
	}
	if _, err := VerifyMaterialized(t.Context(), directory, checked.ManifestSHA256, target); err != nil {
		t.Fatal("a blob fetched on demand failed verification", err)
	}
	contacted := server.callCount() - gitlab
	if contacted != 0 {
		t.Fatal("installation or a blob on demand contacted GitLab", contacted)
	}

	// An object outside the pinned history is refused, as fsck --unreachable
	// refuses it in a full clone.
	stray, err := gitInput(t.Context(), repo, "not an input\n", "hash-object", "-w", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMaterialized(t.Context(), directory, checked.ManifestSHA256, target); err == nil || !strings.Contains(err.Error(), "outside its captured history") {
		t.Fatal("an extra object passed verification", err)
	}
	if err := os.Remove(filepath.Join(repo, ".git", "objects", stray[:2], stray[2:])); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, repo, "config", "remote.mirror.url", "git://192.0.2.1/elsewhere.git")
	if _, err := VerifyMaterialized(t.Context(), directory, checked.ManifestSHA256, target); err == nil {
		t.Fatal("a clone pointed at another mirror passed verification")
	}

	// With the mirror service down, installation fails and names the mirror.
	stop()
	again := filepath.Join(filepath.Dir(target), "again")
	if _, err := Materialize(t.Context(), directory, checked.ManifestSHA256, again); err == nil || !strings.Contains(err.Error(), "from the host mirror") {
		t.Fatal("installation without the mirror service did not name it", err)
	}
	if _, err := os.Lstat(again); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed installation published a destination", err)
	}
}
