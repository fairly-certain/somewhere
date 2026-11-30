package worktree

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCommand answers each command line from replies, records what ran, and fails a line it has
// no reply for. A test never runs the real go or docker.
func fakeCommand(ran *[]string, replies map[string]string, fail map[string]error) func(context.Context, ...string) (string, error) {
	return func(_ context.Context, args ...string) (string, error) {
		line := strings.Join(args, " ")
		*ran = append(*ran, line)
		if err := fail[line]; err != nil {
			return "", err
		}
		if out, ok := replies[line]; ok {
			return out, nil
		}
		return "", errors.New("unexpected command: " + line)
	}
}

// TestPruneGoCache: under the budget the cache is measured and left; over it go clean -cache
// runs, and not in a dry run.
func TestPruneGoCache(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cache := filepath.Join(f.tmp, "go-build")
	fill(t, 512, cache)
	var ran []string
	env := f.env(f.primary)
	env.Go = fakeCommand(&ran, map[string]string{"env GOCACHE": cache, "clean -cache": ""}, nil)

	result, err := Prune(ctx, env, PruneOptions{GoCacheBudget: 1 << 20})
	if err != nil || result.GoCache == nil || result.GoCache.Cleaned || result.GoCache.Bytes < 512<<10 || result.GoCache.Dir != cache {
		t.Fatalf("under: %+v, %v", result.GoCache, err)
	}
	result, err = Prune(ctx, env, PruneOptions{DryRun: true, GoCacheBudget: 256 << 10})
	if err != nil || result.GoCache == nil || !result.GoCache.Cleaned || result.GoCache.Freed != result.GoCache.Bytes {
		t.Fatalf("dry run: %+v, %v", result.GoCache, err)
	}
	if strings.Join(ran, ";") != "env GOCACHE;env GOCACHE" {
		t.Fatalf("ran %q", ran)
	}
	if _, err := Prune(ctx, env, PruneOptions{GoCacheBudget: 256 << 10}); err != nil {
		t.Fatal(err)
	}
	if ran[len(ran)-1] != "clean -cache" {
		t.Fatalf("over the budget, ran %q", ran)
	}
	if result, err := Prune(ctx, env, PruneOptions{}); err != nil || result.GoCache != nil {
		t.Fatalf("no budget: %+v, %v", result.GoCache, err)
	}
	env.Go = fakeCommand(&ran, nil, map[string]error{"env GOCACHE": errors.New("go broke")})
	if _, err := Prune(ctx, env, PruneOptions{GoCacheBudget: 256 << 10}); err == nil || !strings.Contains(err.Error(), "go broke") {
		t.Fatalf("a failing go: %v", err)
	}
}

// TestPruneGoModCache: under the budget the module cache is left; over it go clean -modcache
// runs, and not in a dry run.
func TestPruneGoModCache(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	modcache := filepath.Join(f.tmp, "gomodcache")
	fill(t, 512, modcache)
	var ran []string
	env := f.env(f.primary)
	env.Go = fakeCommand(&ran, map[string]string{"env GOMODCACHE": modcache, "clean -modcache": ""}, nil)

	result, err := Prune(ctx, env, PruneOptions{GoModCacheBudget: 1 << 20})
	if err != nil || result.GoModCache == nil || result.GoModCache.Cleaned || result.GoModCache.Bytes < 512<<10 || result.GoModCache.Dir != modcache {
		t.Fatalf("under: %+v, %v", result.GoModCache, err)
	}
	result, err = Prune(ctx, env, PruneOptions{DryRun: true, GoModCacheBudget: 256 << 10})
	if err != nil || result.GoModCache == nil || !result.GoModCache.Cleaned || result.GoModCache.Freed != result.GoModCache.Bytes {
		t.Fatalf("dry run: %+v, %v", result.GoModCache, err)
	}
	if _, err := Prune(ctx, env, PruneOptions{GoModCacheBudget: 256 << 10}); err != nil {
		t.Fatal(err)
	}
	if ran[len(ran)-1] != "clean -modcache" {
		t.Fatalf("over the budget, ran %q", ran)
	}
}

// TestPruneDockerVolumes: Docker missing or not answering is said and is no error; a dry run
// counts the anonymous volumes only, and prune runs docker volume prune -f.
func TestPruneDockerVolumes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	env := f.env(f.primary)
	result, err := Prune(ctx, env, PruneOptions{DockerVolumes: true})
	if err != nil || result.Docker == nil || result.Docker.Skipped != "docker is not on PATH" {
		t.Fatalf("absent: %+v, %v", result.Docker, err)
	}

	var ran []string
	info := "info --format {{.ServerVersion}}"
	env.Docker = fakeCommand(&ran, nil, map[string]error{info: errors.New("Cannot connect to the Docker daemon")})
	result, err = Prune(ctx, env, PruneOptions{DockerVolumes: true})
	if err != nil || result.Docker == nil || !strings.Contains(result.Docker.Skipped, "Cannot connect") {
		t.Fatalf("not answering: %+v, %v", result.Docker, err)
	}

	a, b := strings.Repeat("a", 64), strings.Repeat("0b", 32)
	ran = nil
	env.Docker = fakeCommand(&ran, map[string]string{
		info:                          "29.0.0",
		"volume ls -qf dangling=true": a + "\n" + b + "\nforge-postgres\n" + strings.Repeat("c", 63),
		"volume prune -f --filter label=com.docker.volume.anonymous": "Deleted Volumes:\n" + a + "\n" + b + "\n\nTotal reclaimed space: 1.5GB",
	}, nil)
	result, err = Prune(ctx, env, PruneOptions{DryRun: true, DockerVolumes: true})
	if err != nil || result.Docker == nil || result.Docker.Volumes != 2 || result.Docker.Skipped != "" {
		t.Fatalf("dry run: %+v, %v", result.Docker, err)
	}
	for _, line := range ran {
		if strings.Contains(line, "prune") {
			t.Fatalf("a dry run ran docker %s", line)
		}
	}
	result, err = Prune(ctx, env, PruneOptions{DockerVolumes: true})
	if err != nil || result.Docker == nil || result.Docker.Volumes != 2 || result.Docker.Reclaimed != "1.5GB" || ran[len(ran)-1] != "volume prune -f --filter label=com.docker.volume.anonymous" {
		t.Fatalf("prune: %+v, %v, ran %q", result.Docker, err, ran)
	}
	if got := result.Summary(); got != "removed 2 Docker volumes, 1.5GB" {
		t.Fatalf("summary %q", got)
	}
	if result, err := Prune(ctx, env, PruneOptions{}); err != nil || result.Docker != nil || result.Summary() != "" {
		t.Fatalf("not asked: %+v, %v", result.Docker, err)
	}
}
