package worktree

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// DefaultGoCacheBudgetGiB is the most the Go build cache may hold before prune cleans it.
const DefaultGoCacheBudgetGiB = 15

// DefaultGoModCacheBudgetGiB is the most the Go module cache may hold before prune cleans it.
const DefaultGoModCacheBudgetGiB = 15

// anonymousLabel is the label Docker, from Engine 23, gives a volume it makes without a name.
const anonymousLabel = "com.docker.volume.anonymous"

// anonymousVolume is the name Docker gives a volume it makes without one.
var anonymousVolume = regexp.MustCompile(`^[0-9a-f]{64}$`)

// GoCacheAction is the Go build cache prune measured, and what cleaning it freed.
type GoCacheAction struct {
	// Dir is the folder go env GOCACHE names, and Bytes its size before.
	Dir   string
	Bytes int64
	// Cleaned is true when the cache was over the budget and go clean -cache ran, or would
	// run; Freed is what that freed, or would free.
	Cleaned bool
	Freed   int64
}

// DockerAction is what prune did, or would do, to Docker's anonymous volumes that no container
// uses.
type DockerAction struct {
	// Volumes counts them, and Reclaimed is the space Docker says it freed.
	Volumes   int
	Reclaimed string
	// Skipped, when not "", says why prune left Docker alone: it is not installed or its daemon
	// does not answer.
	Skipped string
}

// hostCommand runs name with its arguments and answers its standard output, trimmed. It fails
// at once when name is not on PATH.
func hostCommand(name string) func(ctx context.Context, args ...string) (string, error) {
	return func(ctx context.Context, args ...string) (string, error) {
		if _, err := exec.LookPath(name); err != nil {
			return "", fmt.Errorf("%s is not on PATH: %w", name, err)
		}
		res, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: name, Args: args})
		if err != nil {
			return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(res.Stderr)))
		}
		return strings.TrimSpace(string(res.Stdout)), nil
	}
}

// boundGoCache measures the Go build cache and, when it holds more than budget bytes, runs go
// clean -cache. With dryRun it cleans nothing. It answers nil when Env has no Go.
func boundGoCache(ctx context.Context, env Env, budget int64, dryRun bool) (*GoCacheAction, error) {
	return boundGoDir(ctx, env, "GOCACHE", "-cache", budget, dryRun)
}

// boundGoModCache measures the Go module cache and, when it holds more than budget bytes, runs
// go clean -modcache. With dryRun it cleans nothing. It answers nil when Env has no Go.
func boundGoModCache(ctx context.Context, env Env, budget int64, dryRun bool) (*GoCacheAction, error) {
	return boundGoDir(ctx, env, "GOMODCACHE", "-modcache", budget, dryRun)
}

func boundGoDir(ctx context.Context, env Env, envVar, cleanFlag string, budget int64, dryRun bool) (*GoCacheAction, error) {
	if env.Go == nil {
		return nil, nil
	}
	dir, err := env.Go(ctx, "env", envVar)
	if err != nil {
		return nil, err
	}
	if dir == "" || dir == "off" {
		return nil, nil
	}
	action := &GoCacheAction{Dir: dir, Bytes: diskUsage(dir, nil)}
	if action.Bytes <= budget {
		return action, nil
	}
	action.Cleaned, action.Freed = true, action.Bytes
	if dryRun {
		return action, nil
	}
	if _, err := env.Go(ctx, "clean", cleanFlag); err != nil {
		return action, err
	}
	action.Freed = action.Bytes - diskUsage(dir, nil)
	return action, nil
}

// pruneDockerVolumes removes Docker's anonymous volumes that no container uses, with docker
// volume prune -f. The filter on the label Docker gives an anonymous volume keeps a named
// volume on an Engine before 23, whose prune took named ones too; that Engine set no such
// label, so there prune removes none. With dryRun it counts them instead. Docker missing, or a
// daemon that does not answer, is no error: the answer's Skipped says so.
func pruneDockerVolumes(ctx context.Context, env Env, dryRun bool) DockerAction {
	if env.Docker == nil {
		return DockerAction{Skipped: "docker is not on PATH"}
	}
	probe, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := env.Docker(probe, "info", "--format", "{{.ServerVersion}}"); err != nil {
		return DockerAction{Skipped: err.Error()}
	}
	if dryRun {
		out, err := env.Docker(ctx, "volume", "ls", "-qf", "dangling=true")
		if err != nil {
			return DockerAction{Skipped: err.Error()}
		}
		return DockerAction{Volumes: countAnonymous(out)}
	}
	out, err := env.Docker(ctx, "volume", "prune", "-f", "--filter", "label="+anonymousLabel)
	if err != nil {
		return DockerAction{Skipped: err.Error()}
	}
	action := DockerAction{Volumes: countAnonymous(out)}
	for _, line := range strings.Split(out, "\n") {
		if space, ok := strings.CutPrefix(strings.TrimSpace(line), "Total reclaimed space:"); ok {
			action.Reclaimed = strings.TrimSpace(space)
		}
	}
	return action
}

// countAnonymous counts the lines of out that are an anonymous volume's name.
func countAnonymous(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if anonymousVolume.MatchString(strings.TrimSpace(line)) {
			n++
		}
	}
	return n
}
