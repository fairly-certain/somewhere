package build

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// unmanagedSummary names build processes that are not inside a Forge build
// scope: a developer's own gradlew, mvn, pnpm or node build in a tmux pane.
// They are counted and reported, never touched; Forge controls only what it
// launched, but they still consume the machine the build is about to use.
func unmanagedSummary(ctx context.Context, commands runner.Runner) string {
	if commands == nil {
		return ""
	}
	output, err := commands.Run(ctx, runner.Command{Name: "ps", Args: []string{"-eo", "pid,rss,args", "--no-headers", "--sort=-rss"}})
	if err != nil {
		return ""
	}
	var parts []string
	for line := range strings.SplitSeq(string(output.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		args := strings.Join(fields[2:], " ")
		if !looksLikeBuild(args) {
			continue
		}
		pid, _ := strconv.Atoi(fields[0])
		if pid <= 0 || pid == os.Getpid() || inForgeScope(pid) {
			continue
		}
		rssKiB, _ := strconv.Atoi(fields[1])
		parts = append(parts, fmt.Sprintf("%s (pid %d, %d MiB)", buildLabel(args), pid, rssKiB/1024))
		if len(parts) == 4 {
			break
		}
	}
	return strings.Join(parts, ", ")
}

func looksLikeBuild(args string) bool {
	for _, marker := range []string{"gradlew", "GradleDaemon", "GradleWrapperMain", "org.gradle.launcher", "/mvn ", "maven", "pnpm install", "pnpm i ", "yarn install", "vite build", "tsc "} {
		if strings.Contains(args, marker) {
			return true
		}
	}
	return false
}

func buildLabel(args string) string {
	switch {
	case strings.Contains(args, "radle"):
		return "gradle"
	case strings.Contains(args, "maven") || strings.Contains(args, "mvn"):
		return "maven"
	case strings.Contains(args, "pnpm") || strings.Contains(args, "yarn"):
		return "package install"
	default:
		return "node build"
	}
}

func inForgeScope(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	return err == nil && strings.Contains(string(data), "forge-build-")
}
