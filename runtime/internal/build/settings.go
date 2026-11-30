package build

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// Settings are the JVM and Node limits every build system on a machine gets,
// derived from one ceiling so they cannot drift apart.
type Settings struct {
	MachineMiB int
	CeilingMiB int
}

// SettingsFor derives the build settings of a machine.
func SettingsFor(machineMiB, headroomMiB int) Settings {
	return Settings{MachineMiB: machineMiB, CeilingMiB: Ceiling(machineMiB, headroomMiB)}
}

// HeapMiB is the heap one build JVM (Gradle daemon, Maven, forked compiler)
// gets: half the ceiling, between 1 GiB and 3 GiB.
func (s Settings) HeapMiB() int {
	if s.CeilingMiB <= 0 {
		return 1536
	}
	return min(max(s.CeilingMiB/2, 1024), 3072)
}

// Workers is how many Gradle workers run at once: one below 8 GiB.
func (s Settings) Workers() int {
	if s.MachineMiB >= 8192 {
		return 2
	}
	return 1
}

// NodeOldSpaceMiB is Node's old-space limit for installs and type checks.
func (s Settings) NodeOldSpaceMiB() int {
	if s.CeilingMiB <= 0 {
		return 2048
	}
	return min(max(s.CeilingMiB/2, 1024), 4096)
}

// MavenOpts is the MAVEN_OPTS value.
func (s Settings) MavenOpts() string { return fmt.Sprintf("-Xmx%dm", s.HeapMiB()) }

// NodeOptions is the NODE_OPTIONS value.
func (s Settings) NodeOptions() string {
	return "--max-old-space-size=" + strconv.Itoa(s.NodeOldSpaceMiB())
}

// GradleProperties is the block Forge writes into ~/.gradle/gradle.properties.
// The user home file wins over a project's gradle.properties, so a branch
// cannot raise the heap past the machine.
func (s Settings) GradleProperties() string {
	heap := s.HeapMiB()
	return strings.Join([]string{
		"org.gradle.daemon=false",
		fmt.Sprintf("org.gradle.jvmargs=-Xmx%dm -XX:MaxMetaspaceSize=512m -XX:+HeapDumpOnOutOfMemoryError", heap),
		fmt.Sprintf("org.gradle.workers.max=%d", s.Workers()),
		fmt.Sprintf("kotlin.daemon.jvmargs=-Xmx%dm", heap),
		"org.gradle.internal.http.connectionTimeout=60000",
		"org.gradle.internal.http.socketTimeout=120000",
	}, "\n") + "\n"
}

const (
	gradleBlockBegin = "# >>> forge build settings (written by forge; edit the host configuration instead) >>>"
	gradleBlockEnd   = "# <<< forge build settings <<<"
)

// WriteGradleProperties installs the block into home/.gradle/gradle.properties,
// replacing an earlier block and keeping every other line the user wrote.
func WriteGradleProperties(home string, settings Settings) (string, error) {
	path := filepath.Join(home, ".gradle", "gradle.properties")
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return path, err
	}
	kept := stripBlock(string(existing))
	content := kept
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += gradleBlockBegin + "\n" + settings.GradleProperties() + gradleBlockEnd + "\n"
	if string(existing) == content {
		return path, nil
	}
	return path, atomicfile.Write(path, []byte(content), 0o600, 0o755)
}

func stripBlock(content string) string {
	start := strings.Index(content, gradleBlockBegin)
	if start < 0 {
		return content
	}
	end := strings.Index(content[start:], gradleBlockEnd)
	if end < 0 {
		return content[:start]
	}
	rest := content[start+end+len(gradleBlockEnd):]
	return strings.TrimLeft(content[:start]+strings.TrimPrefix(rest, "\n"), "")
}
