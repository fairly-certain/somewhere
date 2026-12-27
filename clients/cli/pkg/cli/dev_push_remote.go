package cli

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const (
	devPushCleanedSentinel = "SW_DEV_PUSH_CLEANED=1"
	devPushCleanupTimeout  = 15 * time.Second
)

var validRemoteTmpPattern = regexp.MustCompile(`^/tmp/sw-dev-push\.[A-Za-z0-9]+$`)

func createRemoteTempDir(ctx context.Context, r runner.Runner, target string) (string, error) {
	res, err := r.Run(ctx, runner.Command{
		Name: "ssh",
		Args: []string{"-o", "BatchMode=yes", "--", target, "mktemp -d /tmp/sw-dev-push.XXXXXX"},
	})
	if err != nil {
		return "", formatSubprocessError("SW_DEV_PUSH_TEMP_FAILED", "cannot create remote temporary directory on "+target, res, err)
	}
	remoteTmp := strings.TrimSpace(string(res.Stdout))
	if !validRemoteTmpPattern.MatchString(remoteTmp) {
		return "", clierror.New("SW_DEV_PUSH_TEMP_FAILED", fmt.Sprintf("remote mktemp returned unexpected temporary directory %q", remoteTmp))
	}
	return remoteTmp, nil
}

func cleanupRemoteTempDir(parent context.Context, r runner.Runner, target, remoteTmp string) error {
	if !validRemoteTmpPattern.MatchString(remoteTmp) {
		return clierror.New("SW_DEV_PUSH_CLEANUP_FAILED", fmt.Sprintf("refusing to remove unexpected remote temporary directory %q", remoteTmp))
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), devPushCleanupTimeout)
	defer cancel()
	cleanupCmd := "rm -rf -- " + shellQuote(remoteTmp)
	res, err := r.Run(ctx, runner.Command{
		Name: "ssh",
		Args: []string{"-o", "BatchMode=yes", "--", target, cleanupCmd},
	})
	if err != nil {
		return formatSubprocessError("SW_DEV_PUSH_CLEANUP_FAILED", fmt.Sprintf("failed to remove remote temporary directory %s on %s", remoteTmp, target), res, err)
	}
	return nil
}

func hasRemoteCleanupSentinel(stdout []byte) bool {
	for line := range strings.SplitSeq(string(stdout), "\n") {
		if strings.TrimSpace(line) == devPushCleanedSentinel {
			return true
		}
	}
	return false
}

func devPushPlannedCommands(target, fullSHA string, components []string, dirty, waitForDrain bool) []string {
	archiveCmd := "git archive --format=tar " + fullSHA
	if dirty {
		archiveCmd = "git ls-files -z --cached --others --exclude-standard | tar -cf - --null -T -"
	}
	updateCmd := `sw update --from "$tmp/stage" --expect-manifest-digest "<sha256:...>"`
	if waitForDrain {
		updateCmd += " --wait-for-drain"
	}
	updateCmd += " --apply-daemon"
	return []string{
		archiveCmd,
		fmt.Sprintf(`ssh -o BatchMode=yes -- %s 'mktemp -d /tmp/sw-dev-push.XXXXXX'`, target),
		fmt.Sprintf(`ssh -o BatchMode=yes -- %s 'tar -xf - -C "$tmp/src"; build(%s) -> "$tmp/stage"'`, target, strings.Join(components, ",")),
		"sign canonical release-manifest.json locally with namespace sw-dev-release",
		fmt.Sprintf(`ssh -o BatchMode=yes -- %s 'trap cleanup EXIT; cat > "$tmp/stage/release-manifest.sig"; %s'`, target, updateCmd),
	}
}

func buildRemoteStageScript(remoteTmp string, components []string, version, commit, buildDate string, dirty bool) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString(devPushRemotePath + "\n")
	fmt.Fprintf(&b, "tmp=%s\n", shellQuote(remoteTmp))
	b.WriteString("mkdir -p \"$tmp/src\" \"$tmp/stage\"\n")
	b.WriteString("tar -xf - -C \"$tmp/src\"\n")
	b.WriteString("os=\"$(uname -s | tr '[:upper:]' '[:lower:]')\"\n")
	b.WriteString("arch=\"$(uname -m)\"\n")
	b.WriteString("case \"$arch\" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) echo \"unsupported arch: $arch\" >&2; exit 2 ;; esac\n")
	b.WriteString("plat=\"${os}-${arch}\"\n")
	b.WriteString("mkdir -p \"$tmp/stage/$plat\"\n")

	wantCore := slices.Contains(components, "core")
	wantBundles := slices.Contains(components, "bundles")
	verQ := shellQuote(version)
	commitQ := shellQuote(commit)
	dateQ := shellQuote(buildDate)

	if wantCore {
		fmt.Fprintf(&b, `>&2 env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR bash -lc '
set -euo pipefail
cd "$1"
plat="$2"
ver="$3"
commit="$4"
build_date="$5"
stage="$6"
ldflags="-X github.com/fairly-certain/somewhere/clients/cli/pkg/version.Version=${ver} -X github.com/fairly-certain/somewhere/clients/cli/pkg/version.Commit=${commit} -X github.com/fairly-certain/somewhere/clients/cli/pkg/version.BuildDate=${build_date}"
go -C clients/cli build -trimpath -ldflags "$ldflags" -o "${stage}/${plat}/somewhere" ./cmd/somewhere
go -C clients/cli build -trimpath -ldflags "$ldflags" -o "${stage}/${plat}/sw" ./cmd/sw
go -C runtime build -trimpath -ldflags "$ldflags" -o "${stage}/${plat}/sw-netd" ./cmd/sw-netd
go -C runtime build -trimpath -ldflags "$ldflags" -o "${stage}/${plat}/sw-vpnd" ./cmd/sw-vpnd
go -C runtime build -trimpath -ldflags "$ldflags" -o "${stage}/${plat}/sw-machined" ./cmd/sw-machined
SOMEWHERE_VERSION="$ver" SOMEWHERE_COMMIT="$commit" SOMEWHERE_BUILD_DATE="$build_date" \
  cargo build -p swd -p sw-broker -p sw-conform --locked --profile gates --bin swd --bin sw-broker --bin sw-conform
install -m 0755 target/gates/swd "${stage}/${plat}/swd"
install -m 0755 target/gates/sw-broker "${stage}/${plat}/sw-broker"
install -m 0755 target/gates/sw-conform "${stage}/${plat}/sw-conform"
if [ "${plat%%-*}" = "linux" ] && [ -d guest/sw-guestd ]; then
  case "${plat#*-}" in
    arm64) guestd_target="aarch64-unknown-linux-musl" ;;
    amd64) guestd_target="x86_64-unknown-linux-musl" ;;
    *) echo "unsupported linux arch for sw-guestd: ${plat}" >&2; exit 2 ;;
  esac
  if ! command -v rustup >/dev/null 2>&1 || rustup target list --installed | grep -qx "$guestd_target"; then
    SOMEWHERE_VERSION="$ver" SOMEWHERE_COMMIT="$commit" SOMEWHERE_BUILD_DATE="$build_date" \
      cargo build -p sw-guestd --locked --profile gates --target "$guestd_target" --bin sw-guestd
    install -m 0755 "target/${guestd_target}/gates/sw-guestd" "${stage}/${plat}/sw-guestd"
  else
    echo "note: rustup target ${guestd_target} is not installed; skipping sw-guestd" >&2
  fi
fi
' _ "$tmp/src" "$plat" %s %s %s "$tmp/stage"`+"\n", verQ, commitQ, dateQ)
	}
	if wantBundles {
		fmt.Fprintf(&b, `>&2 env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR bash -lc '
set -euo pipefail
cd "$1"
plat="$2"
ver="$3"
commit="$4"
build_date="$5"
stage="$6"
if [ "${plat%%-*}" = "linux" ]; then
  if [ ! -d providers/compute/docker ]; then
    echo "missing providers/compute/docker for bundles component" >&2
    exit 2
  fi
  SOMEWHERE_VERSION="$ver" SOMEWHERE_COMMIT="$commit" SOMEWHERE_BUILD_DATE="$build_date" \
    cargo build -p sw-provider-docker --locked --profile gates --bin sw-kind-docker
  install -m 0755 target/gates/sw-kind-docker "${stage}/${plat}/sw-kind-docker"
fi
' _ "$tmp/src" "$plat" %s %s %s "$tmp/stage"`+"\n", verQ, commitQ, dateQ)
	}

	dirtyFlag := ""
	if dirty {
		dirtyFlag = " --dirty"
	}
	fmt.Fprintf(&b, ">&2 \"$tmp/stage/$plat/somewhere\" internal write-release-manifest --dir \"$tmp/stage\" --layout dist --version %s --channel local --commit %s --build-date %s%s --out \"$tmp/stage/release-manifest.json\"\n", verQ, commitQ, dateQ, dirtyFlag)
	b.WriteString("cat \"$tmp/stage/release-manifest.json\"\n")
	return b.String()
}

func buildRemoteApplyScript(remoteTmp, digest string, waitForDrain bool) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString(devPushRemotePath + "\n")
	fmt.Fprintf(&b, "tmp=%s\n", shellQuote(remoteTmp))
	fmt.Fprintf(&b, "cleanup() { rm -rf -- \"$tmp\" && printf '%%s\\n' %s; }\n", shellQuote(devPushCleanedSentinel))
	b.WriteString("trap 'rc=$?; cleanup || true; exit \"$rc\"' EXIT\n")
	b.WriteString("cat > \"$tmp/stage/release-manifest.sig\"\n")
	b.WriteString("sw update --from \"$tmp/stage\" --expect-manifest-digest ")
	b.WriteString(shellQuote(digest))
	if waitForDrain {
		b.WriteString(" --wait-for-drain")
	}
	b.WriteString(" --apply-daemon\n")
	return b.String()
}

func formatDevPushApplyError(target, fingerprint string, res runner.Result, err error) error {
	combined := strings.TrimSpace(string(res.Stderr) + "\n" + string(res.Stdout))
	base := formatSubprocessError("SW_DEV_PUSH_APPLY_FAILED", "remote sw update failed on "+target, res, err)
	if strings.Contains(combined, "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED") || strings.Contains(combined, "SW_UPDATE_SIGNER_UNKNOWN") {
		code := "SW_UPDATE_SIGNER_UNKNOWN"
		if strings.Contains(combined, "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED") {
			code = "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED"
		}
		hint := fmt.Sprintf("Add this to the peer's ~/.config/somewhere/config.toml:\n[updates]\nallow_dev_signers = [%q]", fingerprint)
		return clierror.New(code, fmt.Sprintf("peer %s does not trust dev signer %s", target, fingerprint)).
			WithHint(hint).
			WithCause(base)
	}
	return base
}
