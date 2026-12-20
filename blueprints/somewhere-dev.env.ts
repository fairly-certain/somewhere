#!/usr/bin/env bun
/**
 * Provider-agnostic Forge self-development environment blueprint (`forge-dev.env.ts`).
 *
 * Provisions an isolated sandbox with the exact pinned toolchains required to build,
 * lint, and test Forge itself (Rust + musl, cargo-nextest, cargo-deny, mr-boxington (`mbx`), Go,
 * golangci-lint, Bun, ast-grep, typos) so compiles, checks, and tests can be offloaded
 * to any local or remote provider (`firecracker`, `apple`, `docker`, `boat`, `exe`,
 * `daytona`, `e2b`, `modal`, `vercel`, `gcp`).
 *
 * Usage:
 *   SOMEWHERE_PROVIDER=boat forge env diff blueprints/somewhere-dev.env.ts
 *   SOMEWHERE_PROVIDER=boat SOMEWHERE_MACHINE=forge-dev-1 forge env up blueprints/somewhere-dev.env.ts
 *   SOMEWHERE_PROVIDER=exe  SOMEWHERE_MACHINE=forge-dev-1 forge env up blueprints/somewhere-dev.env.ts
 */
import { Somewhere, Stack, type Blueprint } from "../sdk/ts/alchemy/src/index.ts";

export type MbxRemoteMode = "read-write" | "read-only";

export interface MbxRemoteOptions {
  url?: string;
  namespace?: string;
  mode?: MbxRemoteMode;
  trustWrites?: boolean;
  s3Endpoint?: string;
  s3Region?: string;
}

export interface ForgeDevOptions {
  machineName?: string;
  provider?: string;
  memoryMiB?: number;
  arch?: string;
  repoDir?: string;
  stateDir?: string;
  mbxRemote?: MbxRemoteOptions;
}

const FORBIDDEN_MBX_REMOTE_SECRET_KEYS = [
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "MBX_REMOTE_TOKEN",
  "accessKeyId",
  "secretAccessKey",
  "sessionToken",
  "token",
] as const;

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function validateProfileValue(name: string, value: string): string {
  if (/[\0\r\n]/.test(value)) {
    throw new Error(`${name} must not contain newlines or NUL bytes`);
  }
  return value;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function parseValidatedMbxUrl(name: string, value: string, allowS3: boolean): URL {
  validateProfileValue(name, value);
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${name} must be a valid URL`);
  }
  const allowed = allowS3 ? ["s3:", "https:", "http:"] : ["https:", "http:"];
  if (!allowed.includes(parsed.protocol)) {
    throw new Error(
      `${name} scheme must be one of ${allowed.join(", ")} (got ${JSON.stringify(parsed.protocol)})`,
    );
  }
  if (!parsed.hostname) {
    throw new Error(`${name} must include a host`);
  }
  if (parsed.protocol === "http:" && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`${name} allows http:// only for loopback hosts (localhost, 127.0.0.1, [::1])`);
  }
  const schemeSep = value.indexOf("://");
  const authority = schemeSep >= 0 ? value.slice(schemeSep + 3).split(/[/?#]/, 1)[0] : "";
  if (parsed.username !== "" || parsed.password !== "" || authority.includes("@")) {
    throw new Error(`${name} must not include embedded credentials (userinfo)`);
  }
  if (parsed.search !== "" || value.includes("?")) {
    throw new Error(`${name} must not include a query string`);
  }
  if (parsed.hash !== "" || value.includes("#")) {
    throw new Error(`${name} must not include a fragment`);
  }
  return parsed;
}

export function buildMbxRemoteProfileLines(mbxRemote?: MbxRemoteOptions): string[] {
  if (!mbxRemote) {
    return [];
  }
  const rawRecord = mbxRemote as Record<string, unknown>;
  for (const key of FORBIDDEN_MBX_REMOTE_SECRET_KEYS) {
    if (key in rawRecord && rawRecord[key] !== undefined) {
      throw new Error(
        `mbxRemote must not include secret field "${key}"; place credentials in ~/.config/mbx/remote.env (0600)`,
      );
    }
  }
  if (!mbxRemote.url) {
    return [];
  }
  const url = validateProfileValue("mbxRemote.url", mbxRemote.url);
  if (url.trim() === "") {
    return [];
  }
  parseValidatedMbxUrl("mbxRemote.url", url, true);
  const namespace = validateProfileValue(
    "mbxRemote.namespace",
    mbxRemote.namespace && mbxRemote.namespace !== ""
      ? mbxRemote.namespace
      : "fairly-certain/somewhere",
  );
  const rawMode = mbxRemote.mode ?? "read-only";
  validateProfileValue("mbxRemote.mode", rawMode);
  if (rawMode !== "read-write" && rawMode !== "read-only") {
    throw new Error(
      `mbxRemote.mode must be "read-write" or "read-only" (got ${JSON.stringify(rawMode)})`,
    );
  }
  const trustWrites = mbxRemote.trustWrites === true;
  if (trustWrites && rawMode === "read-only") {
    throw new Error('mbxRemote.trustWrites requires mbxRemote.mode to be "read-write"');
  }
  const lines = [
    `export MBX_REMOTE_URL=${shellSingleQuote(url)}`,
    `export MBX_REMOTE_NAMESPACE=${shellSingleQuote(namespace)}`,
    `export MBX_REMOTE_MODE=${shellSingleQuote(rawMode)}`,
  ];
  if (trustWrites && rawMode === "read-write") {
    lines.push("export MBX_REMOTE_TRUST_WRITES='true'");
  } else {
    lines.push("unset MBX_REMOTE_TRUST_WRITES");
  }
  const s3Endpoint =
    mbxRemote.s3Endpoint !== undefined && mbxRemote.s3Endpoint !== ""
      ? validateProfileValue("mbxRemote.s3Endpoint", mbxRemote.s3Endpoint)
      : undefined;
  let isR2Endpoint = false;
  if (s3Endpoint) {
    const parsedEndpoint = parseValidatedMbxUrl("mbxRemote.s3Endpoint", s3Endpoint, false);
    isR2Endpoint = parsedEndpoint.hostname.toLowerCase().endsWith(".r2.cloudflarestorage.com");
    lines.push(`export MBX_REMOTE_S3_ENDPOINT=${shellSingleQuote(s3Endpoint)}`);
  } else {
    lines.push("unset MBX_REMOTE_S3_ENDPOINT");
  }
  const s3RegionRaw =
    mbxRemote.s3Region !== undefined && mbxRemote.s3Region !== ""
      ? mbxRemote.s3Region
      : isR2Endpoint
        ? "auto"
        : undefined;
  if (s3RegionRaw) {
    lines.push(
      `export MBX_REMOTE_S3_REGION=${shellSingleQuote(validateProfileValue("mbxRemote.s3Region", s3RegionRaw))}`,
    );
  } else {
    lines.push("unset MBX_REMOTE_S3_REGION");
  }
  return lines;
}

export const SOMEWHERE_DEV_TOOLCHAINS = {
  rust: "1.100.0",
  rustMuslTarget: "x86_64-unknown-linux-musl",
  nextest: "0.9.152",
  cargoDeny: "0.20.2",
  mbx: "2.4.0",
  mbxSha256: {
    x86_64: "882ca1c8a2ffe9000ce98048bd4f38b08299a14b84130fb02b972e1b9abae1f5",
    aarch64: "4bbe93b9b5692f461a262c4559d3b3a7458593b125e8f15521793983bb4849f6",
  },
  go: "1.26.11",
  golangciLint: "v2.13.2",
  astGrep: "0.51.1",
  typos: "1.38.1",
} as const;

export function createForgeDevBlueprint(opts?: ForgeDevOptions): Blueprint<{
  machine: string;
  provider: string;
  repoDir: string;
  profilePath: string;
  toolchains: typeof SOMEWHERE_DEV_TOOLCHAINS;
}> {
  const machineName = opts?.machineName ?? process.env.SOMEWHERE_MACHINE ?? "forge-dev";
  const provider = opts?.provider ?? process.env.SOMEWHERE_PROVIDER ?? "auto";
  const memoryMiB = opts?.memoryMiB ?? Number(process.env.SOMEWHERE_MEMORY_MIB ?? "8192");
  const arch = opts?.arch ?? process.env.SOMEWHERE_ARCH ?? "amd64";
  const repoDir = opts?.repoDir ?? process.env.SOMEWHERE_REPO_DIR ?? "/workspace/somewhere";

  return Stack(
    `forge-dev-${machineName}`,
    { state: Somewhere.state({ rootDir: opts?.stateDir }) },
    async () => {
      const vm = await Somewhere.Machine("dev", {
        name: machineName,
        provider,
        memoryMiB,
        arch,
        offline: true,
        noCredentials: true,
        noAgentCredentials: true,
      });

      const mbxRemoteLines = buildMbxRemoteProfileLines(opts?.mbxRemote);

      const profile = await Somewhere.File("shell-profile", {
        machine: vm,
        path: "/etc/profile.d/forge-dev.sh",
        mode: "0644",
        content: [
          "# Managed by @somewhere/alchemy (forge-dev.env.ts)",
          `export SOMEWHERE_ENV_STACK="forge-dev-${machineName}"`,
          `export SOMEWHERE_REPO_DIR="${repoDir}"`,
          'export RUSTUP_HOME="$HOME/.rustup"',
          'export CARGO_HOME="$HOME/.cargo"',
          'export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin:$HOME/.cargo/bin:/usr/local/go/bin:$HOME/go/bin:$HOME/.bun/bin:$HOME/.local/bin:$PATH"',
          'export CARGO_TERM_COLOR="always"',
          'export AWS_EC2_METADATA_DISABLED="true"',
          "export GIT_CONFIG_COUNT=1",
          'export GIT_CONFIG_KEY_0="safe.directory"',
          `export GIT_CONFIG_VALUE_0="${repoDir}"`,
          ...mbxRemoteLines,
          '_mbx_remote_env="${XDG_CONFIG_HOME:-$HOME/.config}/mbx/remote.env"',
          'if [ -f "$_mbx_remote_env" ] && [ -O "$_mbx_remote_env" ]; then',
          '  case "$-" in',
          '    *x*) set +x; . "$_mbx_remote_env"; set -x ;;',
          '    *) . "$_mbx_remote_env" ;;',
          "  esac",
          "fi",
          "unset _mbx_remote_env",
          "",
        ].join("\n"),
      });

      await Somewhere.Exec("workspace-dir", {
        machine: vm,
        check: ["test", "-d", repoDir],
        run: [
          "sh",
          "-c",
          `mkdir -p "${repoDir}" 2>/dev/null || (sudo mkdir -p "${repoDir}" && sudo chown "$(id -un):$(id -gn)" "${repoDir}")`,
        ],
      });

      await Somewhere.Exec("system-deps", {
        machine: vm,
        check: [
          "sh",
          "-lc",
          "command -v git >/dev/null && command -v cc >/dev/null && command -v mold >/dev/null && command -v make >/dev/null && command -v pkg-config >/dev/null && command -v jq >/dev/null && command -v shellcheck >/dev/null && git config --global user.name >/dev/null 2>&1 && git config --global user.email >/dev/null 2>&1",
        ],
        run: [
          "sh",
          "-lc",
          [
            "if command -v apt-get >/dev/null 2>&1; then",
            "  SUDO=''; if [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO='sudo'; fi;",
            "  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq &&",
            "  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends",
            "    git curl ca-certificates xz-utils unzip build-essential mold pkg-config libssl-dev jq shellcheck make python3;",
            "fi;",
            "git config --global user.name >/dev/null 2>&1 || git config --global user.name forge;",
            "git config --global user.email >/dev/null 2>&1 || git config --global user.email forge@local",
          ].join(" "),
        ],
      });

      await Somewhere.Exec("rust-toolchain", {
        machine: vm,
        check: [
          "sh",
          "-lc",
          `export RUSTUP_HOME="$HOME/.rustup" CARGO_HOME="$HOME/.cargo" PATH="$HOME/.cargo/bin:$PATH"; [ -x "$HOME/.cargo/bin/rustup" ] && rustc --version 2>/dev/null | grep -q "${SOMEWHERE_DEV_TOOLCHAINS.rust}" && rustup target list --installed 2>/dev/null | grep -q "${SOMEWHERE_DEV_TOOLCHAINS.rustMuslTarget}"`,
        ],
        run: [
          "sh",
          "-lc",
          [
            'export RUSTUP_HOME="$HOME/.rustup" CARGO_HOME="$HOME/.cargo" PATH="$HOME/.cargo/bin:$PATH";',
            'if [ ! -x "$HOME/.cargo/bin/rustup" ]; then',
            "  curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none;",
            "fi;",
            `"$HOME/.cargo/bin/rustup" toolchain install "${SOMEWHERE_DEV_TOOLCHAINS.rust}" --profile minimal --component clippy --component rustfmt &&`,
            `"$HOME/.cargo/bin/rustup" default "${SOMEWHERE_DEV_TOOLCHAINS.rust}" &&`,
            `"$HOME/.cargo/bin/rustup" target add "${SOMEWHERE_DEV_TOOLCHAINS.rustMuslTarget}"`,
          ].join(" "),
        ],
      });

      await Somewhere.Exec("rust-tools", {
        machine: vm,
        check: [
          "sh",
          "-lc",
          `export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"; command -v cargo-nextest >/dev/null && command -v cargo-deny >/dev/null && command -v mbx >/dev/null && mbx --version 2>/dev/null | grep -qx "mbx ${SOMEWHERE_DEV_TOOLCHAINS.mbx}" && [ -x "\${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin/cargo" ]`,
        ],
        run: [
          "sh",
          "-lc",
          [
            'export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"; mkdir -p "$HOME/.local/bin"; ARCH="$(uname -m)";',
            `if ! command -v cargo-nextest >/dev/null 2>&1; then`,
            `  ( [ "$ARCH" = "x86_64" ] && curl -fsSL "https://get.nexte.st/${SOMEWHERE_DEV_TOOLCHAINS.nextest}/linux" | tar -xz -C "$HOME/.local/bin" ) || cargo install --locked cargo-nextest@${SOMEWHERE_DEV_TOOLCHAINS.nextest};`,
            "fi;",
            `if ! command -v cargo-deny >/dev/null 2>&1; then`,
            `  ( [ "$ARCH" = "x86_64" ] && curl -fsSL "https://github.com/EmbarkStudios/cargo-deny/releases/download/${SOMEWHERE_DEV_TOOLCHAINS.cargoDeny}/cargo-deny-${SOMEWHERE_DEV_TOOLCHAINS.cargoDeny}-x86_64-unknown-linux-musl.tar.gz" | tar -xz --strip-components=1 -C "$HOME/.local/bin" "cargo-deny-${SOMEWHERE_DEV_TOOLCHAINS.cargoDeny}-x86_64-unknown-linux-musl/cargo-deny" ) || cargo install --locked cargo-deny@${SOMEWHERE_DEV_TOOLCHAINS.cargoDeny};`,
            "fi;",
            `if ! (command -v mbx >/dev/null 2>&1 && mbx --version 2>/dev/null | grep -qx "mbx ${SOMEWHERE_DEV_TOOLCHAINS.mbx}"); then`,
            `  case "$ARCH" in`,
            `    x86_64) MBX_TARGET="x86_64-unknown-linux-musl"; MBX_SHA256="${SOMEWHERE_DEV_TOOLCHAINS.mbxSha256.x86_64}" ;;`,
            `    aarch64|arm64) MBX_TARGET="aarch64-unknown-linux-musl"; MBX_SHA256="${SOMEWHERE_DEV_TOOLCHAINS.mbxSha256.aarch64}" ;;`,
            `    *) echo "unsupported arch for mbx: $ARCH" >&2; exit 1 ;;`,
            `  esac;`,
            `  (`,
            `    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT;`,
            `    curl -fsSL "https://github.com/jdx/mr-boxington/releases/download/v${SOMEWHERE_DEV_TOOLCHAINS.mbx}/mbx-\${MBX_TARGET}.tar.gz" -o "$tmp/mbx.tar.gz" &&`,
            `    echo "\${MBX_SHA256}  $tmp/mbx.tar.gz" | sha256sum -c - &&`,
            `    tar -xzf "$tmp/mbx.tar.gz" -C "$tmp" mbx &&`,
            `    install -m 0755 "$tmp/mbx" "$HOME/.local/bin/mbx"`,
            `  ) || exit 1;`,
            "fi;",
            `MBX_BIN="$(command -v mbx)";`,
            `if [ ! -x "\${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin/cargo" ] || ! "$MBX_BIN" setup --status >/dev/null 2>&1; then`,
            `  "$MBX_BIN" setup;`,
            "fi",
          ].join(" "),
        ],
      });

      await Somewhere.Exec("go-toolchain", {
        machine: vm,
        check: [
          "sh",
          "-lc",
          `export PATH="/usr/local/go/bin:$HOME/go/bin:$PATH"; go version 2>/dev/null | grep -q "go${SOMEWHERE_DEV_TOOLCHAINS.go}" && go build crypto/sha256 >/dev/null 2>&1 && command -v golangci-lint >/dev/null`,
        ],
        run: [
          "sh",
          "-lc",
          [
            'export PATH="/usr/local/go/bin:$HOME/go/bin:$PATH";',
            "ARCH=$(uname -m); case \"$ARCH\" in x86_64) GOARCH=amd64 ;; aarch64|arm64) GOARCH=arm64 ;; *) GOARCH=amd64 ;; esac;",
            "SUDO=''; if [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO='sudo'; fi;",
            `if ! (go version 2>/dev/null | grep -q "go${SOMEWHERE_DEV_TOOLCHAINS.go}" && go build crypto/sha256 >/dev/null 2>&1); then`,
            `  curl -fsSL "https://go.dev/dl/go${SOMEWHERE_DEV_TOOLCHAINS.go}.linux-\${GOARCH}.tar.gz" -o /tmp/go.tgz &&`,
            "  $SUDO rm -rf /usr/local/go && $SUDO tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz;",
            "fi;",
            "if ! command -v golangci-lint >/dev/null 2>&1; then",
            `  curl -fsSL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh | sh -s -- -b "$HOME/go/bin" "${SOMEWHERE_DEV_TOOLCHAINS.golangciLint}";`,
            "fi",
          ].join(" "),
        ],
      });

      await Somewhere.Exec("js-and-lint-tools", {
        machine: vm,
        check: [
          "sh",
          "-lc",
          'export PATH="$HOME/.bun/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH"; command -v bun >/dev/null && command -v ast-grep >/dev/null && command -v typos >/dev/null && command -v uvx >/dev/null',
        ],
        run: [
          "sh",
          "-lc",
          [
            'export PATH="$HOME/.bun/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH"; mkdir -p "$HOME/.local/bin"; ARCH="$(uname -m)";',
            "if ! command -v bun >/dev/null 2>&1; then curl -fsSL https://bun.sh/install | bash; fi;",
            "if ! command -v ast-grep >/dev/null 2>&1; then",
            `  ( [ "$ARCH" = "x86_64" ] && curl -fsSL "https://github.com/ast-grep/ast-grep/releases/download/${SOMEWHERE_DEV_TOOLCHAINS.astGrep}/app-x86_64-unknown-linux-gnu.zip" -o /tmp/ast-grep.zip && unzip -qo /tmp/ast-grep.zip -d "$HOME/.local/bin" && rm -f /tmp/ast-grep.zip && chmod +x "$HOME/.local/bin/ast-grep" "$HOME/.local/bin/sg" ) || cargo install --locked ast-grep@${SOMEWHERE_DEV_TOOLCHAINS.astGrep};`,
            "fi;",
            "if ! command -v typos >/dev/null 2>&1; then",
            `  ( [ "$ARCH" = "x86_64" ] && curl -fsSL "https://github.com/crate-ci/typos/releases/download/v${SOMEWHERE_DEV_TOOLCHAINS.typos}/typos-v${SOMEWHERE_DEV_TOOLCHAINS.typos}-x86_64-unknown-linux-musl.tar.gz" | tar -xz -C "$HOME/.local/bin" ./typos ) || cargo install --locked typos-cli@${SOMEWHERE_DEV_TOOLCHAINS.typos};`,
            "fi;",
            "if ! command -v uvx >/dev/null 2>&1; then",
            "  curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH=1 sh;",
            "fi",
          ].join(" "),
        ],
      });

      return {
        machine: vm.qualifiedName,
        provider: vm.provider,
        repoDir,
        profilePath: profile.path,
        toolchains: SOMEWHERE_DEV_TOOLCHAINS,
      };
    },
  );
}

const blueprint = createForgeDevBlueprint();
export default blueprint;

if (import.meta.main) {
  await blueprint.runCli();
}
