"""Check the tracked Stage 8 release surfaces without reading Git history or host config."""

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


# Only captures and shared samples have prescribed example identities. Other source
# may legitimately document authorship, render user input or exercise another wire version.
LOCALAPI = "daemon/federation/testdata/localapi/"
CAPTURES = (
    LOCALAPI,
    "tools/internal/drill/testdata/",
    "tools/internal/eval/testdata/baseline/",
    "tools/cmd/sw-scorecard/testdata/",
    "tools/testdata/scorecard/",
    "contract/samples/",
    "contract/compat/",
    "docs/proposals/forge/core-platform/fixtures/",
    "testing/scenario/testdata/stores/epoch-0/",
)
TRUST_ROOTS = "clients/cli/pkg/updater/official_trust_roots.json"
INSTALLER = "tools/scripts/install-somewhere.sh"
# Fingerprint of the dedicated Epoch-0 OpenSSH Ed25519 release key.
EPOCH_0_FINGERPRINT = "SHA256:LXBA1DsGnAa2woGHlYWwaFYlcQ+Tzu2r8aBE4DNu97k"
SANDBOX_EXAMPLES = set()

# Accept the example range used by older peer wire samples, including .10 and .11.
CAPTURE_RULES = (
    # Each match selects a value, then checks its complete form.
    ("tailnet", rb"\b([\w-]+\.ts\.net)\b", rb"example\.ts\.net"),
    ("tailnet IP", rb"\b(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)\b", rb"100\.64\.0\.\d+"),
    ("home directory", rb"/(?:Users|home)/([-\w.]+)", rb"dev|someone"),
    ("email domain", rb"[\w.+-]+@(([\w-]+\.)+[a-z]{2,})\b", rb"([\w-]+\.)*example\.(com|net|org)|[\w.-]+\.test"),
    ("Mac fixture principal", rb"\b([\w-]+)@(?:host-)?mac\b", rb"example|dev|lead"),
    ("Tailscale key", rb"\b(?:nodekey|discokey|mkey):([0-9a-f]+)", rb"0{63}[0-9a-f]"),
)
LOCALAPI_RULES = (
    ("localapi IPv4", rb"\b(100\.\d+\.\d+\.\d+)\b", rb"100\.64\.0\.[1-5]"),
    ("profile display name", rb'"DisplayName"\s*:\s*"([^"]*)"', rb"A Person"),
    ("hostname", rb'"hostname"\s*:\s*"([^"]*)"', rb"host-(mac|linux)|forge-gateway"),
    ("Tailscale IPv6", rb"\b(fd7a:115c:a1e0:[a-f0-9:]+)", rb"fd7a:115c:a1e0::1000:[1-5]"),
    ("Tailscale ID", rb'"(?:id|stableid)"\s*:\s*"([^"]*)"', rb"(nLinuxHost01|nMacosHost02|nGatewayNode03|TExampleNet0)CNTRL"),
    ("node or user number", rb'"(?:id|nodeid|userid|user)"\s*:\s*(\d+)', rb"[12]0{14}[1-5]"),
)
ARCHIVED = re.compile(
    r"^testing/scenario/testdata/stores/(?:m6|rule-2026-11-10)/"
    r"|(?:^|/)testdata/(?:gitlab|jenkins)/.*\.log$"
)


ALLOWED_RELEASE_KEY_ALGORITHMS = (
    "ssh-ed25519",
    "ml-dsa-65",
    "ml-dsa-87",
    "ssh-ed25519+ml-dsa-65",
)


def check_release_key(signer, expected_algorithm=None, key_id=None):
    fields = signer.split()
    if not fields or fields[0] != "release@fairlycertain.dev":
        return "expected the public release signer"
    if len(fields) != 4 or fields[1] != 'namespaces="sw-release"':
        return "expected a release signer restricted to the sw-release namespace"
    alg = fields[2]
    if alg not in ALLOWED_RELEASE_KEY_ALGORITHMS:
        return f"unsupported release signing key algorithm {alg!r}"
    if expected_algorithm and expected_algorithm != alg:
        return f"declared algorithm {expected_algorithm!r} does not match key type {alg!r}"
    try:
        key = base64.b64decode(fields[3], validate=True)
    except (ValueError, binascii.Error):
        return f"invalid base64 public key for {alg}"
    if alg == "ssh-ed25519":
        if len(key) != 51 or not key.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
            return "invalid Ed25519 public key"
        if key_id in (None, "somewhere-epoch-0-2026"):
            fingerprint = base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")
            if f"SHA256:{fingerprint}" != EPOCH_0_FINGERPRINT:
                return "unexpected Epoch-0 release signing key"
    elif len(key) < 32:
        return f"truncated public key material for {alg}"
    return None


def main():
    # git grep ignores binary files and symlinks. Print only paths, even on failure.
    global_scan = subprocess.run(
        ["git", "grep", "-IilzE",
         r"tail[[:xdigit:]]{5,}\.ts\.net|box-node-[[:xdigit:]]{16}-[0-9]+\.on\.boat\.dev|claudeAgent_[[:alnum:]_]+",
         "--", "."], stdout=subprocess.PIPE,
    )
    if global_scan.returncode not in (0, 1):
        return global_scan.returncode
    errors = [f"{os.fsdecode(path)}: captured host or provider account"
              for path in global_scan.stdout.split(b"\0") if path]
    paths = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
    for raw in filter(None, paths):
        name = os.fsdecode(raw)
        if ARCHIVED.search(name):
            errors.append(f"{name}: archive-only capture")
        provider = name.startswith("providers/compute/") and "/testdata/" in name
        if not (provider or name.startswith(CAPTURES) or name in SANDBOX_EXAMPLES):
            continue
        path = Path(name)
        if not path.is_file() or path.is_symlink():
            errors.append(f"{name}: missing regular fixture")
            continue
        data = path.read_bytes()
        rules = CAPTURE_RULES
        if name in SANDBOX_EXAMPLES:
            rules = (("sandbox example", rb"\b(bx_[a-z0-9]+)\b", rb"bx_example\d+"),)
        if provider:
            # Single-digit compatibility labels and zero-padded fixture ordinals are synthetic.
            rules += (("provider ticket label", rb"\bint-(\d+)\b", rb"\d|0\d{3}"),)
        if name.startswith(LOCALAPI):
            rules += LOCALAPI_RULES
        if name.startswith(("tools/cmd/sw-scorecard/testdata/", "tools/testdata/scorecard/")):
            rules += (("scorecard host", rb'"host"\s*:\s*"([^"]*)"', rb"host-(linux|mac)"),)
        if name.startswith("providers/compute/firecracker/testdata/"):
            rules += (("boot ID", rb'"(?:host|guest)_boot_id"\s*:\s*"([^"]+)"', rb"00000000-0000-0000-0000-00000000[0-9a-f]{4}"),)
        if name.startswith("tools/internal/eval/testdata/baseline/") and "/exports/" in name:
            # The eval harness supplies this socket owner for every scripted trace.
            rules += (("trace owner", rb"\b([\w.-]+@[a-z][\w-]*)\b", rb"dev-user@host-linux"),)
        for label, pattern, allowed in rules:
            for match in re.finditer(pattern, data, re.IGNORECASE):
                if not re.fullmatch(allowed, match[1], re.IGNORECASE):
                    line = data.count(b"\n", 0, match.start()) + 1
                    errors.append(f"{name}:{line}: non-example {label}")
                    break

    trust_doc = json.loads(Path(TRUST_ROOTS).read_bytes())
    if trust_doc.get("schema_version") != 1:
        errors.append(f"{TRUST_ROOTS}: unsupported schema_version {trust_doc.get('schema_version')!r} (expected 1)")
    if trust_doc.get("namespace") != "sw-release":
        errors.append(f"{TRUST_ROOTS}: expected namespace 'sw-release', got {trust_doc.get('namespace')!r}")
    signers = trust_doc["signers"]
    supported_algs = trust_doc.get("supported_algorithms") or []
    for sa in supported_algs:
        if sa not in ALLOWED_RELEASE_KEY_ALGORITHMS:
            errors.append(f"{TRUST_ROOTS}: unsupported entry {sa!r} in supported_algorithms")
    if not signers or any(s["principal"] != "release@fairlycertain.dev" for s in signers):
        errors.append(f"{TRUST_ROOTS}: expected the public release signer")
    for signer in signers:
        alg = signer.get("algorithm")
        fields = signer["allowed_signer"].split()
        actual_alg = fields[2] if len(fields) == 4 else None
        if supported_algs:
            if alg and alg not in supported_algs:
                errors.append(f"{TRUST_ROOTS}: signer algorithm {alg!r} not in supported_algorithms")
            if actual_alg and actual_alg not in supported_algs:
                errors.append(f"{TRUST_ROOTS}: signer key type {actual_alg!r} not in supported_algorithms")
        if problem := check_release_key(
            signer["allowed_signer"],
            expected_algorithm=alg,
            key_id=signer.get("key_id"),
        ):
            errors.append(f"{TRUST_ROOTS}: {problem}")
    installer = Path(INSTALLER).read_text()
    default = re.search(r"^DEFAULT_ALLOWED_SIGNER=(.+)$", installer, re.MULTILINE)
    fields = shlex.split(default[1]) if default else []
    problem = check_release_key(fields[0]) if len(fields) == 1 else "missing installer trust root"
    if problem:
        errors.append(f"{INSTALLER}: {problem}")
    for error in errors:
        print(error, file=sys.stderr)
    print(f"public-hygiene: {len(errors)} findings")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
