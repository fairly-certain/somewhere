#!/usr/bin/env python3
"""Deterministic CycloneDX 1.6 SBOM + CBOM generator and validator.

Zero third-party dependencies (Python 3 stdlib only, offline-safe).
Reads locked manifests (`Cargo.lock`, `go.mod`, `package.json`, OpenVPN/OpenSSL
build pins) and emits a validated CycloneDX 1.6 JSON document containing both
software components (with real package-to-package dependency edges from
`Cargo.lock`) and `cryptographic-asset` entries with `cryptoProperties`,
honest PQC readiness classification (`configured` / `supported`), evidence
locations, and component dependency links.

Opt-in carriers (`iroh`, `iroh-relay`, `noq`, `noq-proto`) and signature crates
(`ed25519-dalek`) are tracked crypto-critical packages: every locked version of
each must be linked from at least one `cryptographic-asset`, or validation fails
(zero silent drops).

Never reads private keys, tokens, `.env`, or raw VPN profile files. Source
scanning only reads `*.rs` files under known transport/identity directories and
records file paths, never file contents.

Run `generate-cbom.py --self-test` for the built-in stdlib `unittest` suite.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import sys
import uuid
from typing import Any, Iterable

FORBIDDEN_SECRET_PATTERNS = (
    "PRIVATE KEY-----",
    "tskey-client-",
    "tskey-auth-",
    "ghp_",
    "AKIA",
)

GENERATOR_VERSION = "1.2.0"

# Crypto-critical Cargo packages that must never be silently dropped: every
# locked version must be a `dependsOn` target of a `cryptographic-asset`.
TRACKED_CRYPTO_PACKAGES = ("iroh", "iroh-relay", "noq", "noq-proto", "ed25519-dalek")

# Opt-in sovereign iroh carrier sources (plan Track E.3 / F).
IROH_SOURCE_DIRS = (
    "daemon/federation-iroh/src",
    "clients/remote/src",
    "crates/plugged-in-transport-iroh/src",
)
# Transport sources that may configure QUIC early data (0-RTT).
QUIC_TRANSPORT_SOURCE_DIRS = (
    "crates/plugged-in-transport/src",
    "crates/plugged-in-transport-iroh/src",
    "daemon/federation-iroh/src",
    "clients/remote/src",
)
# Extra directories inspected for X25519MLKEM768 key-exchange evidence.
PQ_KEX_SOURCE_DIRS = (
    "daemon/federation-iroh/src",
    "clients/remote/src",
    "crates/plugged-in-transport/src",
)
# Transport / federation / identity sources inspected for ML-DSA-65 and RPK.
PQ_IDENTITY_SOURCE_DIRS = (
    "crates/plugged-in-transport/src",
    "daemon/federation/src",
    "daemon/federation-iroh/src",
    "clients/remote/src",
)
SKIP_DIR_PARTS = frozenset({"target", "node_modules", ".git", "vendor"})

MLDSA65_MARKERS = re.compile(r"ML_DSA_65|ML-DSA-65|MlDsa65")
RPK_MARKERS = re.compile(r"RawPublicKey|raw_public_key|\bRPK\b")
KEX_MARKERS = re.compile(r"X25519MLKEM768")
EARLY_DATA_DISABLED_MARKERS = re.compile(r"max_early_data_size\s*=\s*0\b|0-RTT disabled")
ED25519_DALEK_MARKERS = re.compile(r"\bed25519_dalek\b")

# rustls first exposing ML-DSA signature schemes + RPK verification with aws-lc-rs.
RUSTLS_MLDSA_MIN = (0, 23, 48)


def git_rev(root: pathlib.Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def parse_cargo_lock(
    path: pathlib.Path,
) -> tuple[list[dict[str, Any]], dict[str, list[str]], list[str]]:
    """Parse Cargo.lock into components, real package-to-package edges, and workspace roots."""
    if not path.is_file():
        return [], {}, []
    components: list[dict[str, Any]] = []
    by_name: dict[str, list[str]] = {}
    raw_deps: list[tuple[str, list[str]]] = []
    workspace_roots: list[str] = []
    seen: set[str] = set()

    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    # Split on every `[[package]]` header line (tolerates trailing whitespace and
    # a first package immediately after the lockfile header).
    blocks = re.split(r"^\[\[package\]\][ \t]*$", text, flags=re.M)
    for block in blocks[1:]:
        # Stop at any non-package table (e.g. legacy `[metadata]`).
        block = re.split(r"^\[(?!\[package\]\])[^\]]+\][ \t]*$", block, maxsplit=1, flags=re.M)[0]
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        ver_m = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if not name_m or not ver_m:
            continue
        name, ver = name_m.group(1), ver_m.group(1)
        ref = f"pkg:cargo/{name}@{ver}"

        deps_m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", block, re.M | re.S)
        dep_entries = re.findall(r'"([^"]+)"', deps_m.group(1)) if deps_m else []
        # Same name@version from two sources shares one purl: merge its edges
        # rather than dropping the second block's dependencies.
        raw_deps.append((ref, dep_entries))
        if ref in seen:
            continue
        seen.add(ref)
        by_name.setdefault(name, []).append(ref)

        is_workspace = re.search(r"^source\s*=", block, re.M) is None
        if is_workspace:
            workspace_roots.append(ref)

        components.append(
            {
                "type": "library",
                "bom-ref": ref,
                "name": name,
                "version": ver,
                "purl": ref,
                "evidence": {"occurrences": [{"location": path.name}]},
            }
        )

    edges: dict[str, list[str]] = {}
    for src_ref, entries in raw_deps:
        resolved: list[str] = list(edges.get(src_ref, []))
        for entry in entries:
            parts = entry.split()
            dep_name = parts[0]
            if len(parts) >= 2:
                cand = f"pkg:cargo/{dep_name}@{parts[1]}"
                if cand in seen:
                    resolved.append(cand)
                    continue
            matches = by_name.get(dep_name, [])
            if len(matches) == 1:
                resolved.append(matches[0])
            elif matches:
                resolved.extend(matches)
        if resolved:
            edges[src_ref] = sorted(set(resolved))

    return components, edges, workspace_roots


def parse_go_mods(root: pathlib.Path) -> tuple[list[dict[str, Any]], str | None, list[str]]:
    components: list[dict[str, Any]] = []
    direct_refs: list[str] = []
    seen: set[str] = set()
    go_version: str | None = None
    for mod_path in sorted(root.rglob("go.mod")):
        if any(part in {"target", "node_modules", ".git", "vendor"} for part in mod_path.parts):
            continue
        rel = str(mod_path.relative_to(root))
        text = mod_path.read_text(encoding="utf-8")
        gv = re.search(r"^go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.M)
        if gv:
            go_version = gv.group(1)
        for line in text.splitlines():
            m = re.match(r"^\s*([a-zA-Z0-9.\-_/~]+)\s+(v[^\s]+)(.*)$", line)
            if not m:
                continue
            mod, ver, rest = m.group(1), m.group(2), m.group(3)
            if mod in {"go", "toolchain", "module", "require", "replace", "exclude", "retract"}:
                continue
            ref = f"pkg:golang/{mod}@{ver}"
            if "// indirect" not in rest:
                direct_refs.append(ref)
            if ref in seen:
                continue
            seen.add(ref)
            components.append(
                {
                    "type": "library",
                    "bom-ref": ref,
                    "name": mod,
                    "version": ver,
                    "purl": ref,
                    "evidence": {"occurrences": [{"location": rel}]},
                }
            )
    return components, go_version, direct_refs


def parse_package_json(root: pathlib.Path) -> tuple[list[dict[str, Any]], list[str]]:
    components: list[dict[str, Any]] = []
    direct_refs: list[str] = []
    seen: set[str] = set()
    for pkg_path in sorted(root.rglob("package.json")):
        if any(part in {"node_modules", "target", ".git"} for part in pkg_path.parts):
            continue
        rel = str(pkg_path.relative_to(root))
        try:
            data = json.loads(pkg_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section) or {}
            for name, ver in sorted(deps.items()):
                ref = f"pkg:npm/{name}@{ver}"
                direct_refs.append(ref)
                if ref in seen:
                    continue
                seen.add(ref)
                components.append(
                    {
                        "type": "library",
                        "bom-ref": ref,
                        "name": name,
                        "version": str(ver),
                        "purl": ref,
                        "evidence": {"occurrences": [{"location": rel}]},
                    }
                )
    return components, direct_refs


def parse_bundled_openvpn(root: pathlib.Path) -> tuple[list[dict[str, Any]], dict[str, list[str]], list[str]]:
    components: list[dict[str, Any]] = []
    edges: dict[str, list[str]] = {}
    direct_refs: list[str] = []
    candidates = [
        root / "dist/openvpn/VERSIONS",
        root / "tools/scripts/build-openvpn.sh",
        root / "scripts/build-openvpn-linux.sh",
    ]
    ovpn_ver = None
    ossl_ver = None
    ovpn_loc = None
    ossl_loc = None
    for cand in candidates:
        if not cand.is_file():
            continue
        rel = str(cand.relative_to(root))
        text = cand.read_text(encoding="utf-8")
        if not ovpn_ver:
            m = re.search(
                r'(?:openvpn_version\s*=\s*"?|openvpn[= ])([0-9]+\.[0-9]+\.[0-9]+)',
                text,
                re.I,
            )
            if m:
                ovpn_ver = m.group(1)
                ovpn_loc = rel
        if not ossl_ver:
            m = re.search(
                r'(?:openssl_version\s*=\s*"?|openssl[= ])([0-9]+\.[0-9]+\.[0-9]+)',
                text,
                re.I,
            )
            if m:
                ossl_ver = m.group(1)
                ossl_loc = rel

    ovpn_ref = None
    ossl_ref = None
    if ovpn_ver:
        ovpn_ref = f"pkg:generic/openvpn@{ovpn_ver}"
        direct_refs.append(ovpn_ref)
        components.append(
            {
                "type": "application",
                "bom-ref": ovpn_ref,
                "name": "openvpn",
                "version": ovpn_ver,
                "purl": ovpn_ref,
                "evidence": {"occurrences": [{"location": ovpn_loc or "build-openvpn"}]},
            }
        )
    if ossl_ver:
        ossl_ref = f"pkg:generic/openssl@{ossl_ver}"
        components.append(
            {
                "type": "library",
                "bom-ref": ossl_ref,
                "name": "openssl",
                "version": ossl_ver,
                "purl": ossl_ref,
                "evidence": {"occurrences": [{"location": ossl_loc or "build-openvpn"}]},
            }
        )
        if ovpn_ref:
            edges[ovpn_ref] = [ossl_ref]
        else:
            direct_refs.append(ossl_ref)
    return components, edges, direct_refs


def crypto_asset(
    bom_ref: str,
    name: str,
    asset_type: str,
    pqc_status: str,
    evidence_level: str,
    locations: list[str],
    crypto_props: dict[str, Any],
    provider_refs: str | Iterable[str | None] | None = None,
    extra_props: dict[str, str] | None = None,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    props = [
        {"name": "pqc:status", "value": pqc_status},
        {"name": "pqc:evidence-level", "value": evidence_level},
    ]
    for key, value in sorted((extra_props or {}).items()):
        props.append({"name": key, "value": value})
    locs = sorted(dict.fromkeys(locations)) or ["Cargo.lock"]
    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {"assetType": asset_type, **crypto_props},
        "properties": props,
        "evidence": {"occurrences": [{"location": loc} for loc in locs]},
    }
    if isinstance(provider_refs, str):
        provider_refs = [provider_refs]
    targets = sorted({r for r in (provider_refs or []) if r})
    return comp, [(bom_ref, t) for t in targets]


def find_refs(components: list[dict[str, Any]], prefix: str) -> list[str]:
    """Every component `bom-ref` starting with `prefix`, sorted (all locked versions)."""
    return sorted({c["bom-ref"] for c in components if c["bom-ref"].startswith(prefix)})


def find_ref(components: list[dict[str, Any]], prefix: str) -> str | None:
    refs = find_refs(components, prefix)
    return refs[0] if refs else None


def cargo_refs(components: list[dict[str, Any]], name: str) -> list[str]:
    return find_refs(components, f"pkg:cargo/{name}@")


def parse_version(ver: str) -> tuple[int, ...]:
    core = re.split(r"[-+]", ver.lstrip("v"), maxsplit=1)[0]
    out: list[int] = []
    for part in core.split("."):
        m = re.match(r"\d+", part)
        out.append(int(m.group(0)) if m else 0)
    return tuple(out)


def max_locked_version(refs: list[str]) -> tuple[int, ...] | None:
    versions = [parse_version(r.split("@", 1)[1]) for r in refs if "@" in r]
    return max(versions) if versions else None


def rust_sources(root: pathlib.Path, rel_dirs: Iterable[str]) -> list[pathlib.Path]:
    """Sorted `*.rs` files under the given workspace-relative directories."""
    files: set[pathlib.Path] = set()
    for rel in rel_dirs:
        base = root / rel
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            # Prune build output, dependency trees and hidden dirs in place.
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_PARTS and not d.startswith("."))
            for fname in filenames:
                if fname.endswith(".rs"):
                    path = pathlib.Path(dirpath) / fname
                    if path.is_file():
                        files.add(path)
    return sorted(files)


def files_matching(root: pathlib.Path, files: Iterable[pathlib.Path], pattern: re.Pattern[str]) -> list[str]:
    """Workspace-relative paths of files whose text matches `pattern` (contents never emitted)."""
    hits: list[str] = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if pattern.search(text):
            hits.append(p.relative_to(root).as_posix())
    return sorted(hits)


def rel_paths(root: pathlib.Path, files: Iterable[pathlib.Path]) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in files)


def detect_crypto_assets(
    root: pathlib.Path,
    sw_components: list[dict[str, Any]],
    go_version: str | None,
) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    assets: list[dict[str, Any]] = []
    edges: list[tuple[str, str]] = []

    def add(item: tuple[dict[str, Any], list[tuple[str, str]]]) -> None:
        comp, comp_edges = item
        assets.append(comp)
        edges.extend(comp_edges)

    rustls_refs = cargo_refs(sw_components, "rustls")
    aws_lc_refs = cargo_refs(sw_components, "aws-lc-rs")
    quinn_ref = cargo_refs(sw_components, "quinn") or None
    rcgen_ref = cargo_refs(sw_components, "rcgen") or None
    ssh_key_ref = cargo_refs(sw_components, "ssh-key") or None
    sha2_ref = cargo_refs(sw_components, "sha2") or None
    hmac_ref = cargo_refs(sw_components, "hmac") or None
    blake3_ref = cargo_refs(sw_components, "blake3") or None
    ts_ref = find_ref(sw_components, "pkg:golang/tailscale.com@")
    wg_ref = find_ref(sw_components, "pkg:golang/github.com/tailscale/wireguard-go@")
    ossl_ref = find_ref(sw_components, "pkg:generic/openssl@")
    iroh_refs = cargo_refs(sw_components, "iroh")
    iroh_relay_refs = cargo_refs(sw_components, "iroh-relay")
    noq_refs = cargo_refs(sw_components, "noq") + cargo_refs(sw_components, "noq-proto")
    ed25519_dalek_refs = cargo_refs(sw_components, "ed25519-dalek")

    rustls_aws_lc = bool(rustls_refs and aws_lc_refs)
    rustls_ver = max_locked_version(rustls_refs)
    rustls_mldsa_capable = rustls_aws_lc and rustls_ver is not None and rustls_ver >= RUSTLS_MLDSA_MIN
    kex_status = "hybrid-pqc" if rustls_aws_lc else "classical-wave2"

    iroh_files = rust_sources(root, IROH_SOURCE_DIRS)
    iroh_locs = rel_paths(root, iroh_files)
    quic_transport_files = rust_sources(root, QUIC_TRANSPORT_SOURCE_DIRS)
    identity_files = rust_sources(root, PQ_IDENTITY_SOURCE_DIRS)
    kex_source_hits = files_matching(root, rust_sources(root, PQ_KEX_SOURCE_DIRS), KEX_MARKERS)

    # 1. Rust TLS 1.3 + X25519MLKEM768 via rustls + aws-lc-rs
    if rustls_aws_lc:
        tls_locs = [
            str(p.relative_to(root))
            for p in [
                root / "crates/plugged-in-transport/src/quic.rs",
                root / "daemon/federation/src/tls.rs",
                root / "daemon/federation/src/client.rs",
                root / "daemon/broker/src/lib.rs",
            ]
            if p.is_file()
        ]
        tls_locs = sorted(set(tls_locs) | set(kex_source_hits))
        evidence_level = "configured" if tls_locs else "supported"
        add(
            crypto_asset(
                "crypto:tls13-x25519mlkem768-rustls",
                "TLS 1.3 with X25519MLKEM768 (rustls/aws-lc-rs)",
                "protocol",
                "hybrid-pqc",
                evidence_level,
                tls_locs or ["Cargo.lock"],
                {
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": [
                            {"name": "TLS_AES_256_GCM_SHA384"},
                            {"name": "TLS_AES_128_GCM_SHA256"},
                            {"name": "TLS_CHACHA20_POLY1305_SHA256"},
                        ],
                    }
                },
                rustls_refs + aws_lc_refs,
            )
        )
        add(
            crypto_asset(
                "crypto:kem-x25519mlkem768-aws-lc",
                "X25519MLKEM768",
                "algorithm",
                "hybrid-pqc",
                evidence_level,
                tls_locs or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "768",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 3,
                    }
                },
                aws_lc_refs,
            )
        )

    if quinn_ref:
        quic_path = root / "crates/plugged-in-transport/src/quic.rs"
        if quic_path.is_file():
            quic_text = quic_path.read_text(encoding="utf-8")
            early_disabled = "max_early_data_size = 0" in quic_text
            quic_name = (
                "QUIC v1 (RFC 9000 / TLS 1.3 only, 0-RTT disabled)"
                if early_disabled
                else "QUIC v1 (RFC 9000 / TLS 1.3)"
            )
            quic_locs = ["crates/plugged-in-transport/src/quic.rs"]
            quic_evidence = "configured"
        else:
            quic_name = "QUIC v1 (RFC 9000 / TLS 1.3 via pinned plugged-in dependency)"
            quic_locs = ["Cargo.lock"]
            quic_evidence = "supported"
        add(
            crypto_asset(
                "crypto:quic-tls13-plugged-in",
                quic_name,
                "protocol",
                "hybrid-pqc",
                quic_evidence,
                quic_locs,
                {"protocolProperties": {"type": "other", "version": "1"}},
                quinn_ref,
            )
        )

    if rcgen_ref:
        quic_local = (root / "crates/plugged-in-transport/src/quic.rs").is_file()
        add(
            crypto_asset(
                "crypto:cert-ecdsa-p256-rcgen",
                "ECDSA-P256 ephemeral self-signed peer certificate",
                "certificate",
                "classical-wave2",
                "configured" if quic_local else "supported",
                ["crates/plugged-in-transport/src/quic.rs"] if quic_local else ["Cargo.lock"],
                {"certificateProperties": {"certificateFormat": "X.509", "certificateExtension": "der"}},
                rcgen_ref,
            )
        )

    # 2. Go stdlib TLS 1.3 + X25519MLKEM768
    if go_version:
        go_tls_locs = [
            str(p.relative_to(root))
            for p in [
                root / "pkg/driver/openconnect/openconnect_auth.go",
                root / "pkg/driver/openconnect/openconnect_cstp.go",
                root / "pkg/driver/proxy/proxy.go",
                root / "clients/cli/pkg/cli/machine_forward_remote.go",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:tls13-x25519mlkem768-go",
                f"Go {go_version} crypto/tls (X25519MLKEM768 default on TLS 1.3)",
                "protocol",
                "hybrid-pqc",
                "configured" if go_tls_locs else "supported",
                go_tls_locs or ["go.mod"],
                {"protocolProperties": {"type": "tls", "version": "1.3"}},
                None,
            )
        )

    # 3. Tailscale v1.106+ hybrid PQ WireGuard (ML-KEM-768 + X25519)
    if ts_ref:
        ver = ts_ref.split("@", 1)[1]
        is_pq = bool(re.match(r"^v1\.(10[6-9]|1[1-9][0-9]|[2-9][0-9][0-9])\.", ver))
        add(
            crypto_asset(
                "crypto:tailscale-wireguard-pq",
                f"Tailscale WireGuard ({'Noise IKhfs X25519+ML-KEM-768' if is_pq else 'Noise IKpsk2 X25519'})",
                "protocol",
                "hybrid-pqc" if is_pq else "classical-wave2",
                "supported",
                ["runtime/go.mod"],
                {"protocolProperties": {"type": "other", "version": ver}},
                ts_ref,
            )
        )

    # 4. Raw WireGuard (classical Curve25519 Noise_IKpsk2 + optional PSK)
    if wg_ref:
        wg_locs = [
            str(p.relative_to(root))
            for p in [
                root / "pkg/driver/wireguard/wireguard.go",
                root / "runtime/internal/multivpn/wireguard.go",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:wireguard-noise-ikpsk2",
                "WireGuard Noise_IKpsk2 (Curve25519 + ChaCha20-Poly1305 + BLAKE2s)",
                "protocol",
                "classical-wave2",
                "configured" if wg_locs else "supported",
                wg_locs or ["go.mod"],
                {"protocolProperties": {"type": "other", "version": "1"}},
                wg_ref,
            )
        )

    # 5. Bundled OpenVPN + OpenSSL 3.5+
    if ossl_ref:
        ovpn_locs = [
            str(p.relative_to(root))
            for p in [
                root / "dist/openvpn/VERSIONS",
                root / "tools/scripts/build-openvpn.sh",
                root / "scripts/build-openvpn-linux.sh",
                root / "pkg/driver/openvpn/ovpn_crypto_policy.go",
                root / "runtime/internal/multivpn/ovpn_crypto_policy.go",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:openvpn-tls13-openssl35",
                "OpenVPN TLS 1.3 control channel (OpenSSL 3.5+ X25519MLKEM768 + AEAD-only data ciphers)",
                "protocol",
                "hybrid-pqc",
                "configured",
                ovpn_locs,
                {
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": [
                            {"name": "AES-256-GCM"},
                            {"name": "AES-128-GCM"},
                            {"name": "CHACHA20-POLY1305"},
                        ],
                    }
                },
                ossl_ref,
            )
        )

    # 6. Classical Ed25519 SSHSIG release/bundle signing (Wave 2 migration target)
    if ssh_key_ref:
        sig_locs = [
            str(p.relative_to(root))
            for p in [
                root / "clients/cli/pkg/updater/official_trust_roots.json",
                root / "clients/cli/pkg/updater/sshsig.go",
                root / "daemon/extensions/src/signature.rs",
                root / "families/machines/src/guest_release.rs",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:sshsig-ed25519",
                "OpenSSH SSHSIG Ed25519 (release & provider bundle signatures)",
                "algorithm",
                "classical-wave2",
                "configured" if sig_locs else "supported",
                sig_locs or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "Ed25519",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                    },
                    "oid": "1.3.101.112",
                },
                ssh_key_ref,
            )
        )

    # 7. Quantum-resistant hashes & MACs
    if sha2_ref or go_version:
        add(
            crypto_asset(
                "crypto:hash-sha256",
                "SHA-256",
                "algorithm",
                "quantum-resistant",
                "configured",
                [p for p in ["Cargo.lock", "go.mod"] if (root / p).is_file()],
                {
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 2,
                    },
                    "oid": "2.16.840.1.101.3.4.2.1",
                },
                sha2_ref,
            )
        )
    if hmac_ref:
        add(
            crypto_asset(
                "crypto:mac-hmac-sha256",
                "HMAC-SHA256 (AWS SigV4)",
                "algorithm",
                "quantum-resistant",
                "configured",
                [p for p in ["families/accounts/src/sigv4.rs", "Cargo.lock"] if (root / p).is_file()],
                {
                    "algorithmProperties": {
                        "primitive": "mac",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 128,
                    },
                    "oid": "1.2.840.113549.2.9",
                },
                hmac_ref,
            )
        )
    if blake3_ref:
        add(
            crypto_asset(
                "crypto:hash-blake3",
                "BLAKE3",
                "algorithm",
                "quantum-resistant",
                "configured",
                ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 128,
                    }
                },
                blake3_ref,
            )
        )

    # 8. Opt-in sovereign iroh carrier (QUIC/TLS 1.3 + Ed25519 EndpointId)
    if iroh_refs:
        iroh_early_off = files_matching(root, iroh_files, EARLY_DATA_DISABLED_MARKERS)
        iroh_kex = files_matching(root, iroh_files, KEX_MARKERS)
        iroh_props = {"pqc:carrier": "iroh", "pqc:opt-in": "true"}
        if iroh_early_off:
            iroh_props["pqc:early-data"] = "0-RTT disabled"
        if iroh_kex and rustls_aws_lc:
            iroh_props["pqc:kex"] = "X25519MLKEM768"
        add(
            crypto_asset(
                "crypto:iroh-quic-tls13",
                "iroh QUIC v1 (TLS 1.3"
                + (", X25519MLKEM768" if rustls_aws_lc else "")
                + (", 0-RTT disabled" if iroh_early_off else "")
                + ")",
                "protocol",
                kex_status,
                "configured" if iroh_locs else "supported",
                iroh_locs or ["Cargo.lock"],
                {"protocolProperties": {"type": "other", "version": "1"}},
                iroh_refs,
                iroh_props,
            )
        )
        add(
            crypto_asset(
                "crypto:iroh-endpoint-id-ed25519",
                "iroh Ed25519 EndpointId (device-key identity)",
                "algorithm",
                "classical-wave2",
                "configured" if iroh_locs else "supported",
                iroh_locs or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "Ed25519",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                    },
                    "oid": "1.3.101.112",
                },
                iroh_refs + ed25519_dalek_refs,
                {"pqc:exception": "EXC-PQC-005"},
            )
        )

    if iroh_relay_refs:
        add(
            crypto_asset(
                "crypto:iroh-relay-tls13",
                "iroh-relay client TLS 1.3" + (" (X25519MLKEM768)" if rustls_aws_lc else ""),
                "protocol",
                kex_status,
                "configured" if iroh_locs else "supported",
                iroh_locs or ["Cargo.lock"],
                {"protocolProperties": {"type": "tls", "version": "1.3"}},
                iroh_relay_refs,
                {"pqc:carrier": "iroh-relay", "pqc:opt-in": "true"},
            )
        )

    # 9. noq / noq-proto QUIC stack (link every matching version of both crates)
    if noq_refs:
        noq_early_off = files_matching(root, quic_transport_files, EARLY_DATA_DISABLED_MARKERS)
        noq_locs = rel_paths(root, quic_transport_files)
        noq_props = {"pqc:opt-in": "true"}
        if noq_early_off:
            noq_props["pqc:early-data"] = "0-RTT disabled"
        add(
            crypto_asset(
                "crypto:noq-quic-tls13",
                "noq QUIC v1 (RFC 9000 / TLS 1.3" + (", 0-RTT disabled" if noq_early_off else "") + ")",
                "protocol",
                kex_status,
                "configured" if noq_locs else "supported",
                noq_early_off or noq_locs or ["Cargo.lock"],
                {"protocolProperties": {"type": "other", "version": "1"}},
                noq_refs,
                noq_props,
            )
        )

    # 10. ed25519-dalek signatures (distinct from SSHSIG release signing)
    if ed25519_dalek_refs:
        dalek_locs = files_matching(
            root, rust_sources(root, workspace_rust_dirs(root)), ED25519_DALEK_MARKERS
        )
        add(
            crypto_asset(
                "crypto:sig-ed25519-dalek",
                "Ed25519 signatures (ed25519-dalek)",
                "algorithm",
                "classical-wave2",
                "configured" if dalek_locs else "supported",
                dalek_locs or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "Ed25519",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                    },
                    "oid": "1.3.101.112",
                },
                ed25519_dalek_refs,
            )
        )

    # 11. ML-DSA-65 signatures and Raw Public Key (RPK) hybrid-PQ authentication
    mldsa_hits = files_matching(root, identity_files, MLDSA65_MARKERS)
    rpk_hits = files_matching(root, identity_files, RPK_MARKERS)
    identity_kex_hits = files_matching(root, identity_files, KEX_MARKERS)
    emit_mldsa = bool(mldsa_hits) or rustls_mldsa_capable
    if emit_mldsa:
        add(
            crypto_asset(
                "crypto:sig-mldsa65",
                "ML-DSA-65 (FIPS 204)",
                "algorithm",
                "pqc",
                "configured" if mldsa_hits else "supported",
                mldsa_hits or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "65",
                        "classicalSecurityLevel": 192,
                        "nistQuantumSecurityLevel": 3,
                    },
                    "oid": "2.16.840.1.101.3.4.3.18",
                },
                aws_lc_refs,
            )
        )
    rpk_configured = bool(rpk_hits) and bool(mldsa_hits or identity_kex_hits)
    if rpk_configured or rustls_mldsa_capable:
        rpk_material: dict[str, Any] = {"type": "public-key", "state": "active"}
        if emit_mldsa:
            rpk_material["algorithmRef"] = "crypto:sig-mldsa65"
        add(
            crypto_asset(
                "crypto:rpk-mldsa65-x25519mlkem768",
                "Raw Public Key (RFC 7250) ML-DSA-65 auth over X25519MLKEM768",
                "related-crypto-material",
                "hybrid-pqc",
                "configured" if rpk_configured else "supported",
                sorted(set(rpk_hits) | set(mldsa_hits) | set(identity_kex_hits))
                if rpk_configured
                else ["Cargo.lock"],
                {"relatedCryptoMaterialProperties": rpk_material},
                rustls_refs + aws_lc_refs + (["crypto:sig-mldsa65"] if emit_mldsa else []),
                {"pqc:kex": "X25519MLKEM768", "pqc:auth": "ML-DSA-65-RPK" if emit_mldsa else "RPK"},
            )
        )

    return assets, edges


def workspace_rust_dirs(root: pathlib.Path) -> list[str]:
    """Top-level workspace directories that may hold first-party Rust sources."""
    return sorted(
        p.name
        for p in root.iterdir()
        if p.is_dir() and p.name not in SKIP_DIR_PARTS and not p.name.startswith(".")
    )


def bom_timestamp() -> str:
    """UTC timestamp, pinned by `SOURCE_DATE_EPOCH` for reproducible output."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        moment = dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc)
    else:
        moment = dt.datetime.now(dt.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_bom(root: pathlib.Path, product: str) -> dict[str, Any]:
    rev = git_rev(root)
    root_ref = f"pkg:generic/fairly-certain/{product}@{rev}"

    sw_components: list[dict[str, Any]] = []
    deps_map: dict[str, list[str]] = {root_ref: []}

    cargo_comps, cargo_edges, cargo_roots = parse_cargo_lock(root / "Cargo.lock")
    sw_components.extend(cargo_comps)
    deps_map[root_ref].extend(cargo_roots)
    for src, dsts in cargo_edges.items():
        deps_map.setdefault(src, []).extend(dsts)

    go_comps, go_version, go_direct = parse_go_mods(root)
    sw_components.extend(go_comps)
    deps_map[root_ref].extend(go_direct)

    npm_comps, npm_direct = parse_package_json(root)
    sw_components.extend(npm_comps)
    deps_map[root_ref].extend(npm_direct)

    ovpn_comps, ovpn_edges, ovpn_direct = parse_bundled_openvpn(root)
    sw_components.extend(ovpn_comps)
    deps_map[root_ref].extend(ovpn_direct)
    for src, dsts in ovpn_edges.items():
        deps_map.setdefault(src, []).extend(dsts)

    crypto_components, crypto_edges = detect_crypto_assets(root, sw_components, go_version)
    all_components = sw_components + crypto_components

    deps_map[root_ref].extend(c["bom-ref"] for c in crypto_components)
    for src, dst in crypto_edges:
        deps_map.setdefault(src, []).append(dst)

    dependencies = [
        {"ref": ref, "dependsOn": sorted(set(targets))}
        for ref, targets in sorted(deps_map.items())
    ]

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://fairlycertain.dev/cbom/{product}/{rev}')}",
        "version": 1,
        "metadata": {
            "timestamp": bom_timestamp(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "fairly-certain-cbom-generator",
                        "version": GENERATOR_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": product,
                "version": rev,
            },
        },
        "components": all_components,
        "dependencies": dependencies,
    }


def _collect_crypto_refs(node: Any, out: list[str]) -> None:
    """Collect every `algorithmRef` / `cryptoRefArray` / cipher-suite `algorithms` ref."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "algorithmRef" and isinstance(value, str):
                out.append(value)
            elif key in {"cryptoRefArray", "algorithms"} and isinstance(value, list):
                out.extend(v for v in value if isinstance(v, str))
            else:
                _collect_crypto_refs(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_crypto_refs(item, out)


def validate_bom(bom: dict[str, Any], raw_json: str) -> list[str]:
    errs: list[str] = []
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
        errs.append("BOM must be CycloneDX specVersion 1.6")
    for pat in FORBIDDEN_SECRET_PATTERNS:
        if pat in raw_json:
            errs.append(f"BOM output contains forbidden secret marker: {pat}")

    root_ref = bom.get("metadata", {}).get("component", {}).get("bom-ref")
    known_refs: set[str] = {root_ref} if root_ref else set()
    crypto_refs: set[str] = set()
    crypto_count = 0
    for comp in bom.get("components", []):
        ref = comp.get("bom-ref")
        if not ref:
            errs.append(f"component missing bom-ref: {comp.get('name')}")
        elif ref in known_refs:
            errs.append(f"duplicate bom-ref: {ref}")
        else:
            known_refs.add(ref)
        if comp.get("type") == "cryptographic-asset":
            crypto_count += 1
            if ref:
                crypto_refs.add(ref)
            if "cryptoProperties" not in comp or "assetType" not in comp["cryptoProperties"]:
                errs.append(f"cryptographic-asset missing cryptoProperties.assetType: {ref}")
            props = {p.get("name"): p.get("value") for p in comp.get("properties", [])}
            if not props.get("pqc:status"):
                errs.append(f"cryptographic-asset missing pqc:status: {ref}")
            if props.get("pqc:evidence-level") not in {"configured", "supported"}:
                errs.append(f"cryptographic-asset has invalid pqc:evidence-level: {ref}")

    if crypto_count == 0:
        errs.append("expected at least one cryptographic-asset component")

    # Every algorithmRef (and other crypto refs) inside cryptoProperties must resolve.
    for comp in bom.get("components", []):
        refs: list[str] = []
        _collect_crypto_refs(comp.get("cryptoProperties", {}), refs)
        for target in refs:
            if target not in known_refs:
                errs.append(f"unresolved algorithmRef in {comp.get('bom-ref')}: {target}")

    crypto_targets: set[str] = set()
    for dep in bom.get("dependencies", []):
        if dep.get("ref") not in known_refs:
            errs.append(f"unresolved dependency ref: {dep.get('ref')}")
        for target in dep.get("dependsOn", []):
            if target not in known_refs:
                errs.append(f"unresolved dependsOn ref: {target}")
        if dep.get("ref") in crypto_refs:
            crypto_targets.update(dep.get("dependsOn", []))

    # Zero silent drops: every locked version of a tracked crypto-critical
    # Cargo package must be a dependsOn target of some cryptographic-asset.
    for comp in bom.get("components", []):
        ref = comp.get("bom-ref") or ""
        if not ref.startswith("pkg:cargo/"):
            continue
        if comp.get("name") in TRACKED_CRYPTO_PACKAGES and ref not in crypto_targets:
            errs.append(f"tracked crypto package not linked from any cryptographic-asset: {ref}")
    return errs


# --------------------------------------------------------------------------- #
# Built-in self-test (`--self-test`): stdlib unittest, synthetic workspaces.
# --------------------------------------------------------------------------- #

SELF_TEST_PACKAGES = (
    ("rustls", "0.23.48", ["aws-lc-rs"]),
    ("aws-lc-rs", "1.19.0", []),
    ("iroh", "1.6.0", ["iroh-relay", "noq", "ed25519-dalek", "rustls"]),
    ("iroh-relay", "1.6.0", ["rustls"]),
    ("noq", "1.6.0", ["noq-proto"]),
    ("noq-proto", "1.6.0", ["rustls"]),
    ("ed25519-dalek", "2.1.1", []),
)


def _self_test_lock(packages: Iterable[tuple[str, str, list[str]]]) -> str:
    pkgs = list(packages)
    lines = ["# This file is automatically @generated by Cargo.", "version = 4", ""]
    root_deps = sorted({n for n, _, _ in pkgs})
    lines += ["[[package]]", 'name = "sw-selftest"', 'version = "0.1.0"', "dependencies = ["]
    lines += [f' "{d}",' for d in root_deps] + ["]", ""]
    for name, ver, deps in pkgs:
        lines += [
            "[[package]]",
            f'name = "{name}"',
            f'version = "{ver}"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
        ]
        if deps:
            lines += ["dependencies = ["] + [f' "{d}",' for d in deps] + ["]"]
        lines.append("")
    return "\n".join(lines)


def _self_test_suite() -> Any:
    import tempfile
    import unittest

    def write(root: pathlib.Path, rel: str, text: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def render(bom: dict[str, Any]) -> str:
        return json.dumps(bom, indent=2) + "\n"

    def by_ref(bom: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {c["bom-ref"]: c for c in bom["components"]}

    def deps_of(bom: dict[str, Any], ref: str) -> set[str]:
        for d in bom["dependencies"]:
            if d["ref"] == ref:
                return set(d["dependsOn"])
        return set()

    def prop(comp: dict[str, Any], name: str) -> str | None:
        for p in comp.get("properties", []):
            if p["name"] == name:
                return p["value"]
        return None

    def crypto_targets(bom: dict[str, Any]) -> set[str]:
        crypto = {c["bom-ref"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
        out: set[str] = set()
        for d in bom["dependencies"]:
            if d["ref"] in crypto:
                out.update(d["dependsOn"])
        return out

    expected_sw = {f"pkg:cargo/{n}@{v}" for n, v, _ in SELF_TEST_PACKAGES}
    expected_crypto = {
        "crypto:tls13-x25519mlkem768-rustls",
        "crypto:kem-x25519mlkem768-aws-lc",
        "crypto:iroh-quic-tls13",
        "crypto:iroh-endpoint-id-ed25519",
        "crypto:iroh-relay-tls13",
        "crypto:noq-quic-tls13",
        "crypto:sig-ed25519-dalek",
        "crypto:sig-mldsa65",
        "crypto:rpk-mldsa65-x25519mlkem768",
    }

    class SyntheticWorkspace(unittest.TestCase):
        def setUp(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            self.root = pathlib.Path(self._tmp.name)
            write(self.root, "Cargo.lock", _self_test_lock(SELF_TEST_PACKAGES))

        def tearDown(self) -> None:
            self._tmp.cleanup()

        def build(self) -> dict[str, Any]:
            return build_bom(self.root, "selftest")

    class ConfiguredSources(SyntheticWorkspace):
        """(a) Cargo.lock + Rust sources carrying ML-DSA-65 / RPK / 0-RTT markers."""

        def setUp(self) -> None:
            super().setUp()
            write(
                self.root,
                "daemon/federation-iroh/src/lib.rs",
                "use ed25519_dalek::SigningKey;\n"
                "// kx_groups: X25519MLKEM768 first\n"
                "let scheme = SignatureScheme::ML_DSA_65;\n"
                "let rpk = RawPublicKey::new(spki);\n"
                "config.max_early_data_size = 0;\n",
            )
            write(
                self.root,
                "crates/plugged-in-transport/src/quic.rs",
                "// QUIC transport, 0-RTT disabled\nconfig.max_early_data_size = 0;\n",
            )

        def test_components_and_assets(self) -> None:
            bom = self.build()
            refs = by_ref(bom)
            self.assertTrue(expected_sw <= set(refs), expected_sw - set(refs))
            self.assertTrue(expected_crypto <= set(refs), expected_crypto - set(refs))
            self.assertEqual(validate_bom(bom, render(bom)), [])
            self.assertEqual(bom["metadata"]["tools"]["components"][0]["version"], "1.2.0")

        def test_crypto_properties_and_statuses(self) -> None:
            refs = by_ref(self.build())
            iroh_quic = refs["crypto:iroh-quic-tls13"]
            self.assertEqual(iroh_quic["cryptoProperties"]["protocolProperties"], {"type": "other", "version": "1"})
            self.assertEqual(prop(iroh_quic, "pqc:status"), "hybrid-pqc")
            self.assertEqual(prop(iroh_quic, "pqc:early-data"), "0-RTT disabled")
            self.assertEqual(prop(iroh_quic, "pqc:kex"), "X25519MLKEM768")
            relay = refs["crypto:iroh-relay-tls13"]
            self.assertEqual(relay["cryptoProperties"]["protocolProperties"], {"type": "tls", "version": "1.3"})
            self.assertEqual(prop(relay, "pqc:status"), "hybrid-pqc")
            for ref in ("crypto:iroh-endpoint-id-ed25519", "crypto:sig-ed25519-dalek"):
                comp = refs[ref]
                self.assertEqual(comp["cryptoProperties"]["oid"], "1.3.101.112")
                alg = comp["cryptoProperties"]["algorithmProperties"]
                self.assertEqual(
                    (alg["primitive"], alg["curve"], alg["classicalSecurityLevel"], alg["nistQuantumSecurityLevel"]),
                    ("signature", "Ed25519", 128, 0),
                )
                self.assertEqual(prop(comp, "pqc:status"), "classical-wave2")
            self.assertEqual(prop(refs["crypto:iroh-endpoint-id-ed25519"], "pqc:exception"), "EXC-PQC-005")
            mldsa = refs["crypto:sig-mldsa65"]
            self.assertEqual(mldsa["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.3.18")
            alg = mldsa["cryptoProperties"]["algorithmProperties"]
            self.assertEqual(
                (alg["primitive"], alg["parameterSetIdentifier"], alg["classicalSecurityLevel"], alg["nistQuantumSecurityLevel"]),
                ("signature", "65", 192, 3),
            )
            self.assertEqual(prop(mldsa, "pqc:status"), "pqc")
            rpk = refs["crypto:rpk-mldsa65-x25519mlkem768"]
            self.assertEqual(rpk["cryptoProperties"]["assetType"], "related-crypto-material")
            self.assertEqual(
                rpk["cryptoProperties"]["relatedCryptoMaterialProperties"],
                {"type": "public-key", "state": "active", "algorithmRef": "crypto:sig-mldsa65"},
            )
            self.assertEqual(prop(rpk, "pqc:status"), "hybrid-pqc")
            self.assertEqual(prop(rpk, "pqc:kex"), "X25519MLKEM768")
            self.assertEqual(prop(rpk, "pqc:auth"), "ML-DSA-65-RPK")
            noq = refs["crypto:noq-quic-tls13"]
            self.assertIn("0-RTT disabled", noq["name"])
            self.assertEqual(prop(noq, "pqc:status"), "hybrid-pqc")

        def test_configured_evidence(self) -> None:
            refs = by_ref(self.build())
            for ref in (
                "crypto:iroh-quic-tls13",
                "crypto:iroh-endpoint-id-ed25519",
                "crypto:iroh-relay-tls13",
                "crypto:noq-quic-tls13",
                "crypto:sig-ed25519-dalek",
                "crypto:sig-mldsa65",
                "crypto:rpk-mldsa65-x25519mlkem768",
                "crypto:tls13-x25519mlkem768-rustls",
            ):
                self.assertEqual(prop(refs[ref], "pqc:evidence-level"), "configured", ref)
            locs = {o["location"] for o in refs["crypto:tls13-x25519mlkem768-rustls"]["evidence"]["occurrences"]}
            self.assertIn("daemon/federation-iroh/src/lib.rs", locs)
            locs = {o["location"] for o in refs["crypto:sig-mldsa65"]["evidence"]["occurrences"]}
            self.assertEqual(locs, {"daemon/federation-iroh/src/lib.rs"})

        def test_dependency_edges(self) -> None:
            bom = self.build()
            self.assertEqual(deps_of(bom, "crypto:iroh-quic-tls13"), {"pkg:cargo/iroh@1.6.0"})
            self.assertEqual(
                deps_of(bom, "crypto:iroh-endpoint-id-ed25519"),
                {"pkg:cargo/iroh@1.6.0", "pkg:cargo/ed25519-dalek@2.1.1"},
            )
            self.assertEqual(deps_of(bom, "crypto:iroh-relay-tls13"), {"pkg:cargo/iroh-relay@1.6.0"})
            self.assertEqual(
                deps_of(bom, "crypto:noq-quic-tls13"),
                {"pkg:cargo/noq@1.6.0", "pkg:cargo/noq-proto@1.6.0"},
            )
            self.assertEqual(deps_of(bom, "crypto:sig-ed25519-dalek"), {"pkg:cargo/ed25519-dalek@2.1.1"})
            self.assertEqual(deps_of(bom, "crypto:sig-mldsa65"), {"pkg:cargo/aws-lc-rs@1.19.0"})
            self.assertEqual(
                deps_of(bom, "crypto:rpk-mldsa65-x25519mlkem768"),
                {"pkg:cargo/rustls@0.23.48", "pkg:cargo/aws-lc-rs@1.19.0", "crypto:sig-mldsa65"},
            )
            self.assertIn("pkg:cargo/noq-proto@1.6.0", deps_of(bom, "pkg:cargo/noq@1.6.0"))
            root_ref = bom["metadata"]["component"]["bom-ref"]
            self.assertTrue(expected_crypto <= deps_of(bom, root_ref))

        def test_deterministic_with_source_date_epoch(self) -> None:
            old = os.environ.get("SOURCE_DATE_EPOCH")
            os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
            try:
                self.assertEqual(render(self.build()), render(self.build()))
            finally:
                if old is None:
                    os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    os.environ["SOURCE_DATE_EPOCH"] = old

    class LockOnly(SyntheticWorkspace):
        """(b) Cargo.lock only: everything `supported`, nothing silently dropped."""

        def test_supported_and_zero_drops(self) -> None:
            bom = self.build()
            refs = by_ref(bom)
            self.assertTrue(expected_crypto <= set(refs), expected_crypto - set(refs))
            for ref in expected_crypto:
                self.assertEqual(prop(refs[ref], "pqc:evidence-level"), "supported", ref)
                locs = [o["location"] for o in refs[ref]["evidence"]["occurrences"]]
                self.assertEqual(locs, ["Cargo.lock"], ref)
            self.assertNotIn("0-RTT", refs["crypto:noq-quic-tls13"]["name"])
            self.assertEqual(prop(refs["crypto:rpk-mldsa65-x25519mlkem768"], "pqc:auth"), "ML-DSA-65-RPK")
            targets = crypto_targets(bom)
            for name in TRACKED_CRYPTO_PACKAGES:
                for ref in cargo_refs(bom["components"], name):
                    self.assertIn(ref, targets)
            self.assertEqual(validate_bom(bom, render(bom)), [])

        def test_multi_version_packages_all_linked(self) -> None:
            pkgs = list(SELF_TEST_PACKAGES) + [
                ("noq", "1.5.2", ["noq-proto 1.5.2"]),
                ("noq-proto", "1.5.2", []),
                ("iroh", "1.5.0", []),
                ("ed25519-dalek", "2.2.0", []),
            ]
            pkgs[4] = ("noq", "1.6.0", ["noq-proto 1.6.0"])
            write(self.root, "Cargo.lock", _self_test_lock(pkgs))
            bom = self.build()
            self.assertEqual(
                deps_of(bom, "crypto:noq-quic-tls13"),
                {
                    "pkg:cargo/noq@1.5.2",
                    "pkg:cargo/noq@1.6.0",
                    "pkg:cargo/noq-proto@1.5.2",
                    "pkg:cargo/noq-proto@1.6.0",
                },
            )
            self.assertEqual(deps_of(bom, "crypto:iroh-quic-tls13"), {"pkg:cargo/iroh@1.5.0", "pkg:cargo/iroh@1.6.0"})
            self.assertEqual(deps_of(bom, "pkg:cargo/noq@1.5.2"), {"pkg:cargo/noq-proto@1.5.2"})
            self.assertEqual(validate_bom(bom, render(bom)), [])

        def test_classical_without_aws_lc(self) -> None:
            pkgs = [p for p in SELF_TEST_PACKAGES if p[0] != "aws-lc-rs"]
            write(self.root, "Cargo.lock", _self_test_lock(pkgs))
            bom = self.build()
            refs = by_ref(bom)
            for ref in ("crypto:iroh-quic-tls13", "crypto:iroh-relay-tls13", "crypto:noq-quic-tls13"):
                self.assertEqual(prop(refs[ref], "pqc:status"), "classical-wave2", ref)
            self.assertNotIn("crypto:sig-mldsa65", refs)
            self.assertNotIn("crypto:rpk-mldsa65-x25519mlkem768", refs)
            self.assertEqual(validate_bom(bom, render(bom)), [])

        def test_crlf_lockfile(self) -> None:
            write(self.root, "Cargo.lock", _self_test_lock(SELF_TEST_PACKAGES).replace("\n", "\r\n"))
            comps, _, _ = parse_cargo_lock(self.root / "Cargo.lock")
            self.assertTrue(expected_sw <= {c["bom-ref"] for c in comps})

    class NegativeValidation(SyntheticWorkspace):
        """(c) validate_bom must fail on silent drops, bad refs and secret markers."""

        def strip_links(self, bom: dict[str, Any], target: str) -> None:
            for dep in bom["dependencies"]:
                if dep["ref"].startswith("crypto:"):
                    dep["dependsOn"] = [t for t in dep["dependsOn"] if t != target]

        def test_unlinked_tracked_packages_fail(self) -> None:
            for target in ("pkg:cargo/iroh@1.6.0", "pkg:cargo/noq@1.6.0", "pkg:cargo/ed25519-dalek@2.1.1"):
                with self.subTest(target=target):
                    bom = self.build()
                    self.strip_links(bom, target)
                    errs = validate_bom(bom, render(bom))
                    self.assertIn(f"tracked crypto package not linked from any cryptographic-asset: {target}", errs)

        def test_secret_marker_fails(self) -> None:
            bom = self.build()
            for marker in FORBIDDEN_SECRET_PATTERNS:
                with self.subTest(marker=marker):
                    bom = self.build()
                    bom["components"][0]["description"] = f"leaked {marker}x"
                    errs = validate_bom(bom, render(bom))
                    self.assertIn(f"BOM output contains forbidden secret marker: {marker}", errs)

        def test_unresolved_algorithm_ref_fails(self) -> None:
            bom = self.build()
            bom["components"] = [c for c in bom["components"] if c["bom-ref"] != "crypto:sig-mldsa65"]
            for dep in bom["dependencies"]:
                dep["dependsOn"] = [t for t in dep["dependsOn"] if t != "crypto:sig-mldsa65"]
            bom["dependencies"] = [d for d in bom["dependencies"] if d["ref"] != "crypto:sig-mldsa65"]
            errs = validate_bom(bom, render(bom))
            self.assertIn(
                "unresolved algorithmRef in crypto:rpk-mldsa65-x25519mlkem768: crypto:sig-mldsa65", errs
            )

        def test_duplicate_ref_and_bad_spec_fail(self) -> None:
            bom = self.build()
            bom["specVersion"] = "1.5"
            bom["components"].append(dict(bom["components"][0]))
            errs = validate_bom(bom, render(bom))
            self.assertIn("BOM must be CycloneDX specVersion 1.6", errs)
            self.assertTrue(any(e.startswith("duplicate bom-ref:") for e in errs))

    class CurrentWorkspace(unittest.TestCase):
        """(d) Smoke test against the repository this script lives in."""

        def test_current_workspace(self) -> None:
            root = pathlib.Path(__file__).resolve().parents[2]
            if not (root / "Cargo.lock").is_file():
                self.skipTest(f"no Cargo.lock at {root}")
            bom = build_bom(root, "self-test")
            self.assertEqual(validate_bom(bom, render(bom)), [])
            targets = crypto_targets(bom)
            for name in TRACKED_CRYPTO_PACKAGES:
                for ref in cargo_refs(bom["components"], name):
                    self.assertIn(ref, targets)

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for case in (ConfiguredSources, LockOnly, NegativeValidation, CurrentWorkspace):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


def run_self_test() -> int:
    import unittest

    result = unittest.TextTestRunner(verbosity=2, stream=sys.stderr).run(_self_test_suite())
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate and validate a CycloneDX 1.6 SBOM+CBOM.")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--product")
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run the built-in unittest suite (synthetic workspaces + current workspace) and exit",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.product or not args.output:
        parser.error("--product and --output are required unless --self-test is given")

    root = args.root.resolve()
    bom = build_bom(root, args.product)
    raw = json.dumps(bom, indent=2, sort_keys=False) + "\n"
    errors = validate_bom(bom, raw)
    if errors:
        for e in errors:
            print(f"CBOM validation error: {e}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(raw, encoding="utf-8")
    crypto_assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    print(
        f"Wrote valid CycloneDX 1.6 CBOM+SBOM to {args.output} "
        f"({len(bom['components']) - len(crypto_assets)} software components, "
        f"{len(crypto_assets)} cryptographic assets, "
        f"{len(bom['dependencies'])} dependency nodes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
