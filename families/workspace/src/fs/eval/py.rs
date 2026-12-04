/// Pre-loaded Python `ws` SDK harness.
pub(super) const PY_HARNESS: &str = r#"
import hashlib, json, os, pathlib, re, subprocess, sys, traceback

ROOT = pathlib.Path.cwd().resolve()
ALLOW_WRITE = os.environ.get("SOMEWHERE_EVAL_WRITE") == "1"
def _load_eval_code():
    raw_count = os.environ.get("SOMEWHERE_EVAL_CODE_CHUNKS", "")
    if raw_count.isdigit() and int(raw_count) > 0:
        return "".join(
            os.environ.get(f"SOMEWHERE_EVAL_CODE_{i}", "")
            for i in range(int(raw_count))
        )
    return os.environ.get("SOMEWHERE_EVAL_CODE", "")
CODE = _load_eval_code()
SENTINEL = "\n__SW_EVAL_ENVELOPE__"
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "target", ".next", ".turbo", "coverage"}
_USER_STDOUT_CAP = 16 * 1024
_MAX_RESULT_BYTES = 48 * 1024
_MAX_ERROR_CHARS = 8192

def _safe(rel):
    if not isinstance(rel, str) or not rel or rel.startswith("/") or rel.startswith("~"):
        raise ValueError(f"invalid workspace path: {rel}")
    full = (ROOT / rel).resolve()
    if full != ROOT and ROOT not in full.parents:
        raise ValueError(f"path escapes workspace root: {rel}")
    return full

def _sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

def _strip_ansi(s):
    s = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", str(s))
    return re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", "", s)

_snapshots = {}
_touched = []
_emitted = {"set": False, "value": None}

def _record_before(rel, full):
    if rel not in _snapshots:
        if full.exists():
            _snapshots[rel] = (True, full.read_bytes())
        else:
            _snapshots[rel] = (False, None)
        _touched.append(rel)

def _atomic_write(full, data):
    full.parent.mkdir(parents=True, exist_ok=True)
    tmp = full.with_name(f"{full.name}.sw-eval.{os.getpid()}.tmp")
    if isinstance(data, bytes):
        tmp.write_bytes(data)
    else:
        tmp.write_text(str(data), encoding="utf-8")
    tmp.replace(full)

def _rollback():
    for rel, (existed, data) in _snapshots.items():
        full = _safe(rel)
        try:
            if existed:
                _atomic_write(full, data)
            elif full.exists():
                full.unlink()
        except Exception:
            pass

class WorkspaceSDK:
    root = str(ROOT)

    def emit(self, value):
        _emitted["set"] = True
        _emitted["value"] = value
        return value

    def list(self, sub="", depth=6, hidden=False, ext=None, max_entries=1000):
        base = _safe(sub) if sub and sub != "." else ROOT
        ext_set = {e.lstrip(".").lower() for e in ext} if ext else None
        out = []
        def visit(d, cur):
            if len(out) >= max_entries:
                return
            try:
                entries = sorted(os.scandir(d), key=lambda e: e.name)
            except OSError:
                return
            for e in entries:
                if len(out) >= max_entries:
                    return
                if not hidden and e.name.startswith("."):
                    continue
                if e.is_dir(follow_symlinks=False):
                    if e.name in SKIP_DIRS:
                        continue
                    rel = pathlib.Path(e.path).relative_to(ROOT).as_posix()
                    if not ext_set:
                        out.append({"path": rel, "kind": "directory"})
                    if cur < depth:
                        visit(e.path, cur + 1)
                elif e.is_file(follow_symlinks=False):
                    if ext_set and pathlib.Path(e.name).suffix.lstrip(".").lower() not in ext_set:
                        continue
                    rel = pathlib.Path(e.path).relative_to(ROOT).as_posix()
                    out.append({"path": rel, "kind": "file", "size": e.stat().st_size})
        visit(base, 1)
        return out

    def search(self, pattern, path=".", globs=None, literal=False, ignore_case=False, max_matches=300):
        args = ["rg", "--json", "--no-messages", "--no-follow", "--no-config"]
        if literal: args.append("-F")
        if ignore_case: args.append("-i")
        for g in (globs or []):
            args.extend(["-g", str(g)])
        target = path or "."
        if target != ".": _safe(target)
        args.extend(["-e", str(pattern), "--", target])
        proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        matches = []
        for line in proc.stdout.splitlines():
            if len(matches) >= max_matches:
                break
            try: obj = json.loads(line)
            except Exception: continue
            if obj.get("type") == "match":
                d = obj["data"]
                p = d["path"]["text"].lstrip("./")
                text = d["lines"]["text"].rstrip("\r\n")
                col = (d.get("submatches") or [{}])[0].get("start", 0)
                matches.append({"path": p, "line": d["line_number"], "column": col + 1, "text": text})
        return matches

    def read(self, rel, start_line=None, end_line=None, include_line_numbers=False):
        text = _safe(rel).read_text(encoding="utf-8")
        if start_line is None and end_line is None and not include_line_numbers:
            return text
        lines = text.splitlines()
        s = max(1, start_line or 1) - 1
        e = min(len(lines), end_line) if end_line else len(lines)
        chunk = lines[s:e]
        if not include_line_numbers:
            return "\n".join(chunk)
        return "\n".join(f"{s + i + 1}: {line}" for i, line in enumerate(chunk))

    def read_many(self, paths, include_line_numbers=False):
        return {p: self.read(p, include_line_numbers=include_line_numbers) for p in paths}

    def json(self, rel):
        return json.loads(self.read(rel))

    def run(self, argv, cwd=None, timeout=60, tail_lines=None, grep=None, context_lines=2):
        work = _safe(cwd) if cwd else ROOT
        proc = subprocess.run(argv, cwd=work, capture_output=True, text=True, timeout=timeout)
        def fmt(raw):
            s = _strip_ansi(raw or "")
            if grep and s:
                terms = [t.strip().lower() for t in str(grep).split("|") if t.strip()]
                if terms:
                    ls = s.splitlines()
                    ctx = max(0, min(20, int(context_lines)))
                    keep = [False] * len(ls)
                    hits = 0
                    for i, line in enumerate(ls):
                        low = line.lower()
                        if any(t in low for t in terms):
                            hits += 1
                            for j in range(max(0, i - ctx), min(len(ls), i + ctx + 1)):
                                keep[j] = True
                    if hits == 0:
                        s = f"... (0 of {len(ls)} lines matched grep {grep!r})\n"
                    else:
                        kept = sum(keep)
                        out = []
                        if kept < len(ls):
                            out.append(f"... (grep {grep!r}: {hits} matches, {kept}/{len(ls)} lines kept)")
                        prev = -2
                        for i, line in enumerate(ls):
                            if not keep[i]:
                                continue
                            if prev >= 0 and i > prev + 1:
                                out.append("--")
                            out.append(f"{i + 1}: {line}")
                            prev = i
                        s = "\n".join(out) + "\n"
            if tail_lines and s:
                ls = s.splitlines()
                if len(ls) > tail_lines:
                    omitted = len(ls) - tail_lines
                    s = f"... ({omitted} earlier lines omitted)\n" + "\n".join(ls[omitted:]) + "\n"
            return s
        return {"exitCode": proc.returncode, "stdout": fmt(proc.stdout), "stderr": fmt(proc.stderr)}

    def write(self, rel, content):
        if not ALLOW_WRITE:
            raise PermissionError("ReadOnlyError: workspace.eval.v1 requires write: true to mutate files")
        full = _safe(rel)
        _record_before(rel, full)
        _atomic_write(full, content)
        return {"path": rel, "bytes": len(str(content).encode("utf-8"))}

    def replace(self, rel, target, replacement, replace_all=False):
        if not ALLOW_WRITE:
            raise PermissionError("ReadOnlyError: workspace.eval.v1 requires write: true to mutate files")
        full = _safe(rel)
        current = full.read_text(encoding="utf-8")
        count = current.count(target)
        if count == 0:
            raise ValueError(f"target_not_found in {rel}")
        if count > 1 and not replace_all:
            raise ValueError(f"ambiguous_match ({count} matches) in {rel}")
        _record_before(rel, full)
        updated = current.replace(target, replacement) if replace_all else current.replace(target, replacement, 1)
        _atomic_write(full, updated)
        return {"path": rel, "replacements": count if replace_all else 1}

class _CappedStdout:
    def __init__(self, inner, cap):
        self._inner = inner
        self._cap = cap
        self._written = 0

    def write(self, s):
        if not isinstance(s, str):
            s = str(s)
        data = s.encode("utf-8", errors="replace")
        if self._written < self._cap:
            rem = self._cap - self._written
            if len(data) <= rem:
                self._written += len(data)
                self._inner.write(s)
            else:
                self._written = self._cap
                self._inner.write(data[:rem].decode("utf-8", errors="ignore"))
                self._inner.write(f"\n... (stdout capped at {self._cap} bytes inside eval harness)\n")
        return len(s)

    def flush(self):
        self._inner.flush()

    def isatty(self):
        return False

def _bound_result(val):
    serialized = json.dumps(val, default=str)
    size = len(serialized.encode("utf-8"))
    if size <= _MAX_RESULT_BYTES:
        return val
    return {
        "__truncated__": True,
        "byte_length": size,
        "inline_budget_bytes": _MAX_RESULT_BYTES,
        "hint": "Filter or project fields inside your script so the returned JSON stays under 20 KB.",
        "preview": serialized[:6144],
    }

ws = WorkspaceSDK()
_orig_stdout = sys.stdout
sys.stdout = _CappedStdout(_orig_stdout, _USER_STDOUT_CAP)
try:
    ns = {"ws": ws, "json": json, "re": re, "pathlib": pathlib, "os": os}
    exec(compile(CODE, "<workspace.eval>", "exec"), ns)
    result = _emitted["value"] if _emitted["set"] else ns.get("result")
    after_digests = []
    for rel in _touched:
        full = _safe(rel)
        exists = full.exists()
        after_digests.append({"path": rel, "exists": exists, "sha256": _sha(full.read_bytes()) if exists else None})
    sys.stdout = _orig_stdout
    _orig_stdout.write(SENTINEL + json.dumps({"ok": True, "result": _bound_result(result), "touched": _touched, "after_digests": after_digests}, default=str))
except Exception:
    rolled = len(_touched) > 0
    if rolled:
        _rollback()
    sys.stdout = _orig_stdout
    err = traceback.format_exc()[:_MAX_ERROR_CHARS]
    _orig_stdout.write(SENTINEL + json.dumps({"ok": False, "error": err, "rolled_back": rolled, "touched": []}))
    sys.exit(1)
"#;
