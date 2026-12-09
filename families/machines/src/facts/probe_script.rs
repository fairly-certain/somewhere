//! Self-contained inline POSIX `sh` / `python3` guest facts probe emitting canonical
//! `sw.session-facts/1` JSON on any Linux or macOS guest without requiring any companion
//! binary. Invoked as `sh -c FACTS_PROBE_SCRIPT sw-facts [--repo <repo>] [--groups <csv>]`.

pub(super) const FACTS_PROBE_SCRIPT: &str = r#"set -u
repo=""
groups_csv=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) repo="${2:-}"; shift 2 ;;
    --groups) groups_csv="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done
if command -v python3 >/dev/null 2>&1; then
  exec python3 - "$repo" "$groups_csv" <<'PY'
import concurrent.futures, datetime, http.client, json, os, re, shutil, socket, subprocess, sys

repo = sys.argv[1]
groups_csv = sys.argv[2]
all_groups = ["identity", "checkout", "toolchain", "listeners", "readiness", "database", "configuration"]
selected = [g for g in groups_csv.split(",") if g] if groups_csv else list(all_groups)
if "identity" not in selected:
    selected.insert(0, "identity")
want = set(selected)
home = os.path.expanduser("~")

NON_HTTP_PORTS = {22, 53, 1025, 3306, 5432, 6379, 11211}
NON_HTTP_PROCS = {"postgres", "sshd", "systemd-resolve", "systemd-resolved", "dnsmasq", "memcached", "redis-server"}

def fast_tool_ver(name, path):
    try:
        if name == "java":
            rel = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(path))), "release")
            if os.path.isfile(rel):
                kv = dict(re.findall(r'^([A-Z_]+)="([^"]*)"', open(rel, encoding="utf-8").read(), re.M))
                if kv.get("JAVA_VERSION"):
                    lts = " LTS" if "LTS" in kv.get("JAVA_RUNTIME_VERSION", "") else ""
                    return f'openjdk version "{kv["JAVA_VERSION"]}" {kv.get("JAVA_VERSION_DATE", "")}{lts}'.strip()
        elif name in ("node", "npm", "pnpm") and "/mise/shims/" in path:
            nd = os.path.realpath(os.path.join(home, ".local/share/mise/installs/node/global"))
            if name == "node" and os.path.isfile(os.path.join(nd, "bin/node")):
                return "v" + os.path.basename(nd)
            pkg = os.path.join(nd, "lib/node_modules", name, "package.json")
            if os.path.isfile(pkg):
                return str(json.load(open(pkg, encoding="utf-8")).get("version") or "")
    except Exception:
        pass
    return ""

def run(cmd, cwd=None, timeout=5, fallback_stderr=False):
    try:
        err_pipe = subprocess.PIPE if fallback_stderr else subprocess.DEVNULL
        p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=err_pipe, text=True, timeout=timeout)
        out = p.stdout.strip()
        if not out and fallback_stderr and p.stderr:
            out = p.stderr.strip()
        return p.returncode, out
    except Exception:
        return 1, ""

hostname = socket.gethostname()
boot_id = ""
if os.path.isfile("/proc/sys/kernel/random/boot_id"):
    try:
        boot_id = open("/proc/sys/kernel/random/boot_id", encoding="utf-8").read().strip()
    except Exception:
        pass

def probe_sw_version():
    for cand in ("somewhere", "sw"):
        path = shutil.which(cand)
        if path:
            rc, out = run([path, "--version"])
            if rc == 0 and out:
                return out.splitlines()[0].strip()
    return ""

def probe_tool(name, path, ver_args):
    ver = fast_tool_ver(name, path)
    if not ver:
        _, out = run([path] + ver_args, fallback_stderr=True)
        ver = out.splitlines()[0].strip() if out else ""
    return {"name": name, "login_path": path, "process_path": path, "version": ver}

def probe_listeners():
    comps = []
    seen_ports = set()
    if shutil.which("ss"):
        rc, out = run(["ss", "-Htlpn"])
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                m = re.search(r":(\d+)$", parts[3])
                if not m:
                    continue
                port = int(m.group(1))
                if port in seen_ports:
                    continue
                seen_ports.add(port)
                pm = re.search(r'\(\("([^"]+)"', line)
                cname = pm.group(1) if pm else f"tcp-{port}"
                comps.append({"name": cname, "port": port, "running": True})
    elif shutil.which("lsof"):
        rc, out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        if rc == 0:
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 9:
                    continue
                m = re.search(r":(\d+)$", parts[8])
                if not m:
                    continue
                port = int(m.group(1))
                if port in seen_ports:
                    continue
                seen_ports.add(port)
                comps.append({"name": parts[0], "port": port, "running": True})
    return comps

def probe_http(comp):
    port = comp["port"]
    cname = comp["name"].lower()
    if port in NON_HTTP_PORTS or cname in NON_HTTP_PROCS:
        return None
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.12)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        status = resp.status
        if status > 0:
            return {"component": comp["name"], "port": port, "path": "/health", "status": status, "ready": 200 <= status < 400}
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return None

def probe_database():
    if shutil.which("pg_isready"):
        rc, _ = run(["pg_isready", "-q"])
        return {"known": True, "mode": "local", "ready": rc == 0}
    if shutil.which("systemctl"):
        _, out = run(["systemctl", "is-active", "postgresql"])
        if out in ("active", "inactive", "failed"):
            return {"known": True, "mode": "local", "ready": out == "active"}
    return {"known": False, "mode": "unknown", "ready": False}

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    boot_fut = None if boot_id else pool.submit(run, ["sysctl", "-n", "kern.bootsessionuuid"])
    sw_fut = pool.submit(probe_sw_version)

    checkout = None
    checkout_commit = ""
    git_futs = None
    if "checkout" in want and repo:
        found = ""
        for base in (os.path.join(home, "workspace"), os.path.join(home, "projects"), os.path.join(home, "stack"), home):
            cand = os.path.join(base, repo)
            if os.path.isdir(cand):
                found = cand
                break
        if found and os.path.exists(os.path.join(found, ".git")):
            git_futs = (
                pool.submit(run, ["git", "-C", found, "rev-parse", "--abbrev-ref", "HEAD"]),
                pool.submit(run, ["git", "-C", found, "rev-parse", "--short", "HEAD"]),
                pool.submit(run, ["git", "-C", found, "status", "--porcelain"]),
            )
        else:
            checkout = {"path": repo, "present": False, "branch": "", "commit": "", "changed": 0}

    tool_futs = []
    if "toolchain" in want:
        for name, ver_args in (
            ("git", ["--version"]),
            ("node", ["--version"]),
            ("npm", ["--version"]),
            ("pnpm", ["--version"]),
            ("python3", ["--version"]),
            ("go", ["version"]),
            ("rustc", ["--version"]),
            ("cargo", ["--version"]),
            ("java", ["-version"]),
        ):
            p = shutil.which(name)
            if p:
                tool_futs.append(pool.submit(probe_tool, name, p, ver_args))

    listeners_fut = pool.submit(probe_listeners) if ("listeners" in want or "readiness" in want) else None
    db_fut = pool.submit(probe_database) if "database" in want else None

    components = listeners_fut.result() if listeners_fut is not None else []
    readiness_futs = [pool.submit(probe_http, comp) for comp in components[:8]] if "readiness" in want else []

    if boot_fut is not None:
        rc, out = boot_fut.result()
        if rc == 0:
            boot_id = out
    sw_version = sw_fut.result()
    if git_futs is not None:
        _, branch = git_futs[0].result()
        if branch == "HEAD":
            branch = ""
        _, commit = git_futs[1].result()
        _, st = git_futs[2].result()
        changed = len([l for l in st.splitlines() if l.strip()]) if st else 0
        checkout_commit = commit
        checkout = {"path": repo, "present": True, "branch": branch, "commit": commit, "changed": changed}
    toolchain = [f.result() for f in tool_futs]
    readiness = [r for r in (f.result() for f in readiness_futs) if r is not None]
    database = db_fut.result() if db_fut is not None else {"known": False, "mode": "unknown", "ready": False}

configuration = []
if "configuration" in want:
    role_file = "/etc/somewhere/role"
    if os.path.isfile(role_file):
        try:
            configuration.append({"name": "somewhere.role", "value": open(role_file, encoding="utf-8").read().strip(), "source": role_file})
        except Exception:
            pass

doc = {
    "schema": "sw.session-facts/1",
    "collected_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "identity": {"hostname": hostname, "boot_id": boot_id, "sw_version": sw_version},
    "toolchain": toolchain,
    "components": components,
    "database": database,
    "readiness": readiness,
    "configuration": configuration,
    "freshness": {"boot": boot_id},
    "groups": selected,
    "unchecked": ["client", "capabilities", "credentials"],
}
if checkout is not None:
    doc["checkout"] = checkout
    if checkout_commit:
        doc["freshness"]["checkout"] = checkout_commit
print(json.dumps(doc, separators=(",", ":")))
PY
fi
host=$(hostname 2>/dev/null || echo unknown)
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || sysctl -n kern.bootsessionuuid 2>/dev/null || echo "")
swv=""
if command -v somewhere >/dev/null 2>&1; then swv=$(somewhere --version 2>/dev/null | head -n 1); elif command -v sw >/dev/null 2>&1; then swv=$(sw --version 2>/dev/null | head -n 1); fi
printf '{"schema":"sw.session-facts/1","identity":{"hostname":"%s","boot_id":"%s","sw_version":"%s"},"toolchain":[],"components":[],"database":{"known":false,"mode":"unknown","ready":false},"readiness":[],"configuration":[],"groups":["identity"],"unchecked":["client","capabilities","credentials"]}\n' "$host" "$boot" "$swv"
"#;
