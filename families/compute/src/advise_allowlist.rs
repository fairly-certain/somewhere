//! Closed allowlists and token-safety predicates for [`crate::advise_sanitize`].

pub(crate) fn in_word_list(list: &str, tok: &str) -> bool {
    list.split_ascii_whitespace().any(|w| w == tok)
}

pub(crate) fn is_auth_scheme_word(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "bearer" | "basic" | "digest" | "token" | "oauth" | "apikey" | "customscheme"
    )
}

pub(crate) fn is_sensitive_token_word(tok: &str) -> bool {
    const WORDS: &str = "auth authorization bearer basic digest token tokens secret secrets pass \
        passwd password passwords pwd pat key keys apikey cred credential credentials cookie \
        cookies jwt oauth signature pem cert private";
    split_identifier_words(tok)
        .iter()
        .any(|word| in_word_list(WORDS, word))
}

fn split_identifier_words(tok: &str) -> Vec<String> {
    let chars: Vec<char> = tok.chars().collect();
    let mut words = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, words: &mut Vec<String>| {
        if !cur.is_empty() {
            words.push(std::mem::take(cur));
        }
    };
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_alphabetic() {
            flush(&mut cur, &mut words);
            continue;
        }
        if !cur.is_empty() && ch.is_uppercase() {
            let prev = chars[i - 1];
            if prev.is_lowercase()
                || (prev.is_uppercase() && chars.get(i + 1).is_some_and(|n| n.is_lowercase()))
            {
                flush(&mut cur, &mut words);
            }
        }
        for lc in ch.to_lowercase() {
            cur.push(lc);
        }
    }
    flush(&mut cur, &mut words);
    words
}

pub(crate) fn is_credential_like_token(tok: &str) -> bool {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "basic ",
        "bearer ",
        "digest ",
        "token ",
        "oauth ",
        "-----begin",
    ] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    has_cred_prefix(trimmed)
}

fn has_cred_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if i > 0
            && !matches!(
                bytes[i - 1],
                b'.' | b':' | b'=' | b',' | b'/' | b' ' | b'_' | b'-'
            )
        {
            continue;
        }
        let tail = &bytes[i..];
        if ["AKIA", "ASIA", "AIza", "eyJ", "dXNlc"]
            .iter()
            .any(|p| tail.starts_with(p.as_bytes()))
        {
            return true;
        }
        const CI_PREFIXES: &str = "ghp_ gho_ ghs_ ghu_ ghr_ github_pat_ glpat- glcbt- gloas- \
            glrt- sk_live_ sk_test_ pk_live_ pk_test_ rk_live_ rk_test_ sk-proj- sk-ant- hf_ \
            whsec_ hvs. hvb. pscale_tkn_ sbp_ lin_api_ dapi figd_ gsk_ r8_ tskey- ya29. npm_ \
            pypi- shpat_ shpca_ shpss_ dop_v1_ doo_v1_";
        if CI_PREFIXES
            .split_ascii_whitespace()
            .any(|p| starts_with_ci(tail, p.as_bytes()))
        {
            return true;
        }
        if tail.len() >= 15
            && starts_with_ci(tail, b"sk-")
            && tail[3..15].iter().all(u8::is_ascii_alphanumeric)
        {
            return true;
        }
        if tail.len() >= 5
            && starts_with_ci(tail, b"xox")
            && matches!(
                tail[3].to_ascii_lowercase(),
                b'b' | b'p' | b'a' | b'r' | b'e'
            )
            && tail[4] == b'-'
        {
            return true;
        }
    }
    false
}

fn starts_with_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

pub(crate) fn is_safe_executable(tok: &str) -> bool {
    const LIST: &str = "cargo cargo-nextest nextest go git forge docker podman env uv poetry pip \
        pip3 kubectl helm terraform tofu rustup make gmake just gradlew gradle mvnw mvn npm pnpm \
        yarn bun npx pnpx bunx playwright vitest jest pytest rspec xcodebuild swift dotnet mix \
        rake bundle sh bash zsh fish dash ash ksh echo printf ls cat head tail grep rg fd find \
        sed awk xargs sort uniq wc tee true false test sleep mkdir rm cp mv touch chmod tar gzip \
        unzip zip which rustc cc gcc clang g++ clang++ ld cmake ninja meson bazel buck2 tsc \
        eslint prettier biome ruff mypy pyright black flake8 python python3 node deno ruby java \
        javac kotlinc php composer elixir erl zig nix flutter dart curl http wget psql mysql \
        sqlite3 ssh scp rsync gh glab aws gcloud az jq yq";
    in_word_list(LIST, tok)
}

fn is_safe_build_identifier(tok: &str) -> bool {
    if tok.is_empty() || tok.len() > 48 {
        return false;
    }
    if is_sensitive_token_word(tok) || is_credential_like_token(tok) {
        return false;
    }
    if is_js_safe_script_verb(tok) || matches!(tok, "e2e" | "v1" | "v2") {
        return true;
    }
    is_safe_lower_word_ident(tok) || is_safe_lower_camel_ident(tok)
}

fn is_safe_lower_word_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if !first.is_ascii_lowercase() || !last.is_ascii_lowercase() {
        return false;
    }
    let mut prev_sep = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            prev_sep = false;
        } else if (b == b'_' || b == b'-') && !prev_sep {
            prev_sep = true;
        } else {
            return false;
        }
    }
    true
}

fn is_safe_lower_camel_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_lowercase() {
        i += 1;
    }
    if i == 0 || i == bytes.len() {
        return false;
    }
    while i < bytes.len() {
        if !bytes[i].is_ascii_uppercase() {
            return false;
        }
        i += 1;
        let seg = i;
        while i < bytes.len() && bytes[i].is_ascii_lowercase() {
            i += 1;
        }
        if i == seg {
            return false;
        }
    }
    true
}

fn is_safe_rel_dir(tok: &str) -> bool {
    if tok.is_empty()
        || tok.len() > 48
        || tok.starts_with('/')
        || tok.ends_with('/')
        || tok.contains("..")
        || tok.contains("//")
        || is_sensitive_token_word(tok)
        || is_credential_like_token(tok)
    {
        return false;
    }
    tok.split('/').all(is_safe_build_identifier)
}

fn is_safe_js_script_token(tok: &str) -> bool {
    if tok.is_empty() || is_sensitive_token_word(tok) || is_credential_like_token(tok) {
        return false;
    }
    match tok.split_once(':') {
        None => is_js_safe_script_verb(tok),
        Some((left, right)) => is_js_safe_script_verb(left) && is_safe_build_identifier(right),
    }
}

fn is_js_safe_script_verb(tok: &str) -> bool {
    const LIST: &str = "build check clean codegen dev e2e format lint preview start test \
        typecheck unit verify";
    in_word_list(LIST, tok)
}

pub(crate) fn allowlisted_tool_prefix(exe: &str, args: &[String]) -> Vec<String> {
    let mut kept = vec![exe.to_owned()];
    let base = exe.strip_prefix("./").unwrap_or(exe);
    match base {
        "cargo" => {
            const SUBS: &str = "audit bench build check clean clippy deny doc fix fmt fuzz \
                install metadata nextest run test tree update";
            let Some(sub) = args.first().filter(|s| in_word_list(SUBS, s)) else {
                return kept;
            };
            kept.push(sub.clone());
            let mut idx = 1usize;
            if sub == "nextest" && args.get(idx).is_some_and(|s| s == "run") {
                kept.push("run".to_owned());
                idx += 1;
            }
            while idx < args.len() && kept.len() < 4 {
                if !in_word_list("--workspace --all-targets --lib --bins", &args[idx]) {
                    break;
                }
                kept.push(args[idx].clone());
                idx += 1;
            }
        }
        "go" => {
            const SUBS: &str =
                "build clean doc env fmt generate list mod run test tool version vet";
            let Some(sub) = args.first().filter(|s| in_word_list(SUBS, s)) else {
                return kept;
            };
            kept.push(sub.clone());
            if sub == "mod"
                && let Some(sub2) = args
                    .get(1)
                    .filter(|s| in_word_list("download graph tidy verify why", s))
            {
                kept.push(sub2.clone());
            }
        }
        "git" => {
            const SUBS: &str = "apply branch checkout clean clone commit diff fetch init log \
                ls-files merge pull push rebase remote rev-parse show status switch tag worktree";
            let mut idx = 0usize;
            if args.first().is_some_and(|s| s == "-C") {
                let Some(dir) = args.get(1).filter(|d| is_safe_rel_dir(d)) else {
                    return kept;
                };
                kept.push("-C".to_owned());
                kept.push(dir.clone());
                idx = 2;
            }
            if kept.len() < 4
                && let Some(sub) = args.get(idx).filter(|s| in_word_list(SUBS, s))
            {
                kept.push(sub.clone());
            }
        }
        "forge" => {
            const SUBS: &str = "advise apply brief build check compute dev down exec fs gc list \
                machine mcp offload placement plan provider run smoke snapshot status targeted up \
                view";
            for arg in args.iter().take(2) {
                if kept.len() >= 4 || !in_word_list(SUBS, arg) {
                    break;
                }
                kept.push(arg.clone());
            }
        }
        "docker" | "podman" => {
            const SUBS: &str = "build compose images inspect logs ps pull rm run stop";
            let Some(sub) = args.first().filter(|s| in_word_list(SUBS, s)) else {
                return kept;
            };
            kept.push(sub.clone());
            if sub == "compose"
                && let Some(sub2) = args
                    .get(1)
                    .filter(|s| in_word_list("build down logs ps pull up", s))
            {
                kept.push(sub2.clone());
            }
        }
        "uv" | "poetry" | "pip" | "pip3" | "kubectl" | "helm" | "terraform" | "tofu" | "rustup" => {
            const SUBS: &str = "build check diff export get install lint lock plan pytest run \
                status sync template test validate venv version";
            if let Some(sub) = args.first().filter(|s| in_word_list(SUBS, s)) {
                kept.push(sub.clone());
            }
        }
        "make" | "gmake" | "just" => {
            let mut used_dash_c = false;
            let mut targets = 0usize;
            let mut i = 0usize;
            while i < args.len() && kept.len() < 4 {
                let tok = &args[i];
                if tok == "-C" && !used_dash_c {
                    let Some(dir) = args.get(i + 1).filter(|d| is_safe_rel_dir(d)) else {
                        break;
                    };
                    if kept.len() + 2 > 4 {
                        break;
                    }
                    kept.push("-C".to_owned());
                    kept.push(dir.clone());
                    used_dash_c = true;
                    i += 2;
                    continue;
                }
                if targets >= 2 || !is_safe_build_identifier(tok) {
                    break;
                }
                kept.push(tok.clone());
                targets += 1;
                i += 1;
            }
        }
        "gradlew" | "gradle" | "mvnw" | "mvn" => {
            for tok in args.iter().take(2) {
                if kept.len() >= 4 || !is_safe_build_identifier(tok) {
                    break;
                }
                kept.push(tok.clone());
            }
        }
        "npm" | "pnpm" | "yarn" | "bun" | "npx" | "pnpx" | "bunx" => {
            if let Some(first) = args.first() {
                if in_word_list("dlx exec run", first) {
                    kept.push(first.clone());
                    if let Some(second) = args.get(1).filter(|s| is_safe_js_script_token(s)) {
                        kept.push(second.clone());
                    }
                } else if in_word_list("audit ci install", first) || is_safe_js_script_token(first)
                {
                    kept.push(first.clone());
                }
            }
        }
        "playwright" | "vitest" | "jest" | "pytest" | "rspec" | "xcodebuild" | "swift"
        | "dotnet" | "mix" | "rake" | "bundle" => {
            if let Some(sub) = args
                .first()
                .filter(|s| in_word_list("build check compile exec run test", s))
            {
                kept.push(sub.clone());
            }
        }
        _ => {}
    }
    kept
}
