//! Pure POSIX Git probe script and output parser (edges.md, Track E1).

use std::collections::BTreeSet;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_claims::{Cardinality, ClaimObject, Reference, Subject, object_key};

use super::vocabulary::CLAIM_STALE_SECONDS;
pub use super::vocabulary::vocabulary;

/// One structured diagnostic emitted when a guest Git probe encounters an error instead of
/// silently reporting a broken checkout as clean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeDiagnostic {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout: Option<String>,
    pub operation: String,
    pub detail: String,
}

/// Detailed result of parsing [`GIT_PROBE_SCRIPT`] stdout.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParsedProbe {
    pub claims: Vec<Value>,
    pub claim_subjects: Vec<String>,
    pub errors: Vec<ProbeDiagnostic>,
}

/// Single POSIX shell probe run inside a guest via `Executor::run`.
/// Accepts one or more candidate workspace root directories as positional arguments (`$@`),
/// deduplicates discovered repositories by canonical path, and emits tab-separated records for
/// every Git clone, worktree, branch, dirty count, ahead/behind count, and explicit `ERR`
/// diagnostics whenever `git status` or `git worktree list` fails.
pub const GIT_PROBE_SCRIPT: &str = r#"
seen_repos=""
for raw_root in "$@"; do
  root="$raw_root"
  case "$root" in
    '$HOME'/*) root="$HOME/${root#\$HOME/}" ;;
    '~'/*) root="$HOME/${root#\~/}" ;;
  esac
  [ -d "$root" ] || continue
  find "$root" -maxdepth 4 -type d -name .git 2>/dev/null | sort | while IFS= read -r gitdir; do
    repo="${gitdir%/.git}"
    canon=$(cd "$repo" 2>/dev/null && pwd -P)
    [ -n "$canon" ] || canon="$repo"
    case "
$seen_repos
" in
      *"
$canon
"*) continue ;;
    esac
    seen_repos="$seen_repos
$canon"
    rel="${repo#"$root"/}"
    if [ "$rel" = "$repo" ] || [ "$rel" = "." ]; then
      rel="$(basename "$canon")"
    fi
    printf 'CLONE\t%s\n' "$rel"
    wt_path=""
    wt_head=""
    wt_branch=""
    emit_wt() {
      [ -n "$wt_path" ] || return 0
      if [ "$wt_path" = "$repo" ]; then
        admin="main"
      elif [ -f "$wt_path/.git" ]; then
        gd=$(sed -n 's/^gitdir:[[:space:]]*//p' "$wt_path/.git" | head -n 1)
        admin=$(basename "${gd%/}")
        [ -n "$admin" ] || admin=$(basename "$wt_path")
      else
        admin=$(basename "$wt_path")
      fi
      printf 'WT\t%s\t%s\t%s\t%s\n' "$admin" "$wt_path" "$wt_head" "$wt_branch"
      if status_out=$(git -C "$wt_path" status --porcelain 2>&1); then
        if [ -z "$status_out" ]; then
          dirty=0
        else
          dirty=$(printf '%s\n' "$status_out" | wc -l | tr -d ' ')
        fi
        printf 'DIRTY\t%s\t%s\n' "$admin" "$dirty"
      else
        err_msg=$(printf '%s' "$status_out" | tr '\r\n\t' '   ' | cut -c1-240)
        printf 'ERR\t%s\tgit_status\t%s\n' "$admin" "${err_msg:-git status failed}"
      fi
      if [ -n "$wt_branch" ]; then
        ab=$(git -C "$wt_path" rev-list --left-right --count '@{u}...HEAD' 2>/dev/null || true)
        if [ -n "$ab" ]; then
          set -- $ab
          printf 'AB\t%s\t%s\t%s\n' "$admin" "${1:-0}" "${2:-0}"
        fi
      fi
    }
    if wt_out=$(git -C "$repo" worktree list --porcelain 2>&1); then
      while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
          worktree\ *)
            emit_wt
            wt_path="${line#worktree }"
            wt_head=""
            wt_branch=""
            ;;
          HEAD\ *)
            wt_head="${line#HEAD }"
            ;;
          branch\ refs/heads/*)
            wt_branch="${line#branch refs/heads/}"
            ;;
          detached)
            wt_branch=""
            ;;
          "")
            emit_wt
            wt_path=""
            wt_head=""
            wt_branch=""
            ;;
        esac
      done <<EOF
$wt_out
EOF
      emit_wt
    else
      err_msg=$(printf '%s' "$wt_out" | tr '\r\n\t' '   ' | cut -c1-240)
      printf 'ERR\tmain\tgit_worktree_list\t%s\n' "${err_msg:-git worktree list failed}"
    fi
    git -C "$repo" for-each-ref --format='BRANCH	%(refname:short)	%(upstream:short)' refs/heads 2>/dev/null || true
  done
done
"#;

/// Extracts an uppercase tracker key (e.g. `INT-9243`) from a branch name, if present.
pub fn match_issue_key(branch: &str) -> Option<String> {
    for part in branch.split(['/', '_', ' ']) {
        let upper = part.to_ascii_uppercase();
        let Some((prefix, rest)) = upper.split_once('-') else {
            continue;
        };
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if (2..=10).contains(&prefix.len())
            && prefix.chars().all(|c| c.is_ascii_uppercase())
            && !digits.is_empty()
        {
            return Some(format!("{prefix}-{digits}"));
        }
    }
    None
}

struct Emit<'a> {
    claims: &'a mut Vec<Value>,
    subjects: &'a mut BTreeSet<String>,
    now: Timestamp,
}

impl Emit<'_> {
    fn push(
        &mut self,
        subject: &str,
        claim_type: &str,
        cardinality: Cardinality,
        object: ClaimObject,
        derived: bool,
    ) {
        let Ok(sub) = Subject::new(subject) else {
            return;
        };
        let Ok(obj_key) = object_key(&object) else {
            return;
        };
        let stale_at = self
            .now
            .checked_add(SignedDuration::from_secs(CLAIM_STALE_SECONDS as i64))
            .ok();
        self.subjects.insert(sub.as_str().to_owned());
        let mut row = json!({
            "subject": sub.as_str(),
            "resource": sub.resource(),
            "type": claim_type,
            "cardinality": cardinality,
            "object": object,
            "object_key": obj_key,
            "observed_at": self.now,
            "derived": derived,
        });
        if let (Some(stale), Some(obj)) = (stale_at, row.as_object_mut()) {
            obj.insert("stale_at".into(), json!(stale));
        }
        self.claims.push(row);
    }
}

/// Parses [`GIT_PROBE_SCRIPT`] stdout for `machine_resource` into `(claims, claim_subjects)`.
pub fn parse_probe(
    machine_resource: &str,
    stdout: &str,
    now: Timestamp,
) -> (Vec<Value>, Vec<String>) {
    let parsed = parse_probe_detailed(machine_resource, stdout, now);
    (parsed.claims, parsed.claim_subjects)
}

/// Parses [`GIT_PROBE_SCRIPT`] stdout for `machine_resource`, returning claims, subjects, and
/// explicit [`ProbeDiagnostic`] errors surfaced from failed `git status` / `git worktree` calls.
pub fn parse_probe_detailed(machine_resource: &str, stdout: &str, now: Timestamp) -> ParsedProbe {
    let mut claims = Vec::new();
    let mut subjects = BTreeSet::new();
    let mut errors = Vec::new();
    subjects.insert(machine_resource.to_owned());
    let mut emit = Emit {
        claims: &mut claims,
        subjects: &mut subjects,
        now,
    };

    let mut current_clone: Option<String> = None;
    let mut current_rel: Option<String> = None;
    for raw in stdout.lines() {
        let fields: Vec<&str> = raw.split('\t').collect();
        match fields.first().copied() {
            Some("CLONE") if fields.len() >= 2 => {
                let rel = fields[1].trim_matches('/');
                if rel.is_empty() {
                    current_clone = None;
                    current_rel = None;
                    continue;
                }
                let clone_sub = format!("{machine_resource}/repo/{rel}");
                if let Ok(target) = Subject::new(clone_sub.clone()) {
                    emit.push(
                        machine_resource,
                        "contains",
                        Cardinality::Many,
                        ClaimObject::subject(target),
                        false,
                    );
                    emit.subjects.insert(clone_sub.clone());
                    current_clone = Some(clone_sub);
                    current_rel = Some(rel.to_owned());
                }
            }
            Some("WT") if fields.len() >= 5 => {
                let Some(clone_sub) = &current_clone else {
                    continue;
                };
                let (admin, path, head, branch) = (
                    fields[1].trim(),
                    fields[2].trim(),
                    fields[3].trim(),
                    fields[4].trim(),
                );
                if admin.is_empty() {
                    continue;
                }
                let co_sub = format!("{clone_sub}/checkout/{admin}");
                if let Ok(target) = Subject::new(co_sub.clone()) {
                    emit.push(
                        clone_sub,
                        "contains",
                        Cardinality::Many,
                        ClaimObject::subject(target),
                        false,
                    );
                }
                if !path.is_empty() {
                    emit.push(
                        &co_sub,
                        "path",
                        Cardinality::One,
                        ClaimObject::value(json!(path)),
                        false,
                    );
                }
                let checked_target = if !branch.is_empty() {
                    format!("{clone_sub}/branch/{branch}")
                } else if !head.is_empty() {
                    format!("{clone_sub}/commit/{head}")
                } else {
                    continue;
                };
                if let Ok(target) = Subject::new(checked_target) {
                    emit.push(
                        &co_sub,
                        "checked_out",
                        Cardinality::One,
                        ClaimObject::subject(target),
                        false,
                    );
                }
            }
            Some("DIRTY") if fields.len() >= 3 => {
                let Some(clone_sub) = &current_clone else {
                    continue;
                };
                if let Ok(count) = fields[2].trim().parse::<u64>() {
                    let co_sub = format!("{clone_sub}/checkout/{}", fields[1].trim());
                    emit.push(
                        &co_sub,
                        "dirty",
                        Cardinality::One,
                        ClaimObject::value(json!(count)),
                        false,
                    );
                }
            }
            Some("AB") if fields.len() >= 4 => {
                let Some(clone_sub) = &current_clone else {
                    continue;
                };
                let co_sub = format!("{clone_sub}/checkout/{}", fields[1].trim());
                if let Ok(behind) = fields[2].trim().parse::<u64>() {
                    emit.push(
                        &co_sub,
                        "behind",
                        Cardinality::One,
                        ClaimObject::value(json!(behind)),
                        false,
                    );
                }
                if let Ok(ahead) = fields[3].trim().parse::<u64>() {
                    emit.push(
                        &co_sub,
                        "ahead",
                        Cardinality::One,
                        ClaimObject::value(json!(ahead)),
                        false,
                    );
                }
            }
            Some("BRANCH") if fields.len() >= 2 => {
                let Some(clone_sub) = &current_clone else {
                    continue;
                };
                let branch = fields[1].trim();
                let upstream = fields.get(2).copied().unwrap_or_default().trim();
                if branch.is_empty() {
                    continue;
                }
                let br_sub = format!("{clone_sub}/branch/{branch}");
                if let Ok(target) = Subject::new(br_sub.clone()) {
                    emit.push(
                        clone_sub,
                        "contains",
                        Cardinality::Many,
                        ClaimObject::subject(target),
                        false,
                    );
                }
                if !upstream.is_empty()
                    && let Ok(reference) = Reference::new("codehost", upstream)
                {
                    emit.push(
                        &br_sub,
                        "tracks",
                        Cardinality::One,
                        ClaimObject::reference(reference),
                        false,
                    );
                }
                if let Some(issue) = match_issue_key(branch)
                    && let Ok(reference) = Reference::new("youtrack", issue)
                {
                    emit.push(
                        &br_sub,
                        "implements.matched",
                        Cardinality::Many,
                        ClaimObject::reference(reference),
                        true,
                    );
                }
            }
            Some("ERR") if fields.len() >= 4 => {
                let admin = fields[1].trim();
                let operation = fields[2].trim();
                let detail = fields[3..].join("\t").trim().to_owned();
                errors.push(ProbeDiagnostic {
                    machine: machine_resource.to_owned(),
                    repo: current_rel.clone(),
                    checkout: (!admin.is_empty()).then(|| admin.to_owned()),
                    operation: if operation.is_empty() {
                        "git_probe".into()
                    } else {
                        operation.to_owned()
                    },
                    detail: if detail.is_empty() {
                        "git probe command failed".into()
                    } else {
                        detail
                    },
                });
            }
            _ => {}
        }
    }

    ParsedProbe {
        claims,
        claim_subjects: subjects.into_iter().collect(),
        errors,
    }
}
