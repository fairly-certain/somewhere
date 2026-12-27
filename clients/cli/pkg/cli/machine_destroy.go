package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// guestDestroyProbeScript inspects git repositories and workspace files directly on the
// guest using POSIX sh and git across:
//   - /workspace (where `sw up` syncs by default) and the optional SOMEWHERE_WORKSPACE_ROOT,
//   - any explicit checkout roots passed in "$@" (active `workspace.checkout` claims and
//     matched project manifest workdirs),
//   - standard $HOME workspace roots ($HOME/workspace, $HOME/projects, $HOME/stack,
//     $HOME/repos, $HOME/code, $HOME/src, $HOME/work), and
//   - git repositories directly under $HOME ($HOME/.git and $HOME/*/.git).
//
// It has zero dependency on any companion binary and fails closed whenever a workspace
// directory or claimed checkout root cannot be read or traversed, is missing when claimed,
// or contains files that cannot be verified as clean, unstashed, and pushed.
const guestDestroyProbeScript = `set -u
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n\r' '  '
}

repos_json=""
repos_sep=""
uninspected_json=""
uninspected_sep=""

display_path() {
  case "$1" in
    "$HOME") printf '.' ;;
    "$HOME"/*) printf '%s' "${1#"$HOME/"}" ;;
    *) printf '%s' "$1" ;;
  esac
}

add_uninspected() {
  p=$(json_escape "$1")
  d=$(json_escape "$2")
  uninspected_json="${uninspected_json}${uninspected_sep}{\"path\":\"${p}\",\"detail\":\"${d}\"}"
  uninspected_sep=","
}

add_repo() {
  p=$(json_escape "$1")
  ch="$2"
  un="$3"
  st="$4"
  cm=$(json_escape "$5")
  repos_json="${repos_json}${repos_sep}{\"path\":\"${p}\",\"present\":true,\"changed\":${ch},\"unpushed\":${un},\"stashed\":${st},\"commit\":\"${cm}\"}"
  repos_sep=","
}

probe_tmp_root=""
for cand_tmp in "${TMPDIR:-}" /tmp /dev/shm; do
  [ -n "$cand_tmp" ] || continue
  cand_tmp="${cand_tmp%/}"
  [ -n "$cand_tmp" ] || cand_tmp="/"
  if [ -d "$cand_tmp" ] && probe_tmp_root=$(mktemp -d "${cand_tmp%/}/sw-destroy-probe.XXXXXX" 2>/dev/null); then
    if mkdir -p "$probe_tmp_root/res" 2>/dev/null &&
      : > "$probe_tmp_root/candidates" 2>/dev/null &&
      : > "$probe_tmp_root/scan_roots" 2>/dev/null &&
      : > "$probe_tmp_root/repos" 2>/dev/null &&
      : > "$probe_tmp_root/roots" 2>/dev/null &&
      : > "$probe_tmp_root/seen_repos" 2>/dev/null &&
      : > "$probe_tmp_root/raw" 2>/dev/null &&
      : > "$probe_tmp_root/err" 2>/dev/null; then
      break
    fi
    rm -rf "$probe_tmp_root" 2>/dev/null || true
  fi
  probe_tmp_root=""
done
if [ -z "$probe_tmp_root" ]; then
  add_uninspected "" "cannot create temporary directory in guest (read-only or unavailable filesystem)"
  printf '{"repositories":[],"workspace_absent":false,"uninspected":[%s]}\n' "$uninspected_json"
  exit 0
fi
trap 'rm -rf "$probe_tmp_root"' EXIT
tmp_candidates="$probe_tmp_root/candidates"
tmp_scan_roots="$probe_tmp_root/scan_roots"
tmp_repos="$probe_tmp_root/repos"
tmp_roots="$probe_tmp_root/roots"
tmp_seen_repos="$probe_tmp_root/seen_repos"
tmp_raw="$probe_tmp_root/raw"
tmp_err="$probe_tmp_root/err"
tmp_res_dir="$probe_tmp_root/res"

default_root="$1"
shift

add_candidate() {
  c="$1"
  [ -n "$c" ] || return 0
  if [ "$c" != "/" ]; then
    c="${c%/}"
  fi
  printf '%s\n' "$c" >> "$tmp_candidates"
}

has_content=0

# 1. Explicit expected checkout roots from active workspace.checkout claims / matched manifest.
for req_root in "$@"; do
  [ -n "$req_root" ] || continue
  if [ "$req_root" != "/" ]; then
    req_root="${req_root%/}"
  fi
  rel=$(display_path "$req_root")
  if [ ! -e "$req_root" ] && [ ! -L "$req_root" ]; then
    has_content=1
    add_uninspected "$rel" "claimed checkout directory is missing in guest"
    continue
  fi
  add_candidate "$req_root"
done

# 2. Default sw up workspace root (/workspace) and standard $HOME workspace roots.
add_candidate "$default_root"
add_candidate "${SOMEWHERE_WORKSPACE_ROOT:-}"
for std_root in "$HOME/workspace" "$HOME/projects" "$HOME/stack" "$HOME/repos" "$HOME/code" "$HOME/src" "$HOME/work"; do
  add_candidate "$std_root"
done

# 3. Git repositories directly at $HOME or $HOME/<repo> (without flagging standard dotfiles).
if [ -e "$HOME/.git" ] || [ -L "$HOME/.git" ]; then
  add_candidate "$HOME"
fi
for d in "$HOME"/*; do
  [ -e "$d" ] || [ -L "$d" ] || continue
  if [ -e "$d/.git" ] || [ -L "$d/.git" ]; then
    add_candidate "$d"
  fi
done

# Deduplicate exact candidate paths while preserving discovery order.
: > "$tmp_scan_roots"
while IFS= read -r cand; do
  [ -n "$cand" ] || continue
  already=0
  while IFS= read -r prev; do
    [ -n "$prev" ] || continue
    if [ "$cand" = "$prev" ]; then
      already=1
      break
    fi
  done < "$tmp_scan_roots"
  if [ "$already" -eq 0 ]; then
    printf '%s\n' "$cand" >> "$tmp_scan_roots"
  fi
done < "$tmp_candidates"

while IFS= read -r root; do
  [ -n "$root" ] || continue
  if [ -e "$root" ] || [ -L "$root" ]; then
    rel=$(display_path "$root")
    if [ ! -d "$root" ] || [ -L "$root" ] || [ ! -r "$root" ] || [ ! -x "$root" ]; then
      has_content=1
      add_uninspected "$rel" "workspace directory exists but cannot be read or traversed"
      continue
    fi
    : > "$tmp_raw"
    : > "$tmp_err"
    find_rc=0
    find "$root" -mindepth 1 -maxdepth 1 >"$tmp_raw" 2>"$tmp_err" || find_rc=$?
    if [ "$find_rc" -ne 0 ] || [ -s "$tmp_err" ]; then
      has_content=1
      add_uninspected "$rel" "workspace directory exists but cannot be read or traversed"
    elif [ -s "$tmp_raw" ]; then
      has_content=1
    fi
  fi
done < "$tmp_scan_roots"

if [ "$has_content" -eq 0 ]; then
  printf '{"repositories":[],"workspace_absent":true}\n'
  exit 0
fi

if ! command -v git >/dev/null 2>&1; then
  add_uninspected "" "git is not available in the guest to inspect existing workspace directories"
  printf '{"repositories":[],"workspace_absent":false,"uninspected":[%s]}\n' "$uninspected_json"
  exit 0
fi

is_repo_or_inside() {
  p="$1"
  while IFS= read -r r; do
    [ -n "$r" ] || continue
    case "$p" in
      "$r"|"$r"/*) return 0 ;;
    esac
  done < "$tmp_roots"
  return 1
}

is_repo_ancestor() {
  p="$1"
  while IFS= read -r r; do
    [ -n "$r" ] || continue
    case "$r" in
      "$p"/*) return 0 ;;
    esac
  done < "$tmp_roots"
  return 1
}

is_managed_entry() {
  root_dir="$1"
  entry="$2"
  manifest="$root_dir/.somewhere-managed"
  [ -f "$manifest" ] && [ ! -L "$manifest" ] && [ -r "$manifest" ] || return 1
  if [ "$entry" = "$manifest" ]; then
    return 0
  fi
  sub="${entry#"$root_dir/"}"
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    case "$line" in
      ""|\#*) continue ;;
    esac
    line="${line%/}"
    case "$sub" in
      "$line"|"$line"/*) return 0 ;;
    esac
  done < "$manifest"
  return 1
}

scan_non_git() {
  scan_root="$1"
  dir="$2"
  if [ ! -r "$dir" ] || [ ! -x "$dir" ]; then
    rel=$(display_path "$dir")
    add_uninspected "$rel" "workspace directory exists but cannot be read or traversed"
    return
  fi
  if is_repo_or_inside "$dir"; then
    return
  fi
  for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    if is_repo_or_inside "$entry" || is_managed_entry "$scan_root" "$entry"; then
      continue
    fi
    if [ -d "$entry" ] && [ ! -L "$entry" ] && is_repo_ancestor "$entry"; then
      scan_non_git "$scan_root" "$entry"
    else
      rel=$(display_path "$entry")
      add_uninspected "$rel" "workspace contains non-git file or directory that cannot be verified as backed up"
    fi
  done
}

: > "$tmp_seen_repos"
while IFS= read -r root; do
  [ -n "$root" ] || continue
  [ -d "$root" ] && [ ! -L "$root" ] && [ -r "$root" ] && [ -x "$root" ] || continue
  : > "$tmp_raw"
  : > "$tmp_err"
  find_rc=0
  find "$root" -mindepth 1 -maxdepth 1 >"$tmp_raw" 2>"$tmp_err" || find_rc=$?
  if [ "$find_rc" -ne 0 ] || [ -s "$tmp_err" ] || [ ! -s "$tmp_raw" ]; then
    continue
  fi
  : > "$tmp_repos"
  : > "$tmp_roots"
  : > "$tmp_raw"
  : > "$tmp_err"
  find_rc=0
  find "$root" \( -name node_modules -o -name target \) -prune -o \( -name .git -print -prune \) >"$tmp_raw" 2>"$tmp_err" || find_rc=$?
  if [ "$find_rc" -ne 0 ] || [ -s "$tmp_err" ]; then
    rel=$(display_path "$root")
    add_uninspected "$rel" "workspace directory contains unreadable subdirectories or files that could not be inspected"
  fi
  sort -u "$tmp_raw" > "$tmp_repos"
  if [ ! -s "$tmp_repos" ]; then
    if [ "$find_rc" -eq 0 ] && [ ! -s "$tmp_err" ]; then
      rel=$(display_path "$root")
      add_uninspected "$rel" "workspace directory contains non-git files that cannot be verified as backed up"
    fi
    continue
  fi
  while IFS= read -r gitpath; do
    [ -n "$gitpath" ] || continue
    dirname "$gitpath"
  done < "$tmp_repos" | sort -u > "$tmp_roots"

  # Inspect any loose files or non-git directories sitting beside discovered git repos.
  if [ "$root" != "$HOME" ]; then
    scan_non_git "$root" "$root"
  fi

  while IFS= read -r repo; do
    [ -n "$repo" ] || continue
    if grep -Fxq -- "$repo" "$tmp_seen_repos" 2>/dev/null; then
      continue
    fi
    printf '%s\n' "$repo" >> "$tmp_seen_repos"
  done < "$tmp_roots"
done < "$tmp_scan_roots"

inspect_worker='
  res_dir="$1"
  home_dir="$2"
  item="$3"
  idx="${item%% *}"
  repo="${item#* }"

  case "$repo" in
    "$home_dir") rel="." ;;
    "$home_dir"/*) rel="${repo#"$home_dir/"}" ;;
    *) rel="$repo" ;;
  esac

  json_escape() {
    printf "%s" "$1" | sed -e "s/\\\\/\\\\\\\\/g" -e "s/\"/\\\\\"/g" -e "s/	/\\\\t/g" | tr "\n\r" "  "
  }

  write_uninspected() {
    p=$(json_escape "$1")
    d=$(json_escape "$2")
    printf "{\"path\":\"%s\",\"detail\":\"%s\"}" "$p" "$d" > "$res_dir/$idx.err"
  }

  w_err="$res_dir/$idx.stderr"
  : > "$w_err"
  if ! status_out=$(git -C "$repo" status --porcelain --untracked-files=all 2>"$w_err") || [ -s "$w_err" ]; then
    rm -f "$w_err"
    write_uninspected "$rel" "git status failed while inspecting repository"
    exit 0
  fi
  rm -f "$w_err"
  changed=0
  if [ -n "$status_out" ]; then
    changed=$(printf "%s\n" "$status_out" | wc -l | tr -d " ")
  fi
  stashed=0
  if git -C "$repo" rev-parse --verify refs/stash >/dev/null 2>&1; then
    if ! stash_out=$(git -C "$repo" rev-list --walk-reflogs --count refs/stash 2>/dev/null); then
      write_uninspected "$rel" "git rev-list failed while checking stashes"
      exit 0
    fi
    stashed=$(printf "%s" "$stash_out" | tr -d " \n")
    [ -n "$stashed" ] || stashed=0
  fi
  unpushed=0
  commit=""
  if git -C "$repo" rev-parse --verify HEAD >/dev/null 2>&1; then
    commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || true)
  fi
  has_branches=0
  if [ -n "$(git -C "$repo" for-each-ref --count=1 --format=x refs/heads 2>/dev/null)" ]; then
    has_branches=1
  fi
  if [ "$has_branches" -eq 1 ] || [ -n "$commit" ]; then
    has_remotes=0
    if [ -n "$(git -C "$repo" for-each-ref --count=1 --format=x refs/remotes 2>/dev/null)" ]; then
      has_remotes=1
    fi
    if [ "$has_remotes" -eq 1 ]; then
      if [ -n "$commit" ]; then
        if ! unpushed_out=$(git -C "$repo" rev-list --count --branches HEAD --not --remotes 2>/dev/null); then
          write_uninspected "$rel" "git rev-list failed while checking unpushed commits"
          exit 0
        fi
      else
        if ! unpushed_out=$(git -C "$repo" rev-list --count --branches --not --remotes 2>/dev/null); then
          write_uninspected "$rel" "git rev-list failed while checking unpushed commits"
          exit 0
        fi
      fi
    else
      if [ -n "$commit" ]; then
        if ! unpushed_out=$(git -C "$repo" rev-list --count --branches HEAD 2>/dev/null); then
          write_uninspected "$rel" "git rev-list failed while checking unpushed commits"
          exit 0
        fi
      else
        if ! unpushed_out=$(git -C "$repo" rev-list --count --branches 2>/dev/null); then
          write_uninspected "$rel" "git rev-list failed while checking unpushed commits"
          exit 0
        fi
      fi
    fi
    unpushed=$(printf "%s" "$unpushed_out" | tr -d " \n")
    [ -n "$unpushed" ] || unpushed=0
  fi
  p=$(json_escape "$rel")
  cm=$(json_escape "$commit")
  printf "{\"path\":\"%s\",\"present\":true,\"changed\":%s,\"unpushed\":%s,\"stashed\":%s,\"commit\":\"%s\"}" "$p" "$changed" "$unpushed" "$stashed" "$cm" > "$res_dir/$idx.repo"
'

if [ -s "$tmp_seen_repos" ]; then
  if printf 'a\0' | xargs -0 -P 2 -n 1 true >/dev/null 2>&1; then
    idx=0
    while IFS= read -r repo; do
      [ -n "$repo" ] || continue
      idx=$((idx + 1))
      printf '%06d %s\0' "$idx" "$repo"
    done < "$tmp_seen_repos" | xargs -0 -P 8 -n 1 sh -c "$inspect_worker" _ "$tmp_res_dir" "$HOME"
  else
    idx=0
    while IFS= read -r repo; do
      [ -n "$repo" ] || continue
      idx=$((idx + 1))
      sh -c "$inspect_worker" _ "$tmp_res_dir" "$HOME" "$(printf '%06d %s' "$idx" "$repo")"
    done < "$tmp_seen_repos"
  fi
  for f in "$tmp_res_dir"/*.repo; do
    [ -f "$f" ] || continue
    repos_json="${repos_json}${repos_sep}$(cat "$f")"
    repos_sep=","
  done
  for f in "$tmp_res_dir"/*.err; do
    [ -f "$f" ] || continue
    uninspected_json="${uninspected_json}${uninspected_sep}$(cat "$f")"
    uninspected_sep=","
  done
fi

printf '{"repositories":[%s],"workspace_absent":false,"uninspected":[%s]}\n' "$repos_json" "$uninspected_json"
`

type guestDestroyRepo struct {
	Path     string `json:"path"`
	Present  bool   `json:"present"`
	Changed  int    `json:"changed"`
	Unpushed int    `json:"unpushed,omitempty"`
	Stashed  int    `json:"stashed,omitempty"`
	Commit   string `json:"commit,omitempty"`
}

type guestDestroyIssue struct {
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail"`
}

type guestDestroyProbe struct {
	Repositories    []guestDestroyRepo  `json:"repositories"`
	WorkspaceAbsent bool                `json:"workspace_absent"`
	Uninspected     []guestDestroyIssue `json:"uninspected,omitempty"`
}

func newMachineDestroy(options *globalOptions, daemon daemonPaths) *cobra.Command {
	destroyOptions := cliDestroyOptions{}
	var (
		host      string
		planOnly  bool
		applyPlan string
	)
	command := &cobra.Command{
		Use: "destroy <name>", Short: "Analyze and destroy one exact development machine through swd", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			expectedPlanHash, err := validatePlanFlags(cmd, planOnly, applyPlan)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}

			progress := newTTYProgress(cmd, options.format)
			defer progress.Clear()

			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			localHost := localHostName(options.config)
			skipProbe := destroyOptions.Force && destroyOptions.Yes && !planOnly && expectedPlanHash == "" && !destroyOptions.DryRun
			progress.Phase(1, 2, "Analyzing workspace safety for "+args[0])
			analysis, row, err := analyzeDaemonDestructionWithOptions(cmd.Context(), access, localHost, args[0], host, skipProbe, destroyOptions.Force)
			progress.Clear()
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			ctxClient := access.client
			if strings.TrimSpace(ctxClient.contextName) == "" && strings.TrimSpace(access.contextName) != "" {
				ctxClient.contextName = access.contextName
			}
			rerunCtx := hintContextFor(cmd, ctxClient)
			rerunTarget := machineDestroyTarget(args[0], row)
			if planOnly || expectedPlanHash != "" {
				plan, replanCmd, planErr := buildMachineDestroyPlan(cmd, args[0], host, destroyOptions.Force, row, analysis)
				if planErr != nil {
					return printRefusal(cmd, options.format, planErr)
				}
				if planOnly {
					return renderMutationPlan(cmd, options.format, plan)
				}
				if err := verifyPlanHash(plan, expectedPlanHash, replanCmd); err != nil {
					return printRefusal(cmd, options.format, err)
				}
				destroyOptions.Yes = true
			}
			result := cliDestroyResult{Analysis: analysis, DryRun: destroyOptions.DryRun}
			protectedErr := checkProtectedDestruction(analysis)
			if destroyOptions.Yes || destroyOptions.DryRun {
				var gateErr error
				switch {
				case protectedErr != nil:
					gateErr = protectedErr
				case len(analysis.Issues) > 0 && !destroyOptions.Force:
					var hint, nextCmd string
					if destroyOptions.DryRun {
						nextCmd = machineDestroyRerunCommandWithOptions(cmd, rerunCtx, rerunTarget, host, true, false, true)
						hint = fmt.Sprintf("Dry-run detected safety issues. Preserve the reported work, re-run `%s` to preview with --force, or pass --force --yes only when you intend to delete the machine.", nextCmd)
					} else {
						nextCmd = machineDestroyRerunCommandWithOptions(cmd, rerunCtx, rerunTarget, host, false, false, true)
						forceYesCmd := machineDestroyRerunCommand(cmd, rerunCtx, rerunTarget, host, true)
						hint = fmt.Sprintf("Preserve the reported work, or re-run with `%s` only after reviewing every issue.", forceYesCmd)
					}
					gateErr = clierror.New("SW_MACHINE_UNSAFE", "refusing to destroy machine because safety checks failed").
						WithHint(hint).
						WithNextCommand(nextCmd).
						WithDetails(analysis)
				case !destroyOptions.DryRun:
					progress.Phase(2, 2, "Deleting machine "+analysis.Machine)
					credsRemoved, delErr := deleteDaemonMachine(cmd.Context(), access, row, destroyOptions.Force)
					progress.Clear()
					if delErr != nil {
						gateErr = delErr
					} else {
						result.Deleted = true
						result.CredentialsRemoved = credsRemoved
					}
				}
				if gateErr != nil && (encodedData(options.format) || options.format == output.JSONL) {
					return printRefusal(cmd, options.format, gateErr)
				}
				if renderErr := renderDestruction(cmd, options.format, result); renderErr != nil {
					return renderErr
				}
				return gateErr
			}
			isStructuredErr := encodedData(options.format) || options.format == output.JSONL
			if !isStructuredErr {
				if err := renderAnalysis(cmd, options.format, analysis); err != nil {
					return err
				}
			}
			if protectedErr != nil {
				return printRefusal(cmd, options.format, protectedErr)
			}
			if len(analysis.Issues) > 0 && !destroyOptions.Force {
				nextCmd := machineDestroyRerunCommandWithOptions(cmd, rerunCtx, rerunTarget, host, false, false, true)
				forceYesCmd := machineDestroyRerunCommand(cmd, rerunCtx, rerunTarget, host, true)
				return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_UNSAFE", "refusing to destroy machine because safety checks failed").
					WithHint(fmt.Sprintf("Preserve the reported work, or re-run with `%s` only after reviewing every issue.", forceYesCmd)).
					WithNextCommand(nextCmd).
					WithDetails(analysis))
			}
			confirmNextCmd := machineDestroyRerunCommand(cmd, rerunCtx, rerunTarget, host, destroyOptions.Force)
			confirmHint := machineDestroyRerunHint(cmd, rerunCtx, rerunTarget, host, destroyOptions.Force)
			if len(analysis.Issues) > 0 {
				forceYesCmd := machineDestroyRerunCommand(cmd, rerunCtx, rerunTarget, host, destroyOptions.Force)
				confirmNextCmd = machineDestroyRerunCommandWithOptions(cmd, rerunCtx, rerunTarget, host, destroyOptions.Force, false, true)
				confirmHint = fmt.Sprintf("Safety issues were detected. Review every reported issue with `%s`, and only re-run `%s` once you explicitly intend to destroy the machine.", confirmNextCmd, forceYesCmd)
			}
			if isNonInteractiveCmd(cmd) {
				return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_CONFIRMATION_REQUIRED", "interactive confirmation is unavailable under --non-interactive; review the analysis and re-run with --yes").
					WithHint(confirmHint).
					WithNextCommand(confirmNextCmd).
					WithDetails(analysis))
			}
			if isNonTTYStdin(cmd.InOrStdin()) {
				return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_CONFIRMATION_REQUIRED", "interactive confirmation is unavailable because stdin is not a terminal; review the analysis and re-run with --yes").
					WithHint(confirmHint).
					WithNextCommand(confirmNextCmd).
					WithDetails(analysis))
			}
			if structured(options.format) {
				return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_CONFIRMATION_REQUIRED", "interactive confirmation is unavailable with structured output; review the analysis and re-run with --yes").
					WithHint(confirmHint).
					WithNextCommand(confirmNextCmd).
					WithDetails(analysis))
			}
			scanner := bufio.NewScanner(cmd.InOrStdin())
			confirmed := false
			const maxConfirmAttempts = 2
			for attempt := 0; attempt < maxConfirmAttempts; attempt++ {
				if attempt == 0 {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Destroy exact machine %q at %s? Type the machine name to confirm: ", analysis.Machine, orDash(analysis.Mount))
				} else {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Name did not match %q. Type %q to confirm (or press Enter to cancel): ", analysis.Machine, analysis.Machine)
				}
				if !scanner.Scan() {
					break
				}
				entered := strings.TrimSpace(scanner.Text())
				if entered == "" {
					break
				}
				if entered == analysis.Machine {
					confirmed = true
					break
				}
			}
			if !confirmed {
				return clierror.New("SW_MACHINE_CANCELLED", "machine destruction was cancelled")
			}
			progress.Phase(2, 2, "Deleting machine "+analysis.Machine)
			_, err = deleteDaemonMachine(cmd.Context(), access, row, destroyOptions.Force)
			progress.Clear()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", analysis.Machine)
			return err
		},
	}
	command.Flags().BoolVar(&destroyOptions.Force, "force", false, "Permit deletion despite reported safety issues")
	command.Flags().BoolVar(&destroyOptions.Yes, "yes", false, "Skip only the interactive confirmation")
	command.Flags().BoolVar(&destroyOptions.DryRun, "dry-run", false, "Run every read-only check without deleting")
	command.Flags().BoolVar(&planOnly, "plan", false, "Compute and print the canonical destruction plan and plan hash without deleting")
	command.Flags().StringVar(&applyPlan, "apply-plan", "", "Apply only if the current canonical plan hash matches this value (fails with SW_PLAN_DRIFT otherwise)")
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	return command
}

func machineDestroyTarget(rawTarget string, row viewMachine) string {
	if inst := strings.TrimSpace(row.ProviderInstance); inst != "" {
		if name := strings.TrimSpace(row.Fleet.Name); name != "" {
			return inst + "/" + name
		}
	}
	return cmpOr(strings.TrimSpace(row.Machine), strings.TrimSpace(rawTarget))
}

func machineDestroyRerunCommand(cmd *cobra.Command, ctxName, target, host string, force bool) string {
	return machineDestroyRerunCommandWithOptions(cmd, ctxName, target, host, force, true, false)
}

func machineDestroyRerunCommandWithOptions(cmd *cobra.Command, ctxName, target, host string, force, yes, dryRun bool) string {
	parts := []string{cliBinaryName(cmd)}
	if trimmedCtx := strings.TrimSpace(ctxName); trimmedCtx != "" {
		parts = append(parts, "--context", shellQuoteArg(trimmedCtx))
	}
	parts = append(parts, "machine", "destroy", shellQuoteArg(strings.TrimSpace(target)))
	if trimmedHost := strings.TrimSpace(host); trimmedHost != "" {
		parts = append(parts, "--host", shellQuoteArg(trimmedHost))
	}
	if force {
		parts = append(parts, "--force")
	}
	if yes {
		parts = append(parts, "--yes")
	}
	if dryRun {
		parts = append(parts, "--dry-run")
	}
	return strings.Join(parts, " ")
}

func machineDestroyRerunHint(cmd *cobra.Command, ctxName, target, host string, force bool) string {
	return fmt.Sprintf("Review the analysis above and re-run with `%s`.", machineDestroyRerunCommand(cmd, ctxName, target, host, force))
}

func buildMachineDestroyPlan(
	cmd *cobra.Command,
	rawTarget, host string,
	force bool,
	row viewMachine,
	analysis cliDestructionAnalysis,
) (mutationPlan, string, error) {
	resolvedTarget := cmpOr(strings.TrimSpace(row.Machine), strings.TrimSpace(analysis.Machine))
	params := map[string]any{
		"machine":   resolvedTarget,
		"force":     force,
		"observed":  row.Observed,
		"safe":      analysis.Safe,
		"protected": analysis.Protected,
	}
	if inst := strings.TrimSpace(row.ProviderInstance); inst != "" {
		params["provider_instance"] = inst
	}
	if extID := strings.TrimSpace(row.ExternalID); extID != "" {
		params["external_id"] = extID
	}
	if trimmedHost := strings.TrimSpace(host); trimmedHost != "" {
		params["host"] = trimmedHost
	}
	if len(analysis.Issues) > 0 {
		issues := make([]map[string]string, 0, len(analysis.Issues))
		for _, issue := range analysis.Issues {
			entry := map[string]string{
				"kind":   issue.Kind,
				"detail": issue.Detail,
			}
			if issue.Repository != "" {
				entry["repository"] = issue.Repository
			}
			if issue.Commit != "" {
				entry["commit"] = issue.Commit
			}
			issues = append(issues, entry)
		}
		params["issues"] = issues
	}

	details := map[string]any{
		"exists":               analysis.Exists,
		"repositories_checked": analysis.Repositories,
		"safe":                 analysis.Safe,
		"protected":            analysis.Protected,
	}
	if analysis.Mount != "" {
		details["mount"] = analysis.Mount
	}
	if len(analysis.Issues) > 0 {
		details["issues"] = analysis.Issues
	}

	parts := []string{cliBinaryName(cmd), "machine", "destroy", shellQuoteArg(strings.TrimSpace(rawTarget))}
	if trimmedHost := strings.TrimSpace(host); trimmedHost != "" {
		parts = append(parts, "--host", shellQuoteArg(trimmedHost))
	}
	if force {
		parts = append(parts, "--force")
	}
	baseCmd := strings.Join(parts, " ")
	plan, err := buildMutationPlan("machine destroy", capability.MachineDeleteV1, resolvedTarget, params, baseCmd, details)
	if err != nil {
		return mutationPlan{}, "", err
	}
	return plan, baseCmd + " --plan", nil
}

func checkProtectedDestruction(analysis cliDestructionAnalysis) error {
	for _, issue := range analysis.Issues {
		if issue.Kind == "snapshot-source" || issue.Kind == "provider-reserved" {
			return clierror.New("SW_MACHINE_PROTECTED", issue.Detail).
				WithHint("Rebuild it with sw machine refresh base; --force does not override a name the backend reserves").
				WithDetails(analysis)
		}
	}
	return nil
}

func resolveDestroyCheckoutRoots(ctx context.Context, access daemonAccess, row viewMachine) ([]string, error) {
	claimedRoots, err := readActiveWorkspaceCheckoutClaimRoots(ctx, access, row)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(claimedRoots)+1)
	for _, r := range claimedRoots {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		clean := path.Clean(r)
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		localRoot, _, projectMachine := inferLocalProjectCheckoutRoot("")
		if localRoot != "" && projectMachine != "" &&
			(row.Fleet.Name == projectMachine || rowMatchesMachineExact(map[string]any{"machine": projectMachine}, row)) {
			clean := path.Clean(localRoot)
			if !slices.Contains(out, clean) {
				out = append(out, clean)
			}
		}
	}
	return out, nil
}

func analyzeDaemonDestructionWithOptions(ctx context.Context, access daemonAccess, localHost, target, host string, skipProbe, force bool) (cliDestructionAnalysis, viewMachine, error) {
	bare := target
	if _, after, ok := strings.Cut(target, "/"); ok {
		bare = after
	}
	bare = reference.Machine(bare)
	if err := validateMachineName(bare); err != nil {
		return cliDestructionAnalysis{}, viewMachine{}, err
	}
	view, err := access.machines(ctx)
	if err != nil {
		return cliDestructionAnalysis{}, viewMachine{}, err
	}
	row, err := view.resolve(target, host, localHost)
	if err != nil {
		var typed *clierror.Error
		if errors.As(err, &typed) && typed.Code == "SW_RESOURCE_UNKNOWN" {
			notFound := clierror.New("SW_MACHINE_NOT_FOUND", fmt.Sprintf("machine %q does not exist", bare))
			if len(typed.Suggestions) > 0 {
				notFound = notFound.WithSuggestions(typed.Suggestions...)
			}
			return cliDestructionAnalysis{Machine: bare}, viewMachine{}, notFound
		}
		return cliDestructionAnalysis{}, viewMachine{}, err
	}
	if err := checkCrossHostDestroyCollision(view, row, localHost); err != nil {
		return cliDestructionAnalysis{}, viewMachine{}, err
	}
	name := row.Fleet.Name
	analysis := cliDestructionAnalysis{
		Machine: name,
		Exists:  true,
		Issues:  []cliSafetyIssue{},
	}
	if name == "base" {
		analysis.Protected = true
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "protected-base",
			Detail: "base seeds every clone and requires --force",
		})
	}
	if row.Observed == "snapshot" {
		analysis.Protected = true
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "snapshot-source",
			Detail: "base is a seed snapshot on this backend and is never deleted by Somewhere",
		})
		analysis.Safe = false
		return analysis, row, nil
	}
	if row.Observed != "running" {
		detail := "machine must be running to inspect its repositories; start it or use --force"
		if force {
			detail = fmt.Sprintf("machine is %s; skipping guest repository inspection because --force was specified", cmpOr(row.Observed, "stopped"))
		}
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "not-running",
			Detail: detail,
		})
		analysis.Safe = false
		return analysis, row, nil
	}
	if skipProbe {
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "probe-skipped",
			Detail: "guest workspace probe skipped because --force --yes was specified",
		})
		analysis.Safe = false
		return analysis, row, nil
	}
	expectedRoots, claimErr := resolveDestroyCheckoutRoots(ctx, access, row)
	if claimErr != nil {
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "unscannable",
			Detail: "cannot read workspace checkout claims: " + claimErr.Error() + "; destroy only with --force if nothing in it matters",
		})
		analysis.Safe = false
		return analysis, row, nil //nolint:nilerr // reported as a safety issue so --force can decide
	}
	probeArgv := make([]string, 0, 5+len(expectedRoots))
	probeArgv = append(probeArgv, "sh", "-c", guestDestroyProbeScript, "sw-destroy-probe", "/workspace")
	probeArgv = append(probeArgv, expectedRoots...)
	execRes, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   execTargetForRow(row),
		Argv:      probeArgv,
		LocalHost: localHost,
	})
	if execErr != nil {
		var typed *clierror.Error
		if errors.As(execErr, &typed) && typed.Code == "SW_APPROVAL_REQUIRED" {
			return cliDestructionAnalysis{}, row, execErr
		}
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "unscannable",
			Detail: "cannot inspect the machine's repositories: " + execErr.Error() + "; destroy only with --force if nothing in it matters",
		})
		analysis.Safe = false
		return analysis, row, nil
	}
	if execRes.Status != 0 {
		detail := strings.TrimSpace(execRes.Stderr)
		if detail == "" {
			detail = fmt.Sprintf("exit status %d", execRes.Status)
		}
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "unscannable",
			Detail: "cannot inspect the machine's repositories: " + detail + "; destroy only with --force if nothing in it matters",
		})
		analysis.Safe = false
		return analysis, row, nil
	}
	var guest guestDestroyProbe
	if err := json.Unmarshal([]byte(execRes.Stdout), &guest); err != nil {
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "unscannable",
			Detail: "cannot inspect the machine's repositories: invalid workspace probe JSON; destroy only with --force if nothing in it matters",
		})
		analysis.Safe = false
		return analysis, row, nil //nolint:nilerr // the failure is reported as a safety issue so --force can decide
	}
	for _, item := range guest.Uninspected {
		detail := item.Detail
		if detail == "" {
			detail = "cannot inspect workspace directory"
		}
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:       "unscannable",
			Repository: item.Path,
			Detail:     detail + "; destroy only with --force if nothing in it matters",
		})
	}
	if guest.WorkspaceAbsent {
		analysis.Safe = len(analysis.Issues) == 0
		return analysis, row, nil
	}
	for _, repo := range guest.Repositories {
		if !repo.Present {
			continue
		}
		analysis.Repositories++
		if repo.Changed > 0 {
			analysis.Issues = append(analysis.Issues, cliSafetyIssue{
				Kind:       "dirty-repository",
				Repository: repo.Path,
				Detail:     fmt.Sprintf("%d uncommitted change(s)", repo.Changed),
			})
		}
		if repo.Stashed > 0 {
			analysis.Issues = append(analysis.Issues, cliSafetyIssue{
				Kind:       "stashed-changes",
				Repository: repo.Path,
				Detail:     fmt.Sprintf("%d stashed change(s)", repo.Stashed),
			})
		}
		if repo.Unpushed > 0 {
			analysis.Issues = append(analysis.Issues, cliSafetyIssue{
				Kind:       "unpushed-commits",
				Repository: repo.Path,
				Commit:     repo.Commit,
				Detail:     fmt.Sprintf("%d unpushed commit(s)", repo.Unpushed),
			})
		}
	}
	if analysis.Repositories == 0 && len(analysis.Issues) == 0 {
		analysis.Issues = append(analysis.Issues, cliSafetyIssue{
			Kind:   "unscannable",
			Detail: "workspace probe reported no absent workspace and no inspected repositories; destroy only with --force if nothing in it matters",
		})
	}
	analysis.Safe = len(analysis.Issues) == 0
	return analysis, row, nil
}

func machineOwnerID(row viewMachine) string {
	if owner := strings.TrimSpace(row.Owner); owner != "" {
		return owner
	}
	if origin, _, ok := strings.Cut(row.Source, "/"); ok {
		return strings.TrimSpace(origin)
	}
	return ""
}

func sameMachineOwner(a, b viewMachine) bool {
	if isLocalMachineRow(a) != isLocalMachineRow(b) {
		return false
	}
	if isLocalMachineRow(a) {
		return true
	}
	oa, ob := machineOwnerID(a), machineOwnerID(b)
	if oa != "" && ob != "" {
		return oa == ob
	}
	return a.Source == b.Source
}

func checkCrossHostDestroyCollision(view machinesView, row viewMachine, localHost string) error {
	if isLocalMachineRow(row) {
		return nil
	}
	targetHost := cmpOr(view.hostOf(row.Source, localHost), row.Host)
	for _, other := range view.rows {
		if sameMachineOwner(row, other) {
			continue
		}
		if other.Machine == "" || other.Machine != row.Machine {
			continue
		}
		if sameRemoteCloudMachine(row, other) {
			continue
		}
		otherHost := cmpOr(view.hostOf(other.Source, localHost), other.Host)
		return clierror.New(
			"SW_MACHINE_AMBIGUOUS",
			fmt.Sprintf("refusing to destroy peer machine %s on %s because %s also has %s; swd routes machine.delete.v1 by machine name and would target the colliding machine", row.Machine, targetHost, otherHost, other.Machine),
		).WithHint("Run `sw machine destroy` directly on " + targetHost + " to delete its machine safely.")
	}
	return nil
}

func deleteDaemonMachine(ctx context.Context, access daemonAccess, row viewMachine, force bool) (bool, error) {
	// Once destruction analysis passed on a running machine without --force, ask
	// machine.delete.v1 to stop it first in a single operation (`stop_first: true`) so we
	// avoid a separate CLI->swd stop round-trip and let ephemeral-disk providers stop the VMM
	// immediately instead of waiting on a graceful guest shutdown. Fall back to an explicit
	// machine.stop.v1 + machine.delete.v1 pair if an older daemon does not accept stop_first
	// or refuses deletion while running.
	if !force && row.Observed == "running" {
		removed, err := submitDaemonDelete(ctx, access, row, false, true)
		if err == nil {
			return removed, nil
		}
		if isRunningStateDeleteRefusal(err) || isUnknownStopFirstError(err) {
			if stopErr := stopDaemonMachineForDelete(ctx, access, row); stopErr != nil {
				return false, stopErr
			}
			return submitDaemonDelete(ctx, access, row, false, false)
		}
		return false, err
	}
	removed, err := submitDaemonDelete(ctx, access, row, force, false)
	if err == nil {
		return removed, nil
	}
	if !force && isRunningStateDeleteRefusal(err) {
		if stopErr := stopDaemonMachineForDelete(ctx, access, row); stopErr != nil {
			return false, stopErr
		}
		return submitDaemonDelete(ctx, access, row, false, false)
	}
	return false, err
}

func submitDaemonDelete(ctx context.Context, access daemonAccess, row viewMachine, force, stopFirst bool) (bool, error) {
	key, err := newIntentKey()
	if err != nil {
		return false, err
	}
	args := map[string]any{"machine": row.Machine}
	if row.ProviderInstance != "" {
		args["instance"] = row.ProviderInstance
	}
	if force {
		args["force"] = true
	}
	if stopFirst {
		args["stop_first"] = true
	}
	op, _, authority, err := access.submitRoot(ctx, capability.MachineDeleteV1, key, false, args)
	if err != nil {
		return false, refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			return false, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return false, operationFailureError(op)
	}
	if op.Result != nil {
		if m, ok := (*op.Result)["machine"].(map[string]any); ok {
			if removed, ok := m["credentials_removed"].(bool); ok {
				return removed, nil
			}
		}
	}
	return false, nil
}

func isRunningStateDeleteRefusal(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sw_provider_state") ||
		strings.Contains(msg, "sandbox_running") ||
		strings.Contains(msg, "is running") ||
		strings.Contains(msg, "stop it first")
}

func isUnknownStopFirstError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "stop_first") &&
		(strings.Contains(msg, "unknown") || strings.Contains(msg, "additional") || strings.Contains(msg, "schema"))
}

func stopDaemonMachineForDelete(ctx context.Context, access daemonAccess, row viewMachine) error {
	key, err := newIntentKey()
	if err != nil {
		return err
	}
	args := map[string]any{"machine": row.Machine}
	if row.ProviderInstance != "" {
		args["instance"] = row.ProviderInstance
	}
	op, _, authority, err := access.submitRoot(ctx, capability.MachineStopV1, key, false, args)
	if err != nil {
		return refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			return refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return operationFailureError(op)
	}
	return nil
}

func renderDestruction(cmd *cobra.Command, format output.Format, result cliDestroyResult) error {
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, result)
	}
	if err := renderAnalysis(cmd, format, result.Analysis); err != nil {
		return err
	}
	if result.DryRun {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "dry run: no machine was deleted")
	} else if result.Deleted {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", result.Analysis.Machine)
	}
	return nil
}

func renderAnalysis(cmd *cobra.Command, format output.Format, analysis cliDestructionAnalysis) error {
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, analysis)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "machine: %s\n", analysis.Machine)
	if analysis.Mount != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "mount: %s\n", analysis.Mount)
	}
	if analysis.Mount != "" || analysis.Repositories > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "repositories checked: %d\n", analysis.Repositories)
	}
	if len(analysis.Issues) == 0 {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "safe: all workspaces clean and pushed (no uncommitted, stashed, or unpushed work)")
		return err
	}
	for _, issue := range analysis.Issues {
		repository := ""
		if issue.Repository != "" {
			repository = issue.Repository + ": "
		}
		commit := ""
		if issue.Commit != "" {
			commit = " (" + shortCommit(issue.Commit) + ")"
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "unsafe [%s] %s%s%s\n", issue.Kind, repository, issue.Detail, commit)
	}
	return nil
}

func shortCommit(value string) string {
	if len(value) > 12 {
		return value[:12]
	}
	return value
}
