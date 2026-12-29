//! `sw skills` (`generate`, `names`, `install`, `uninstall`, `sync`, `lint`, `links`, `list`, `status`).

use std::path::{Path, PathBuf};

use clap::{Arg, ArgMatches, Command};
use serde_json::json;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::names_gen;
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::skills_gen::{self, FilesOptions};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{open_daemon, opt_str, user_home, write_line};

pub(crate) use crate::skills_install::{
    HARNESS_DIRS, MANAGED_SKILLS, install_managed_skills, remove_managed_skills,
};

/// Builds the `skills` command tree.
pub(crate) fn command() -> Command {
    Command::new("skills")
        .about("List, lint, install, link, sync, and generate Agent Skills and capability names")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(Command::new("list").about("List installed/available skills"))
        .subcommand(
            Command::new("lint")
                .about("Validate SKILL.md frontmatter in a skills directory")
                .arg(Arg::new("dir").long("dir").help("Skills directory to lint")),
        )
        .subcommand(
            Command::new("links")
                .about("Inspect harness skill symlinks pointing to ~/.agents/skills")
                .arg(Arg::new("home").long("home")),
        )
        .subcommand(
            Command::new("status")
                .about("Compare installed skills with the registry or directory")
                .arg(Arg::new("home").long("home"))
                .arg(Arg::new("dir").long("dir")),
        )
        .subcommand(
            Command::new("install")
                .about("Install Somewhere skills into ~/.agents/skills and link agent harnesses")
                .arg(Arg::new("home").long("home"))
                .arg(Arg::new("dir").long("dir")),
        )
        .subcommand(
            Command::new("uninstall")
                .about("Remove managed Somewhere skills and symlinks from --home")
                .arg(Arg::new("home").long("home")),
        )
        .subcommand(
            Command::new("generate")
                .about("Generate Agent Skills from swd --print-registry JSON")
                .arg(
                    Arg::new("registry")
                        .long("registry")
                        .required(true)
                        .help("Registry JSON file, or - for stdin"),
                )
                .arg(
                    Arg::new("dir")
                        .long("dir")
                        .required(true)
                        .help("Output skills directory"),
                ),
        )
        .subcommand(
            Command::new("names")
                .about(
                    "Generate Rust and Go capability name constants from swd --print-registry JSON",
                )
                .arg(
                    Arg::new("registry")
                        .long("registry")
                        .required(true)
                        .help("Registry JSON file, or - for stdin"),
                )
                .arg(
                    Arg::new("root")
                        .long("root")
                        .required(true)
                        .help("Repository root directory"),
                ),
        )
        .subcommand(
            Command::new("sync")
                .about("Synchronize Agent Skills from swd's live registry view or --registry-json")
                .arg(Arg::new("registry-json").long("registry-json"))
                .arg(Arg::new("dir").long("dir"))
                .arg(Arg::new("home").long("home")),
        )
}

pub(crate) fn internal_names_generate_cmd() -> Command {
    Command::new("names-generate")
        .about("Generate capability-name constants from swd --print-registry JSON")
        .hide(true)
        .arg(Arg::new("registry").long("registry").required(true))
        .arg(Arg::new("root").long("root").required(true))
}

pub(crate) fn internal_skills_generate_cmd() -> Command {
    Command::new("skills-generate")
        .about("Generate Agent Skills from swd --print-registry JSON")
        .hide(true)
        .arg(Arg::new("registry").long("registry").required(true))
        .arg(Arg::new("dir").long("dir").required(true))
}

pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("generate", sub)) => cmd_generate(ctx, sub),
        Some(("names", sub)) => cmd_names(ctx, sub),
        Some(("sync", sub)) => cmd_sync(ctx, sub),
        Some(("list", _)) => cmd_list(ctx),
        Some(("lint", sub)) => cmd_lint(ctx, opt_str(sub, "dir")),
        Some(("links", sub)) => cmd_links(ctx, opt_str(sub, "home")),
        Some(("status", sub)) => cmd_status(ctx, opt_str(sub, "home"), opt_str(sub, "dir")),
        Some(("install", sub)) => cmd_install(ctx, opt_str(sub, "home"), opt_str(sub, "dir")),
        Some(("uninstall", sub)) => cmd_uninstall(ctx, opt_str(sub, "home")),
        _ => Err(CliError::new("SW_USAGE", "choose a skills subcommand")),
    }
}

pub(crate) fn dispatch_internal_names(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    cmd_names(ctx, sub)
}

pub(crate) fn dispatch_internal_skills(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    cmd_generate(ctx, sub)
}

fn read_registry_input(ctx: &mut CliCtx<'_>, path_arg: &str) -> CliResult<Vec<u8>> {
    if path_arg == "-" {
        let mut buf = Vec::new();
        ctx.io
            .stdin
            .read_to_end(&mut buf)
            .map_err(|e| CliError::new("SW_SKILLS_REGISTRY", format!("read stdin: {e}")))?;
        return Ok(buf);
    }
    std::fs::read(path_arg).map_err(|e| {
        CliError::new(
            "SW_SKILLS_REGISTRY",
            format!("the registry cannot be read ({path_arg}): {e}"),
        )
    })
}

fn cmd_generate(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let reg_path = opt_str(sub, "registry").unwrap_or("-");
    let out_dir = PathBuf::from(opt_str(sub, "dir").unwrap_or_default());
    let raw = read_registry_input(ctx, reg_path)?;
    let reg = skills_gen::parse(&raw)?;
    let files = skills_gen::files(&reg)?;
    skills_gen::generate_skills(&raw, &out_dir)?;
    if ctx.opts.format.is_structured() {
        return encode(
            ctx.io.stdout,
            ctx.opts.format,
            &json!({ "generation": reg.generation, "files": files.len(), "dir": out_dir.display().to_string() }),
        );
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "{} files from registry Generation {} written to {}",
            files.len(),
            reg.generation,
            out_dir.display()
        ),
    )
}

fn cmd_names(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let reg_path = opt_str(sub, "registry").unwrap_or("-");
    let root = PathBuf::from(opt_str(sub, "root").unwrap_or_default());
    let raw = read_registry_input(ctx, reg_path)?;
    let count = names_gen::generate_names(&raw, &root)?;
    if ctx.opts.format.is_structured() {
        return encode(
            ctx.io.stdout,
            ctx.opts.format,
            &json!({ "constants": count, "root": root.display().to_string(), "files": names_gen::FILES }),
        );
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "{count} capability constants written under {}",
            root.display()
        ),
    )
}

fn cmd_sync(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let raw = if let Some(path) = opt_str(sub, "registry-json") {
        read_registry_input(ctx, path)?
    } else {
        let client = open_daemon(ctx)?;
        let resp = client.raw_get("/v1/views/registry?rows=1000&bytes=4194304", &[])?;
        if resp.status >= 400 {
            return Err(CliError::new(
                "SW_SKILLS_REGISTRY",
                format!("registry view returned HTTP {}", resp.status),
            ));
        }
        resp.body
    };
    let reg = skills_gen::parse_registry_view(&raw)?;
    let files = skills_gen::files_with_options(
        &reg,
        FilesOptions {
            allow_dynamic_groups: true,
        },
    )?;
    let target_dir = if let Some(dir) = opt_str(sub, "dir") {
        PathBuf::from(dir)
    } else {
        resolve_home(opt_str(sub, "home"))?
            .join(".agents")
            .join("skills")
    };
    for (rel, content) in &files {
        write_atomic(&target_dir.join(rel), content.as_bytes(), 0o644, 0o755)?;
    }
    if ctx.opts.format.is_structured() {
        return encode(
            ctx.io.stdout,
            ctx.opts.format,
            &json!({
                "generation": reg.generation,
                "files": files.len(),
                "dir": target_dir.display().to_string()
            }),
        );
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "{} synced skill file(s) from registry Generation {} written to {}",
            files.len(),
            reg.generation,
            target_dir.display()
        ),
    )
}

fn resolve_home(home_opt: Option<&str>) -> CliResult<PathBuf> {
    match home_opt {
        Some(h) if !h.trim().is_empty() => Ok(PathBuf::from(h)),
        _ => user_home(),
    }
}

fn discover_skill_names(dir: &Path) -> CliResult<Vec<String>> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && path.join("SKILL.md").is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn cmd_list(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let base = user_home()?.join(".agents").join("skills");
    let names = discover_skill_names(&base)?;
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &names);
    }
    if ctx.opts.format == Format::Quiet {
        for n in &names {
            write_line(ctx.io.stdout, n)?;
        }
        return Ok(());
    }
    if names.is_empty() {
        return write_line(ctx.io.stdout, "No skills installed under ~/.agents/skills.");
    }
    let mut table = HumanTable::new(ctx.opts.no_color, ["SKILL", "PATH"]);
    for n in &names {
        table.add_row([n.clone(), base.join(n).display().to_string()]);
    }
    table
        .render(ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn cmd_lint(ctx: &mut CliCtx<'_>, dir_opt: Option<&str>) -> CliResult<()> {
    let mut skills: Vec<(String, String)> = Vec::new();
    if let Some(d) = dir_opt {
        let dir = PathBuf::from(d);
        for name in discover_skill_names(&dir)? {
            let skill_md = dir.join(&name).join("SKILL.md");
            let text = std::fs::read_to_string(&skill_md)
                .map_err(|e| CliError::new("SW_SKILLS_LINT_FAILED", e.to_string()))?;
            skills.push((name, text));
        }
    } else {
        for (rel, bytes) in sw_client_cli_core::assets::SKILLS_FILES {
            let Some(name) = rel.strip_suffix("/SKILL.md") else {
                continue;
            };
            if name.contains('/') {
                continue;
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|e| CliError::new("SW_SKILLS_LINT_FAILED", e.to_string()))?;
            skills.push((name.to_owned(), text.to_owned()));
        }
    }
    let mut problems = Vec::new();
    for (name, text) in &skills {
        if !text.starts_with("---\n") {
            problems.push(format!("{name}: SKILL.md missing YAML frontmatter"));
        } else if !text.contains(&format!("name: {name}")) {
            problems.push(format!("{name}: SKILL.md frontmatter name mismatch"));
        }
    }
    if ctx.opts.format.is_structured() {
        encode(ctx.io.stdout, ctx.opts.format, &problems)?;
    } else if problems.is_empty() {
        write_line(ctx.io.stdout, &format!("{} skills valid", skills.len()))?;
    } else {
        for p in &problems {
            write_line(ctx.io.stdout, p)?;
        }
    }
    if !problems.is_empty() {
        return Err(CliError::new(
            "SW_SKILLS_LINT_FAILED",
            format!("{} skill problem(s)", problems.len()),
        ));
    }
    Ok(())
}

fn cmd_links(ctx: &mut CliCtx<'_>, home_opt: Option<&str>) -> CliResult<()> {
    let home = resolve_home(home_opt)?;
    let base = home.join(".agents").join("skills");
    let mut report = Vec::new();
    for name in MANAGED_SKILLS {
        if !base.join(name).is_dir() {
            continue;
        }
        let mut links = serde_json::Map::new();
        for rel in HARNESS_DIRS {
            let link_path = home.join(rel).join(name);
            let state = match std::fs::symlink_metadata(&link_path) {
                Ok(meta) if meta.file_type().is_symlink() => "linked",
                Ok(_) => "real-dir",
                Err(_) => "missing",
            };
            links.insert((*rel).to_owned(), json!(state));
        }
        report.push(json!({ "skill": name, "links": links }));
    }
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &report);
    }
    write_line(
        ctx.io.stdout,
        &format!("{} skill(s) checked in {}", report.len(), home.display()),
    )
}

fn cmd_status(
    ctx: &mut CliCtx<'_>,
    home_opt: Option<&str>,
    dir_opt: Option<&str>,
) -> CliResult<()> {
    let home = resolve_home(home_opt)?;
    let target = match dir_opt {
        Some(d) => PathBuf::from(d),
        None => home.join(".agents").join("skills"),
    };
    let names = discover_skill_names(&target)?;
    let report =
        json!({ "dir": target.display().to_string(), "count": names.len(), "skills": names });
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &report);
    }
    write_line(
        ctx.io.stdout,
        &format!("{} skill(s) in {}", names.len(), target.display()),
    )
}

fn cmd_install(
    ctx: &mut CliCtx<'_>,
    home_opt: Option<&str>,
    dir_opt: Option<&str>,
) -> CliResult<()> {
    let home = resolve_home(home_opt)?;
    let linked = install_managed_skills(&home, dir_opt.map(Path::new))?;
    if ctx.opts.format.is_structured() {
        return encode(
            ctx.io.stdout,
            ctx.opts.format,
            &json!({ "skills": MANAGED_SKILLS.len(), "linked": linked }),
        );
    }
    write_line(
        ctx.io.stdout,
        &format!(
            "Installed {} skill(s), created {linked} link(s).",
            MANAGED_SKILLS.len()
        ),
    )
}

fn cmd_uninstall(ctx: &mut CliCtx<'_>, home_opt: Option<&str>) -> CliResult<()> {
    let home = resolve_home(home_opt)?;
    let removed = remove_managed_skills(&home, false)?;
    if ctx.opts.format.is_structured() {
        return encode(
            ctx.io.stdout,
            ctx.opts.format,
            &json!({ "removed_links": removed }),
        );
    }
    write_line(
        ctx.io.stdout,
        &format!("Removed {removed} managed skill link(s)."),
    )
}
