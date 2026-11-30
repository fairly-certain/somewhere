//! The public API listings of the surface crates (development-loop-plan.md, "Phase 4", item 6;
//! rust-workspace.md, "The public API listings"). sw-kernel, sw-core, sw-sdk and
//! sw-contract are the surface the outer lanes build on. Each crate's listing is committed
//! under `testing/boundary/api/`, and this test fails when the sources list differently. A
//! change to a listing is the one signal the outer lanes read, and it needs the core lane's
//! review. `SOMEWHERE_API_BLESS=1 cargo test -p sw-boundary --test api` writes the listings.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

#[path = "api/lister.rs"]
mod lister;
#[path = "api/made.rs"]
mod made;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

/// The environment variable that rewrites the listings instead of comparing them.
const BLESS: &str = "SOMEWHERE_API_BLESS";

/// The most changed lines a failure prints for one crate.
const SHOWN: usize = 80;

fn header(krate: &str) -> String {
    format!(
        "\
# The public API of {krate}: every item a crate outside {krate} can name, one per line,
# sorted. testing/boundary/tests/api.rs writes it from the sources with syn, and fails when
# the sources list differently (rust-workspace.md, \"The public API listings\").
# Regenerate: SOMEWHERE_API_BLESS=1 cargo test -p sw-boundary --test api
# A change to this file is the signal the outer lanes read: it needs the core lane's review.
#
# A line is `path: item`. An item is public when it is `pub` and every module on its path is
# `pub`, or when a `pub use` names it; it is listed once, under its shortest public path, and
# every other public path to it is a `pub use` line. A struct's `{{..}}` or `(..)` says it also
# has private fields. Impls are listed under their type, or their trait when the type is
# another crate's: a trait impl as its header and associated types, an inherent impl as its
# `pub` items. A line ends with its cfg gates, its modules' and its own, and its derive,
# cfg_attr, non_exhaustive, repr and doc(hidden) attributes. Docs, comments and formatting do
# not change a line. Types print as the source writes them, not resolved: a change to a private
# `use` that makes a name mean another type changes a signature's meaning and not its line.
#
# Macros: an invocation of the crate's own macro_rules! lists the `pub` items its transcriber
# makes, each marked made by the macro: a fixed name, or one for each identifier the invocation binds to
# a `$name:ident` (as reasons! in sw-kernel makes a const for each reason, ALL and HINTS).
# Not listed: an invocation of another crate's macro, or one whose items this reading cannot
# name, which is one line naming the macro; a macro_rules! with #[macro_export] is listed by
# name only, not its expansion; derive output is listed as the derive's name only, not the
# impls it writes. Also not listed: what a `pub use` of another
# crate's item exports (its line names the path only), the methods a trait impl defines (its
# trait lists them), auto traits such as Send and Sync, and anything under #[cfg(test)].
"
    )
}

#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    targets: Vec<Target>,
}

#[derive(Debug, Deserialize)]
struct Target {
    kind: Vec<String>,
    src_path: PathBuf,
}

fn repository_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .context("the repository root")
}

/// The surface crates, from `boundary.toml`'s `[api_listing]`.
fn surface(root: &Path) -> Result<Vec<String>> {
    let text =
        std::fs::read_to_string(root.join("boundary.toml")).context("reading boundary.toml")?;
    let table: toml::Table = toml::from_str(&text).context("parsing boundary.toml")?;
    let crates = table
        .get("api_listing")
        .and_then(|t| t.get("crates"))
        .and_then(toml::Value::as_array)
        .context("boundary.toml has no [api_listing] crates")?;
    crates
        .iter()
        .map(|c| c.as_str().map(str::to_string).context("a crate's name"))
        .collect()
}

/// Each surface crate's library root, from `cargo metadata`.
fn library_roots(root: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--locked",
            "--manifest-path",
        ])
        .arg(root.join("Cargo.toml"))
        .output()
        .context("running cargo metadata")?;
    ensure!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Metadata =
        serde_json::from_slice(&output.stdout).context("parsing cargo metadata")?;
    let mut roots = BTreeMap::new();
    for krate in surface(root)? {
        let package = metadata
            .packages
            .iter()
            .find(|p| p.name == krate)
            .with_context(|| format!("{krate} is not a workspace member"))?;
        let lib = package
            .targets
            .iter()
            .find(|t| t.kind.iter().any(|k| k == "lib"))
            .with_context(|| format!("{krate} has no library target"))?;
        roots.insert(krate.to_string(), lib.src_path.clone());
    }
    Ok(roots)
}

fn read_disk(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// The listing file's text for a crate.
fn listing(krate: &str, root: &Path) -> Result<String> {
    let lines = lister::list(krate, root, &read_disk)?;
    let mut text = header(krate);
    for line in lines {
        text.push_str(&line);
        text.push('\n');
    }
    Ok(text)
}

/// The lines only one side has: removed from the committed listing, and added by the sources.
/// The header's lines, which start with `#`, are left out.
fn diff(committed: &str, listed: &str) -> (Vec<String>, Vec<String>) {
    fn items(text: &str) -> BTreeSet<&str> {
        text.lines().filter(|l| !l.starts_with('#')).collect()
    }
    let (old, new) = (items(committed), items(listed));
    let removed = old.difference(&new).map(|l| format!("- {l}")).collect();
    let added = new.difference(&old).map(|l| format!("+ {l}")).collect();
    (removed, added)
}

#[test]
fn the_surface_crates_list_the_public_api_committed() -> Result<()> {
    let root = repository_root()?;
    let bless = std::env::var(BLESS).is_ok_and(|v| v == "1");
    let mut failures = Vec::new();
    for (krate, lib) in library_roots(&root)? {
        let path = root
            .join("testing/boundary/api")
            .join(format!("{krate}.txt"));
        let listed = listing(&krate, &lib)?;
        if bless {
            std::fs::create_dir_all(path.parent().context("the listing's folder")?)?;
            std::fs::write(&path, &listed)
                .with_context(|| format!("writing {}", path.display()))?;
            continue;
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        if committed == listed {
            continue;
        }
        let (removed, added) = diff(&committed, &listed);
        let total = removed.len() + added.len();
        if total == 0 {
            failures.push(format!(
                "the header of testing/boundary/api/{krate}.txt differs"
            ));
            continue;
        }
        let mut shown: Vec<String> = removed.into_iter().chain(added).take(SHOWN).collect();
        if total > SHOWN {
            shown.push(format!("… and {} more", total - SHOWN));
        }
        failures.push(format!(
            "the public API of {krate} differs from testing/boundary/api/{krate}.txt ({total} lines):\n{}",
            shown.join("\n")
        ));
    }
    if failures.is_empty() {
        return Ok(());
    }
    bail!(
        "{}\n\nThese listings are the signal the outer lanes read: a change to them needs the core \
         lane's review. If the change is meant, run `{BLESS}=1 cargo test -p sw-boundary --test api` \
         and commit the listings for that review; otherwise keep the item as it was.",
        failures.join("\n\n")
    )
}

/// The listing of a crate held in memory, by file path from `src/`.
fn fixture(files: &[(&str, &str)]) -> Result<Vec<String>> {
    let files: BTreeMap<PathBuf, String> = files
        .iter()
        .map(|(path, text)| (Path::new("src").join(path), (*text).to_string()))
        .collect();
    let read = |path: &Path| files.get(path).cloned();
    lister::list("fixture", Path::new("src/lib.rs"), &read)
}

fn has(lines: &[String], want: &str) -> bool {
    lines.iter().any(|l| l == want)
}

#[test]
fn an_item_is_public_only_when_every_module_on_its_path_is() -> Result<()> {
    let lines = fixture(&[
        (
            "lib.rs",
            "pub mod open; mod closed; pub(crate) mod crate_only;\n\
             pub fn top() {}\nfn private() {}\npub(crate) fn crate_fn() {}",
        ),
        (
            "open.rs",
            "pub mod inner { pub fn deep() {} pub(super) fn up() {} }\n\
             pub struct S { pub a: u8, b: u8 }\npub(in crate) fn restricted() {}",
        ),
        ("closed.rs", "pub fn hidden() {}"),
        ("crate_only.rs", "pub fn hidden_too() {}"),
    ])?;
    for want in [
        "fixture::top: fn top()",
        "fixture::open: mod",
        "fixture::open::inner: mod",
        "fixture::open::inner::deep: fn deep()",
        "fixture::open::S: struct S {..}",
        "fixture::open::S.a: u8",
    ] {
        ensure!(has(&lines, want), "missing {want:?} in {lines:#?}");
    }
    for unwanted in [
        "private",
        "crate_fn",
        "hidden",
        "up()",
        "restricted",
        "S.b",
        "closed",
    ] {
        ensure!(
            !lines.iter().any(|l| l.contains(unwanted)),
            "{unwanted:?} is listed: {lines:#?}"
        );
    }
    Ok(())
}

#[test]
fn a_reexport_lists_the_item_under_its_public_path() -> Result<()> {
    let lines = fixture(&[
        (
            "lib.rs",
            "mod private; pub mod open;\npub use private::{Thing, make as build};\n\
             pub use open::Shared;\npub use serde::Serialize;\npub use private::all::*;",
        ),
        (
            "private.rs",
            "pub struct Thing(pub u32);\npub fn make() -> Thing { Thing(1) }\n\
             pub mod all { pub enum E { A, B(u8) } }",
        ),
        ("open.rs", "pub struct Shared;"),
    ])?;
    for want in [
        "fixture::Thing: struct Thing()",
        "fixture::Thing.0: u32",
        "fixture::build: fn make() -> Thing",
        "fixture::Serialize: pub use serde::Serialize",
        "fixture::E: enum E",
        "fixture::E::B: B(u8)",
        "fixture::Shared: struct Shared;",
        "fixture::open::Shared: pub use fixture::Shared",
    ] {
        ensure!(has(&lines, want), "missing {want:?} in {lines:#?}");
    }
    Ok(())
}

#[test]
fn a_gated_item_carries_its_gates_and_a_test_item_is_left_out() -> Result<()> {
    let lines = fixture(&[(
        "lib.rs",
        "#[cfg(feature = \"faults\")] pub mod faults { pub fn inject() {} }\n\
         #[cfg(unix)] pub fn unix_only() {}\n#[cfg(test)] pub fn test_only() {}\n\
         #[cfg(test)] mod tests { pub fn t() {} }\n\
         #[derive(Debug, Clone)] #[non_exhaustive] pub struct D;",
    )])?;
    for want in [
        "fixture::faults: mod  #[cfg(feature = \"faults\")]",
        "fixture::faults::inject: fn inject()  #[cfg(feature = \"faults\")]",
        "fixture::unix_only: fn unix_only()  #[cfg(unix)]",
        "fixture::D: struct D;  #[derive(Clone, Debug)] #[non_exhaustive]",
    ] {
        ensure!(has(&lines, want), "missing {want:?} in {lines:#?}");
    }
    ensure!(
        !lines
            .iter()
            .any(|l| l.contains("test_only") || l.contains("::t:")),
        "{lines:#?}"
    );
    Ok(())
}

#[test]
fn generics_lifetimes_and_impls_print_stably() -> Result<()> {
    let lines = fixture(&[(
        "lib.rs",
        "pub struct W<'a, T: Clone + 'a> where T: Send { pub r: &'a T }\n\
         impl<'a, T: Clone + Send> W<'a, T> { pub fn get(&self) -> &'a T { self.r } fn hidden(&self) {} }\n\
         impl<'a, T: Clone + Send> std::fmt::Debug for W<'a, T> { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) } }\n\
         pub trait K { type Out; fn run(&self) -> Self::Out; fn tick(&self) {} }\n\
         impl K for String { type Out = u8; fn run(&self) -> u8 { 0 } }\n\
         pub fn apply<F>(f: F) -> impl Iterator<Item = u8> where F: Fn(u8) -> u8 { std::iter::empty() }",
    )])?;
    for want in [
        "fixture::W: struct W<'a, T: Clone + 'a> where T: Send {}",
        "fixture::W.r: &'a T",
        "fixture::W: impl<'a, T: Clone + Send> W<'a, T> :: fn get(&self) -> &'a T",
        "fixture::W: impl<'a, T: Clone + Send> std::fmt::Debug for W<'a, T>",
        "fixture::K: trait K",
        "fixture::K: trait item type Out",
        "fixture::K: trait item fn run(&self) -> Self::Out",
        "fixture::K: trait item fn tick(&self) (provided)",
        "fixture::K: impl K for String",
        "fixture::K: impl K for String :: type Out = u8",
        "fixture::apply: fn apply<F>(f: F) -> impl Iterator<Item = u8> where F: Fn(u8) -> u8",
    ] {
        ensure!(has(&lines, want), "missing {want:?} in {lines:#?}");
    }
    ensure!(!lines.iter().any(|l| l.contains("hidden")), "{lines:#?}");
    Ok(())
}

#[test]
fn formatting_comments_and_bodies_do_not_change_the_listing() -> Result<()> {
    let tight = fixture(&[(
        "lib.rs",
        "pub fn f<T:Clone>(a:u8,b:Vec<T>)->Option<u8>{Some(a)}\n\
         pub struct S{pub a:u8}\nfn private(){}",
    )])?;
    let loose = fixture(&[(
        "lib.rs",
        "/// Documented now.\npub fn f<\n    T: Clone,\n>(\n    a: u8, // the first\n    b: Vec<T>,\n) -> Option<u8> {\n    \
         let _ = b;\n    None\n}\n\n/// A struct.\npub struct S {\n    /// A field.\n    pub a: u8,\n}\n\
         fn private() { let changed = 1; drop(changed); }\nfn another_private() {}",
    )])?;
    ensure!(tight == loose, "{tight:#?}\n!=\n{loose:#?}");
    Ok(())
}

/// The items a crate's own macro makes, read from its transcriber and the invocation, as the
/// kernel's `reasons!` makes a const for each reason and the list of them all.
#[test]
fn a_local_macros_public_items_are_listed_as_made_by_it() -> Result<()> {
    let lines = fixture(&[(
        "lib.rs",
        "macro_rules! reasons {\n\
         ($($(#[$doc:meta])* $name:ident => $next:literal),* $(,)?) => {\n\
         $($(#[$doc])* pub const $name: Reason = Reason::new(stringify!($name));)*\n\
         pub const ALL: &[Reason] = &[$($name),*];\n\
         fn hidden() {}\n\
         };\n}\n\
         reasons! {\n/// The first.\nSW_ONE => \"Do one.\",\nSW_TWO => \"Do two.\",\n}\n\
         pub struct Reason;",
    )])?;
    for want in [
        "fixture::SW_ONE: const SW_ONE: Reason, made by reasons!",
        "fixture::SW_TWO: const SW_TWO: Reason, made by reasons!",
        "fixture::ALL: const ALL: &[Reason], made by reasons!",
    ] {
        ensure!(has(&lines, want), "missing {want:?} in {lines:#?}");
    }
    ensure!(
        !lines
            .iter()
            .any(|l| l.contains("invoked here") || l.contains("hidden")),
        "{lines:#?}"
    );
    Ok(())
}

/// An item compiled only in the crate's tests is left out however its cfg spells `test`.
#[test]
fn an_item_under_any_test_only_cfg_is_left_out() -> Result<()> {
    let lines = fixture(&[(
        "lib.rs",
        "#[cfg(all(feature = \"faults\", test))] pub fn a() {}\n\
         #[cfg(all(test, unix))] pub fn b() {}\n\
         #[cfg(any(test, feature = \"faults\"))] pub fn kept() {}\n\
         #[cfg(not(test))] pub fn shipped() {}",
    )])?;
    ensure!(
        !lines
            .iter()
            .any(|l| l.contains("fn a()") || l.contains("fn b()")),
        "{lines:#?}"
    );
    ensure!(
        lines.iter().any(|l| l.contains("fn kept()"))
            && lines.iter().any(|l| l.contains("fn shipped()")),
        "{lines:#?}"
    );
    Ok(())
}

#[test]
fn a_macro_invocation_is_named_and_an_exported_macro_listed() -> Result<()> {
    let lines = fixture(&[(
        "lib.rs",
        "#[macro_export] macro_rules! ids { () => {} }\nmacro_rules! local { () => {} }\n\
         ids!(LeaseId);\nmod hidden_mod { ids!(Hidden); }",
    )])?;
    for want in [
        "fixture: macro_rules! ids",
        "fixture: ids! invoked here; what it makes is not listed",
    ] {
        ensure!(has(&lines, want), "missing {want:?} in {lines:#?}");
    }
    ensure!(
        !lines
            .iter()
            .any(|l| l.contains("local") || l.contains("Hidden")),
        "{lines:#?}"
    );
    Ok(())
}
