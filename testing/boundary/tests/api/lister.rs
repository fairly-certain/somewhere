//! The public API lister (development-loop-plan.md, "Phase 4", item 6): it parses a crate's
//! sources with `syn`, following `mod` declarations from the crate root, and lists every item a
//! crate outside it can name, one line each. cargo-public-api needs a nightly toolchain, so the
//! listing reads the sources instead of rustdoc's JSON.
//!
//! An item is public when its own visibility is `pub` and every module on its path is `pub`,
//! or when a `pub use` re-exports it. `pub(crate)`, `pub(super)`, `pub(in …)` and private items
//! are left out, and so is everything under `#[cfg(test)]`. Each item is listed once, under its
//! shortest public path; another public path to it is listed as an alias. A line carries the
//! item's `cfg` gates, its enclosing modules' and its own, so a gated item shows as gated.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::made;
use syn::punctuated::Punctuated;
use syn::{
    Attribute, Fields, File, ImplItem, Item, Path as SynPath, Token, TraitItem, Type, UseTree,
    Visibility,
};

/// Reads a source file; `None` when it does not exist.
pub(crate) type Read<'a> = &'a dyn Fn(&Path) -> Option<String>;

/// One module of the crate, as its sources declare it.
struct Module {
    parent: Option<usize>,
    items: Vec<Item>,
    /// The `cfg` gates of this module and every module above it.
    gates: Vec<String>,
    /// The names this module defines or imports, any visibility.
    names: BTreeMap<String, Vec<Entry>>,
    /// The glob imports, `use path::*`.
    globs: Vec<Glob>,
}

#[derive(Clone)]
struct Entry {
    public: bool,
    kind: EntryKind,
    gates: Vec<String>,
}

#[derive(Clone)]
enum EntryKind {
    /// An item of this module, by its index in `items`.
    Item(usize),
    /// A child module, by its id; `public` is the `mod` item's visibility.
    Module(usize),
    /// A `use`, by the path it imports.
    Use(Vec<String>),
    /// An `extern crate`, by the crate's name.
    Extern(String),
}

struct Glob {
    public: bool,
    path: Vec<String>,
    gates: Vec<String>,
}

/// What a name resolves to.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    /// An item: its module and index.
    Item(usize, usize),
    Module(usize),
    /// A path into another crate, which this listing does not follow.
    External(String),
    /// An enum's variant, named by a `use`.
    Variant(String),
    /// A path this listing cannot find, such as an item a macro makes.
    Unresolved(String),
}

/// The deepest chain of `use`s the resolver follows.
const DEPTH: usize = 24;

/// The crate's modules.
struct Crate {
    name: String,
    modules: Vec<Module>,
}

/// Lists the public API of the crate named `name`, whose root file is `root`, as sorted lines.
pub(crate) fn list(name: &str, root: &Path, read: Read<'_>) -> Result<Vec<String>> {
    let krate = Crate::load(name, root, read)?;
    let mut lines = krate.surface()?;
    lines.sort();
    lines.dedup();
    Ok(lines)
}

impl Crate {
    fn load(name: &str, root: &Path, read: Read<'_>) -> Result<Self> {
        let text = read(root).with_context(|| format!("reading {}", root.display()))?;
        let file: File =
            syn::parse_file(&text).with_context(|| format!("parsing {}", root.display()))?;
        let dir = root.parent().map(Path::to_path_buf).unwrap_or_default();
        let mut krate = Self {
            name: name.replace('-', "_"),
            modules: Vec::new(),
        };
        krate.add(None, file.items, dir, Vec::new(), read)?;
        Ok(krate)
    }

    /// Adds a module with its items, and its child modules after it.
    fn add(
        &mut self,
        parent: Option<usize>,
        items: Vec<Item>,
        dir: PathBuf,
        gates: Vec<String>,
        read: Read<'_>,
    ) -> Result<usize> {
        let id = self.modules.len();
        self.modules.push(Module {
            parent,
            items: Vec::new(),
            gates: gates.clone(),
            names: BTreeMap::new(),
            globs: Vec::new(),
        });
        let mut names: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
        let mut globs = Vec::new();
        let mut kept = Vec::new();
        for item in items {
            if is_test_only(attrs_of(&item)) {
                continue;
            }
            let index = kept.len();
            let item_gates = cfgs(attrs_of(&item));
            match &item {
                Item::Mod(m) => {
                    let name = m.ident.to_string();
                    let child_dir = dir.join(&name);
                    let mut child_gates = gates.clone();
                    child_gates.extend(item_gates.clone());
                    let child = match &m.content {
                        Some((_, inner)) => {
                            self.add(Some(id), inner.clone(), child_dir, child_gates, read)?
                        }
                        None => {
                            let (file, file_dir) = module_file(&dir, &name, &m.attrs, read)?;
                            let text = read(&file)
                                .with_context(|| format!("reading {}", file.display()))?;
                            let parsed = syn::parse_file(&text)
                                .with_context(|| format!("parsing {}", file.display()))?;
                            self.add(Some(id), parsed.items, file_dir, child_gates, read)?
                        }
                    };
                    names.entry(name).or_default().push(Entry {
                        public: is_pub(&m.vis),
                        kind: EntryKind::Module(child),
                        gates: item_gates,
                    });
                }
                Item::Use(u) => {
                    let mut leaves = Vec::new();
                    flatten(&u.tree, Vec::new(), &mut leaves);
                    for (path, name) in leaves {
                        match name {
                            None => globs.push(Glob {
                                public: is_pub(&u.vis),
                                path,
                                gates: item_gates.clone(),
                            }),
                            Some(name) if name == "_" => {}
                            Some(name) => names.entry(name).or_default().push(Entry {
                                public: is_pub(&u.vis),
                                kind: EntryKind::Use(path),
                                gates: item_gates.clone(),
                            }),
                        }
                    }
                }
                Item::ExternCrate(e) => {
                    let name = e
                        .rename
                        .as_ref()
                        .map_or_else(|| e.ident.to_string(), |(_, r)| r.to_string());
                    names.entry(name).or_default().push(Entry {
                        public: is_pub(&e.vis),
                        kind: EntryKind::Extern(e.ident.to_string()),
                        gates: item_gates,
                    });
                }
                other => {
                    if let Some((name, public)) = item_name(other) {
                        names.entry(name).or_default().push(Entry {
                            public,
                            kind: EntryKind::Item(index),
                            gates: item_gates,
                        });
                    }
                }
            }
            kept.push(item);
        }
        let module = &mut self.modules[id];
        module.items = kept;
        module.names = names;
        module.globs = globs;
        Ok(id)
    }

    /// Every name `segments` can mean from module `from`.
    fn resolve(&self, from: usize, segments: &[String], depth: usize) -> Vec<Target> {
        let Some((first, rest)) = segments.split_first() else {
            return Vec::new();
        };
        if depth > DEPTH {
            return vec![Target::Unresolved(segments.join("::"))];
        }
        let mut current = match first.as_str() {
            "crate" => vec![Target::Module(0)],
            "self" => vec![Target::Module(from)],
            "super" => self.modules[from]
                .parent
                .map(Target::Module)
                .into_iter()
                .collect(),
            _ => {
                let found = self.lookup(from, first, depth + 1);
                if found.is_empty() {
                    return vec![Target::External(segments.join("::"))];
                }
                found
            }
        };
        for segment in rest {
            let mut next = Vec::new();
            for target in current {
                match target {
                    Target::Module(m) if segment == "super" => {
                        next.extend(self.modules[m].parent.map(Target::Module));
                    }
                    Target::Module(m) => next.extend(self.lookup(m, segment, depth + 1)),
                    Target::Item(m, i) => {
                        if let Item::Enum(e) = &self.modules[m].items[i]
                            && e.variants.iter().any(|v| v.ident == segment)
                        {
                            next.push(Target::Variant(format!("{}::{segment}", e.ident)));
                        }
                    }
                    Target::External(path) => {
                        next.push(Target::External(format!("{path}::{segment}")))
                    }
                    Target::Variant(_) | Target::Unresolved(_) => {}
                }
            }
            current = next;
        }
        if current.is_empty() {
            return vec![Target::Unresolved(segments.join("::"))];
        }
        current.sort();
        current.dedup();
        current
    }

    /// What `name` means inside module `m`: its own items and imports, then its glob imports.
    fn lookup(&self, m: usize, name: &str, depth: usize) -> Vec<Target> {
        if depth > DEPTH {
            return Vec::new();
        }
        let module = &self.modules[m];
        let mut out = Vec::new();
        for entry in module.names.get(name).into_iter().flatten() {
            match &entry.kind {
                EntryKind::Item(i) => out.push(Target::Item(m, *i)),
                EntryKind::Module(c) => out.push(Target::Module(*c)),
                EntryKind::Use(path) => out.extend(self.resolve(m, path, depth + 1)),
                EntryKind::Extern(krate) => out.push(Target::External(krate.clone())),
            }
        }
        if out.is_empty() {
            for glob in &module.globs {
                for target in self.resolve(m, &glob.path, depth + 1) {
                    match target {
                        Target::Module(g) if g != m => out.extend(self.lookup(g, name, depth + 1)),
                        Target::Item(gm, gi) => {
                            if let Item::Enum(e) = &self.modules[gm].items[gi]
                                && e.variants.iter().any(|v| v.ident == name)
                            {
                                out.push(Target::Variant(format!("{}::{name}", e.ident)));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        out.retain(|t| !matches!(t, Target::Unresolved(_)));
        out
    }

    /// The names module `m` exports to a crate outside: its `pub` items and `pub mod`s, and
    /// what its `pub use`s name. Each comes with the gates of the line that exports it.
    fn exports(&self, m: usize, depth: usize) -> Vec<(String, Target, Vec<String>)> {
        let module = &self.modules[m];
        let mut out = Vec::new();
        for (name, entries) in &module.names {
            for entry in entries.iter().filter(|e| e.public) {
                match &entry.kind {
                    EntryKind::Item(i) => out.push((name.clone(), Target::Item(m, *i), Vec::new())),
                    EntryKind::Module(c) => {
                        out.push((name.clone(), Target::Module(*c), Vec::new()));
                    }
                    EntryKind::Use(path) => {
                        for target in self.resolve(m, path, 0) {
                            out.push((name.clone(), target, entry.gates.clone()));
                        }
                    }
                    EntryKind::Extern(krate) => {
                        out.push((
                            name.clone(),
                            Target::External(krate.clone()),
                            entry.gates.clone(),
                        ));
                    }
                }
            }
        }
        if depth > DEPTH {
            return out;
        }
        for glob in module.globs.iter().filter(|g| g.public) {
            for target in self.resolve(m, &glob.path, 0) {
                match target {
                    Target::Module(g) if g != m => {
                        for (name, target, mut gates) in self.exports(g, depth + 1) {
                            if module.names.contains_key(&name) {
                                continue;
                            }
                            gates.extend(glob.gates.clone());
                            out.push((name, target, gates));
                        }
                    }
                    Target::Item(gm, gi) => {
                        if let Item::Enum(e) = &self.modules[gm].items[gi] {
                            for v in &e.variants {
                                out.push((
                                    v.ident.to_string(),
                                    Target::Variant(format!("{}::{}", e.ident, v.ident)),
                                    glob.gates.clone(),
                                ));
                            }
                        }
                    }
                    Target::External(path) => {
                        out.push((
                            "*".into(),
                            Target::External(format!("{path}::*")),
                            glob.gates.clone(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// Every public line: a walk of the public modules from the root, breadth first, then the
    /// items found, the impls of public types and traits, and the exported macros.
    fn surface(&self) -> Result<Vec<String>> {
        let mut lines = Vec::new();
        let mut module_paths: BTreeMap<usize, String> = BTreeMap::new();
        let mut item_paths: BTreeMap<(usize, usize), BTreeSet<(usize, String)>> = BTreeMap::new();
        let mut queue = VecDeque::from([(0usize, self.name.clone())]);
        module_paths.insert(0, self.name.clone());
        while let Some((m, path)) = queue.pop_front() {
            for (name, target, gates) in self.exports(m, 0) {
                let at = format!("{path}::{name}");
                let tail = tail(&gates);
                match target {
                    Target::Module(c) => {
                        if let Some(first) = module_paths.get(&c) {
                            lines.push(format!("{at}: pub use {first}{tail}"));
                            continue;
                        }
                        module_paths.insert(c, at.clone());
                        lines.push(format!(
                            "{at}: mod{}",
                            tail_of(&self.modules[c].gates, &gates)
                        ));
                        queue.push_back((c, at));
                    }
                    Target::Item(dm, di) => {
                        item_paths
                            .entry((dm, di))
                            .or_default()
                            .insert((at.matches("::").count(), at));
                    }
                    Target::External(external) => {
                        lines.push(format!("{at}: pub use {external}{tail}"))
                    }
                    Target::Variant(variant) => {
                        lines.push(format!("{at}: pub use {variant}{tail}"))
                    }
                    Target::Unresolved(missing) => lines.push(format!(
                        "{at}: pub use {missing} (not found: a macro may make it){tail}"
                    )),
                }
            }
            for item in &self.modules[m].items {
                if let Item::Macro(mac) = item
                    && mac.ident.is_none()
                {
                    let name = path_text(&mac.mac.path);
                    let gates = tail_of(&self.modules[m].gates, &cfgs(&mac.attrs));
                    let made = match self.local_macro(&name) {
                        Some(def) => {
                            made::expand(&path, &name, &made::templates(def)?, &mac.mac, &gates)?
                        }
                        None => Vec::new(),
                    };
                    if made.is_empty() {
                        lines.push(format!(
                            "{path}: {name}! invoked here; what it makes is not listed{gates}"
                        ));
                    }
                    lines.extend(made);
                }
            }
        }
        let mut canonical: BTreeMap<(usize, usize), String> = BTreeMap::new();
        for (def, paths) in &item_paths {
            let mut paths = paths.iter();
            let Some((_, first)) = paths.next() else {
                continue;
            };
            canonical.insert(*def, first.clone());
            for (_, other) in paths {
                lines.push(format!("{other}: pub use {first}"));
            }
        }
        for ((m, i), path) in &canonical {
            let gates = &self.modules[*m].gates;
            lines.extend(item_lines(path, &self.modules[*m].items[*i], gates)?);
        }
        lines.extend(self.impl_lines(&canonical)?);
        for module in &self.modules {
            for item in &module.items {
                if let Item::Macro(mac) = item
                    && let Some(ident) = &mac.ident
                    && mac.attrs.iter().any(|a| a.path().is_ident("macro_export"))
                {
                    lines.push(format!("{}: macro_rules! {ident}", self.name));
                }
            }
        }
        Ok(lines)
    }

    /// The crate's own `macro_rules!` named `name`, when there is one.
    fn local_macro(&self, name: &str) -> Option<&syn::Macro> {
        self.modules
            .iter()
            .flat_map(|m| &m.items)
            .find_map(|item| match item {
                Item::Macro(def) if def.ident.as_ref().is_some_and(|i| i == name) => Some(&def.mac),
                _ => None,
            })
    }

    /// The impls whose type, or failing that whose trait, is a public item of this crate.
    fn impl_lines(&self, canonical: &BTreeMap<(usize, usize), String>) -> Result<Vec<String>> {
        let mut lines = Vec::new();
        for (m, module) in self.modules.iter().enumerate() {
            for item in &module.items {
                let Item::Impl(imp) = item else { continue };
                let owner = self.owner(m, &imp.self_ty, canonical).or_else(|| {
                    let (trait_path, _) = imp.trait_.as_ref()?;
                    self.owner_of_path(m, trait_path, canonical)
                });
                let Some(owner) = owner else { continue };
                let mut gates = module.gates.clone();
                gates.extend(cfgs(&imp.attrs));
                let mut header = imp.clone();
                header.attrs.clear();
                header.items.clear();
                let header = strip_body(&render(Item::Impl(header))?);
                if imp.trait_.is_some() {
                    lines.push(format!("{owner}: {header}{}", tail(&gates)));
                    for member in &imp.items {
                        if let ImplItem::Type(t) = member {
                            let mut item_gates = gates.clone();
                            item_gates.extend(cfgs(&t.attrs));
                            let mut t = t.clone();
                            t.attrs.clear();
                            let text = render_impl_item(ImplItem::Type(t))?;
                            lines.push(format!("{owner}: {header} :: {text}{}", tail(&item_gates)));
                        }
                    }
                    continue;
                }
                for member in &imp.items {
                    let (public, attrs) = match member {
                        ImplItem::Fn(f) => (is_pub(&f.vis), &f.attrs),
                        ImplItem::Const(c) => (is_pub(&c.vis), &c.attrs),
                        ImplItem::Type(t) => (is_pub(&t.vis), &t.attrs),
                        _ => (false, &imp.attrs),
                    };
                    if !public || is_test_only(attrs) {
                        continue;
                    }
                    let mut item_gates = gates.clone();
                    item_gates.extend(cfgs(attrs));
                    let mut member = member.clone();
                    match &mut member {
                        ImplItem::Fn(f) => {
                            f.attrs.clear();
                            f.vis = Visibility::Inherited;
                            f.block = empty_block()?;
                        }
                        ImplItem::Const(c) => {
                            c.attrs.clear();
                            c.vis = Visibility::Inherited;
                        }
                        ImplItem::Type(t) => {
                            t.attrs.clear();
                            t.vis = Visibility::Inherited;
                        }
                        _ => {}
                    }
                    let text = render_impl_item(member)?;
                    lines.push(format!("{owner}: {header} :: {text}{}", tail(&item_gates)));
                }
            }
        }
        Ok(lines)
    }

    /// The public path of the item a type names, when it is one of this crate's.
    fn owner(
        &self,
        m: usize,
        ty: &Type,
        canonical: &BTreeMap<(usize, usize), String>,
    ) -> Option<String> {
        match ty {
            Type::Path(p) if p.qself.is_none() => self.owner_of_path(m, &p.path, canonical),
            Type::Reference(r) => self.owner(m, &r.elem, canonical),
            Type::Paren(p) => self.owner(m, &p.elem, canonical),
            Type::Group(g) => self.owner(m, &g.elem, canonical),
            _ => None,
        }
    }

    fn owner_of_path(
        &self,
        m: usize,
        path: &SynPath,
        canonical: &BTreeMap<(usize, usize), String>,
    ) -> Option<String> {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        self.resolve(m, &segments, 0)
            .into_iter()
            .find_map(|t| match t {
                Target::Item(dm, di) => canonical.get(&(dm, di)).cloned(),
                _ => None,
            })
    }
}

/// The file of `mod name;` declared in a module whose children live in `dir`: a `#[path]`
/// attribute's file, else `dir/name.rs`, else `dir/name/mod.rs`. It answers the file and the
/// directory that file's own children live in.
fn module_file(
    dir: &Path,
    name: &str,
    attrs: &[Attribute],
    read: Read<'_>,
) -> Result<(PathBuf, PathBuf)> {
    for attr in attrs {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(lit) = &nv.value
            && let syn::Lit::Str(s) = &lit.lit
        {
            let parent = dir.parent().unwrap_or(dir);
            let file = parent.join(s.value());
            let file_dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
            return Ok((file, file_dir));
        }
    }
    let flat = dir.join(format!("{name}.rs"));
    if read(&flat).is_some() {
        return Ok((flat, dir.join(name)));
    }
    let nested = dir.join(name).join("mod.rs");
    if read(&nested).is_some() {
        return Ok((nested, dir.join(name)));
    }
    bail!(
        "mod {name}; has no file: neither {} nor {}",
        flat.display(),
        nested.display()
    )
}

/// The leaves of a `use` tree: each imported path and the name it binds, `None` for a glob.
fn flatten(tree: &UseTree, prefix: Vec<String>, out: &mut Vec<(Vec<String>, Option<String>)>) {
    match tree {
        UseTree::Path(p) => {
            let mut prefix = prefix;
            prefix.push(p.ident.to_string());
            flatten(&p.tree, prefix, out);
        }
        UseTree::Name(n) => {
            let ident = n.ident.to_string();
            if ident == "self" {
                let name = prefix.last().cloned();
                out.push((prefix, name));
            } else {
                let mut path = prefix;
                path.push(ident.clone());
                out.push((path, Some(ident)));
            }
        }
        UseTree::Rename(r) => {
            let ident = r.ident.to_string();
            let mut path = prefix;
            if ident != "self" {
                path.push(ident);
            }
            out.push((path, Some(r.rename.to_string())));
        }
        UseTree::Glob(_) => out.push((prefix, None)),
        UseTree::Group(g) => {
            for tree in &g.items {
                flatten(tree, prefix.clone(), out);
            }
        }
    }
}

fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

/// An item's name and whether it is `pub`, for the items a path can name.
fn item_name(item: &Item) -> Option<(String, bool)> {
    let (ident, vis) = match item {
        Item::Const(i) => (&i.ident, &i.vis),
        Item::Enum(i) => (&i.ident, &i.vis),
        Item::Fn(i) => (&i.sig.ident, &i.vis),
        Item::Static(i) => (&i.ident, &i.vis),
        Item::Struct(i) => (&i.ident, &i.vis),
        Item::Trait(i) => (&i.ident, &i.vis),
        Item::TraitAlias(i) => (&i.ident, &i.vis),
        Item::Type(i) => (&i.ident, &i.vis),
        Item::Union(i) => (&i.ident, &i.vis),
        _ => return None,
    };
    Some((ident.to_string(), is_pub(vis)))
}

fn attrs_of(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

/// Whether the attributes compile the item only in the crate's own tests.
fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg") && a.parse_args::<syn::Meta>().is_ok_and(|m| needs_test(&m))
    })
}

/// Whether a cfg predicate holds only under `test`: `test` itself, an `all(...)` with a part
/// that needs it, or an `any(...)` whose every part does. `not(...)` never does.
fn needs_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::List(list) => {
            let Ok(parts) =
                list.parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                parts.iter().any(needs_test)
            } else if list.path.is_ident("any") {
                !parts.is_empty() && parts.iter().all(needs_test)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// The `cfg` gates among the attributes, as written.
fn cfgs(attrs: &[Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .filter_map(|a| attr_text(a).ok())
        .collect()
}

/// The attributes a line carries besides its gates: what changes how another crate may use
/// the item. Derives are sorted, so their order in the source does not matter.
fn marks(attrs: &[Attribute]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for attr in attrs {
        let path = attr.path();
        if path.is_ident("derive") {
            let names = attr
                .parse_args_with(Punctuated::<SynPath, Token![,]>::parse_terminated)
                .context("a derive's list")?;
            let mut names: Vec<String> = names.iter().map(path_text).collect();
            names.sort();
            out.push(format!("#[derive({})]", names.join(", ")));
        } else if path.is_ident("cfg_attr")
            || path.is_ident("non_exhaustive")
            || path.is_ident("repr")
        {
            out.push(attr_text(attr)?);
        } else if path.is_ident("doc") && attr_text(attr)? == "#[doc(hidden)]" {
            out.push("#[doc(hidden)]".into());
        }
    }
    out.sort();
    Ok(out)
}

fn tail(gates: &[String]) -> String {
    if gates.is_empty() {
        String::new()
    } else {
        format!("  {}", gates.join(" "))
    }
}

fn tail_of(outer: &[String], own: &[String]) -> String {
    let mut all = outer.to_vec();
    all.extend(own.iter().cloned());
    tail(&all)
}

/// The lines of one public item at `path`, gated by its module's gates.
fn item_lines(path: &str, item: &Item, module_gates: &[String]) -> Result<Vec<String>> {
    let attrs = attrs_of(item);
    let mut gates = module_gates.to_vec();
    gates.extend(cfgs(attrs));
    let mut marked = gates.clone();
    marked.extend(marks(attrs)?);
    let head = tail(&marked);
    let mut lines = Vec::new();
    let mut item = item.clone();
    match &mut item {
        Item::Fn(f) => {
            f.attrs.clear();
            f.vis = Visibility::Inherited;
            *f.block = empty_block()?;
            lines.push(format!("{path}: {}{head}", strip_body(&render(item)?)));
        }
        Item::Struct(s) => {
            s.attrs.clear();
            s.vis = Visibility::Inherited;
            let fields = std::mem::replace(&mut s.fields, Fields::Unit);
            let shape = shape(&fields);
            let text = render(item)?;
            let text = text.trim_end_matches(';');
            lines.push(format!("{path}: {text}{shape}{head}"));
            lines.extend(field_lines(path, &fields, &gates)?);
        }
        Item::Union(u) => {
            u.attrs.clear();
            u.vis = Visibility::Inherited;
            let fields = Fields::Named(std::mem::replace(
                &mut u.fields,
                syn::parse_str("{}").context("an empty field list")?,
            ));
            let text = strip_body(&render(item)?);
            lines.push(format!("{path}: {text}{}{head}", shape(&fields)));
            lines.extend(field_lines(path, &fields, &gates)?);
        }
        Item::Enum(e) => {
            e.attrs.clear();
            e.vis = Visibility::Inherited;
            let variants = std::mem::take(&mut e.variants);
            lines.push(format!("{path}: {}{head}", strip_body(&render(item)?)));
            for v in variants {
                let mut variant_gates = gates.clone();
                variant_gates.extend(cfgs(&v.attrs));
                if is_test_only(&v.attrs) {
                    continue;
                }
                let mut text = format!("{}{}", v.ident, fields_text(&v.fields)?);
                if let Some((_, expr)) = &v.discriminant {
                    text.push_str(&format!(" = {}", expr_text(expr)?));
                }
                lines.push(format!(
                    "{path}::{}: {text}{}",
                    v.ident,
                    tail(&variant_gates)
                ));
            }
        }
        Item::Trait(t) => {
            t.attrs.clear();
            t.vis = Visibility::Inherited;
            let members = std::mem::take(&mut t.items);
            lines.push(format!("{path}: {}{head}", strip_body(&render(item)?)));
            for member in members {
                let (attrs, provided) = match &member {
                    TraitItem::Fn(f) => (f.attrs.clone(), f.default.is_some()),
                    TraitItem::Const(c) => (c.attrs.clone(), c.default.is_some()),
                    TraitItem::Type(t) => (t.attrs.clone(), t.default.is_some()),
                    _ => continue,
                };
                if is_test_only(&attrs) {
                    continue;
                }
                let mut member_gates = gates.clone();
                member_gates.extend(cfgs(&attrs));
                let mut member = member;
                match &mut member {
                    TraitItem::Fn(f) => {
                        f.attrs.clear();
                        f.default = None;
                        f.semi_token = Some(Default::default());
                    }
                    TraitItem::Const(c) => {
                        c.attrs.clear();
                        c.default = None;
                    }
                    TraitItem::Type(t) => {
                        t.attrs.clear();
                        t.default = None;
                    }
                    _ => {}
                }
                let text = render_trait_item(member)?;
                let provided = if provided { " (provided)" } else { "" };
                lines.push(format!(
                    "{path}: trait item {text}{provided}{}",
                    tail(&member_gates)
                ));
            }
        }
        Item::Const(c) => {
            c.attrs.clear();
            c.vis = Visibility::Inherited;
            lines.push(format!(
                "{path}: {}{head}",
                render(item)?.trim_end_matches(';')
            ));
        }
        Item::Static(s) => {
            s.attrs.clear();
            s.vis = Visibility::Inherited;
            lines.push(format!(
                "{path}: {}{head}",
                render(item)?.trim_end_matches(';')
            ));
        }
        Item::Type(t) => {
            t.attrs.clear();
            t.vis = Visibility::Inherited;
            lines.push(format!(
                "{path}: {}{head}",
                render(item)?.trim_end_matches(';')
            ));
        }
        Item::TraitAlias(t) => {
            t.attrs.clear();
            t.vis = Visibility::Inherited;
            lines.push(format!(
                "{path}: {}{head}",
                render(item)?.trim_end_matches(';')
            ));
        }
        _ => {}
    }
    Ok(lines)
}

/// The fields' shape after a struct's header: `{..}` or `(..)` when some are private.
fn shape(fields: &Fields) -> &'static str {
    let private = fields.iter().any(|f| !is_pub(&f.vis));
    match (fields, private) {
        (Fields::Named(_), true) => " {..}",
        (Fields::Named(_), false) => " {}",
        (Fields::Unnamed(_), true) => "(..)",
        (Fields::Unnamed(_), false) => "()",
        (Fields::Unit, _) => ";",
    }
}

/// One line for each `pub` field: `path.name: Type`, or `path.0: Type` for a tuple's.
fn field_lines(path: &str, fields: &Fields, gates: &[String]) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        if !is_pub(&field.vis) || is_test_only(&field.attrs) {
            continue;
        }
        let name = field
            .ident
            .as_ref()
            .map_or_else(|| index.to_string(), ToString::to_string);
        let mut field_gates = gates.to_vec();
        field_gates.extend(cfgs(&field.attrs));
        lines.push(format!(
            "{path}.{name}: {}{}",
            type_text(&field.ty)?,
            tail(&field_gates)
        ));
    }
    Ok(lines)
}

/// A variant's fields as written after its name: `(A, B)`, `{ a: A }` or nothing.
fn fields_text(fields: &Fields) -> Result<String> {
    Ok(match fields {
        Fields::Unit => String::new(),
        Fields::Unnamed(u) => {
            let types: Result<Vec<String>> = u.unnamed.iter().map(|f| type_text(&f.ty)).collect();
            format!("({})", types?.join(", "))
        }
        Fields::Named(n) => {
            let mut parts = Vec::new();
            for f in &n.named {
                let name = f
                    .ident
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                parts.push(format!("{name}: {}", type_text(&f.ty)?));
            }
            format!(" {{ {} }}", parts.join(", "))
        }
    })
}

fn path_text(path: &SynPath) -> String {
    let mut out = String::new();
    if path.leading_colon.is_some() {
        out.push_str("::");
    }
    let names: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    out.push_str(&names.join("::"));
    out
}

fn empty_block() -> Result<syn::Block> {
    syn::parse_str("{}").context("an empty block")
}

/// The source of one item as prettyplease prints it, on one line.
fn render(item: Item) -> Result<String> {
    let mut file: File = syn::parse_str("").context("an empty file")?;
    file.items.push(item);
    Ok(collapse(&prettyplease::unparse(&file)))
}

fn render_impl_item(member: ImplItem) -> Result<String> {
    let mut holder: syn::ItemImpl = syn::parse_str("impl __Holder {}").context("an impl")?;
    holder.items.push(member);
    let text = render(Item::Impl(holder))?;
    let inner = text
        .strip_prefix("impl __Holder {")
        .and_then(|t| t.strip_suffix('}'))
        .context("an impl item prints inside its impl")?;
    Ok(strip_body(inner.trim()).trim_end_matches(';').to_string())
}

fn render_trait_item(member: TraitItem) -> Result<String> {
    let mut holder: syn::ItemTrait = syn::parse_str("trait __Holder {}").context("a trait")?;
    holder.items.push(member);
    let text = render(Item::Trait(holder))?;
    let inner = text
        .strip_prefix("trait __Holder {")
        .and_then(|t| t.strip_suffix('}'))
        .context("a trait item prints inside its trait")?;
    Ok(inner.trim().trim_end_matches(';').to_string())
}

fn type_text(ty: &Type) -> Result<String> {
    let mut holder: syn::ItemType = syn::parse_str("type __T = ();").context("a type alias")?;
    *holder.ty = ty.clone();
    let text = render(Item::Type(holder))?;
    text.strip_prefix("type __T = ")
        .and_then(|t| t.strip_suffix(';'))
        .map(str::to_string)
        .context("a type prints inside its alias")
}

fn expr_text(expr: &syn::Expr) -> Result<String> {
    let mut holder: syn::ItemConst = syn::parse_str("const __C: () = ();").context("a const")?;
    *holder.expr = expr.clone();
    let text = render(Item::Const(holder))?;
    text.strip_prefix("const __C: () = ")
        .and_then(|t| t.strip_suffix(';'))
        .map(str::to_string)
        .context("an expression prints inside its const")
}

fn attr_text(attr: &Attribute) -> Result<String> {
    let mut holder: syn::ItemStruct = syn::parse_str("struct __S;").context("a struct")?;
    holder.attrs.push(attr.clone());
    let text = render(Item::Struct(holder))?;
    text.strip_suffix(" struct __S;")
        .map(str::to_string)
        .context("an attribute prints above its struct")
}

/// A body that prints as `{}` at the end, with the space before it, taken off.
fn strip_body(text: &str) -> String {
    let text = text.strip_suffix("{}").unwrap_or(text).trim_end();
    text.trim_end_matches(',').to_string()
}

/// prettyplease's lines joined into one, with the breaks it adds for width taken out, so a
/// line's text depends on the syntax alone.
fn collapse(text: &str) -> String {
    let mut out = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    for (from, to) in [
        ("( ", "("),
        (", )", ")"),
        (" )", ")"),
        ("[ ", "["),
        (", ]", "]"),
        ("< ", "<"),
        (", >", ">"),
        (", {", " {"),
    ] {
        while out.contains(from) {
            out = out.replace(from, to);
        }
    }
    out
}
