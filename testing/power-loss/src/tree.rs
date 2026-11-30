//! What a power loss leaves of a tree of plain files written outside SQLite, such as the
//! checkpoint exports a daemon writes into a folder (F156). Safe code.
//!
//! The model follows only what is reported to it through `sw_store::faults::observe`: each
//! file sync, folder sync and rename the durable writes make. It holds, for every folder of
//! the tree, the names it held at its last sync and the renames since then, and for every file
//! the content it had at its last sync. A power loss then puts the tree back, folder by folder
//! from the root down:
//!
//! - renames since the folder's last sync are undone, newest first;
//! - names created since the folder's last sync vanish, a folder with all it holds;
//! - a file whose name survives goes back to the content of its last sync, and a file created
//!   since the tree was enrolled and never synced is left empty, as POSIX allows and as a file
//!   system with delayed allocation leaves one.
//!
//! What the tree held when it was enrolled counts as synced. A deletion is taken as durable at
//! once, as the store folder's model takes it.
//!
//! A cut stops the model hearing syncs: from the cut on, a sync never reached the disk, while
//! a rename still moved a name, which the loss must undo. The process that made them is dead
//! in the world, which discards what it answered.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::CutAt;

/// What a reported event did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TreeEventKind {
    FileSynced,
    FolderSynced,
    Renamed,
}

/// One event the durable writes reported under a tree, in order. A cut can fall before any of
/// them ([`crate::arm_tree`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEvent {
    /// The file or folder, relative to the tree's root: a rename's new name.
    pub path: PathBuf,
    pub kind: TreeEventKind,
}

/// What a power loss did to a tree, each path relative to its root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeLoss {
    /// Names created since their folder was last synced, removed with all they held.
    pub vanished: Vec<PathBuf>,
    /// Renames undone, each `(from, to)`: the name is back at `from`.
    pub unrenamed: Vec<(PathBuf, PathBuf)>,
    /// Files put back to the content of their last sync.
    pub reverted: Vec<PathBuf>,
    /// Files created since the tree was enrolled and never synced, left empty.
    pub emptied: Vec<PathBuf>,
}

impl TreeLoss {
    /// Whether the loss changed nothing.
    pub fn is_empty(&self) -> bool {
        self.vanished.is_empty()
            && self.unrenamed.is_empty()
            && self.reverted.is_empty()
            && self.emptied.is_empty()
    }
}

/// Whether the tree's host has power, as far as the model knows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Power {
    #[default]
    On,
    /// A cut fired: syncs no longer reach the disk.
    Cut,
}

/// One enrolled tree.
#[derive(Debug, Default)]
pub(crate) struct Tree {
    /// The names each folder held at its last sync, by the folder's path from the root.
    durable: BTreeMap<PathBuf, BTreeSet<OsString>>,
    /// Renames in each folder since its last sync, oldest first.
    renames: BTreeMap<PathBuf, Vec<(OsString, OsString)>>,
    /// The content each file had at its last sync, by its path from the root.
    content: BTreeMap<PathBuf, Vec<u8>>,
    pub(crate) events: Vec<TreeEvent>,
    pub(crate) cut: CutAt,
    power: Power,
}

fn names(folder: &Path) -> std::io::Result<BTreeSet<OsString>> {
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(folder)? {
        names.insert(entry?.file_name());
    }
    Ok(names)
}

/// Moves every key at or under `from` to the same place under `to`.
fn rekey<V>(map: &mut BTreeMap<PathBuf, V>, from: &Path, to: &Path) {
    let moved: Vec<PathBuf> = map
        .keys()
        .filter(|k| k.starts_with(from))
        .cloned()
        .collect();
    for key in moved {
        if let Some(value) = map.remove(&key) {
            let rest = key.strip_prefix(from).unwrap_or(Path::new(""));
            let to = if rest.as_os_str().is_empty() {
                to.to_path_buf()
            } else {
                to.join(rest)
            };
            map.insert(to, value);
        }
    }
}

/// Drops every key at or under `gone`.
fn forget<V>(map: &mut BTreeMap<PathBuf, V>, gone: &Path) {
    map.retain(|k, _| !k.starts_with(gone));
}

impl Tree {
    /// The tree at `root` as it is now, taken as synced.
    pub(crate) fn snapshot(root: &Path) -> std::io::Result<Tree> {
        let mut tree = Tree::default();
        tree.take(root, Path::new(""))?;
        Ok(tree)
    }

    fn take(&mut self, root: &Path, relative: &Path) -> std::io::Result<()> {
        let folder = root.join(relative);
        let held = names(&folder)?;
        for name in &held {
            let child = relative.join(name);
            let path = root.join(&child);
            if path.is_dir() {
                self.take(root, &child)?;
            } else {
                self.content.insert(child, std::fs::read(&path)?);
            }
        }
        self.durable.insert(relative.to_path_buf(), held);
        Ok(())
    }

    /// Numbers an event and answers whether the power is on for it: a cut armed at it fires.
    fn event(&mut self, path: &Path, kind: TreeEventKind) -> bool {
        let index = self.events.len();
        self.events.push(TreeEvent {
            path: path.to_path_buf(),
            kind,
        });
        if self.cut == CutAt::Armed(index) {
            self.cut = CutAt::Fired(index);
            self.power = Power::Cut;
        }
        self.power == Power::On
    }

    /// Whether a cut fired and the tree is not yet restored.
    pub(crate) fn is_cut(&self) -> bool {
        self.power == Power::Cut
    }

    /// A file at `relative` was synced with `content`.
    pub(crate) fn file_synced(&mut self, relative: &Path, content: Vec<u8>) {
        if self.event(relative, TreeEventKind::FileSynced) {
            self.content.insert(relative.to_path_buf(), content);
        }
    }

    /// The folder at `relative`, holding `held`, was synced.
    pub(crate) fn folder_synced(&mut self, relative: &Path, held: BTreeSet<OsString>) {
        if self.event(relative, TreeEventKind::FolderSynced) {
            self.durable.insert(relative.to_path_buf(), held);
            self.renames.remove(relative);
        }
    }

    /// A name in the folder at `folder` was renamed from `from` to `to`. A rename after a cut
    /// still moved the name on the disk, so it is recorded for the loss to undo.
    pub(crate) fn renamed(&mut self, folder: &Path, from: &OsString, to: &OsString) {
        let (old, new) = (folder.join(from), folder.join(to));
        self.event(&new, TreeEventKind::Renamed);
        self.renames
            .entry(folder.to_path_buf())
            .or_default()
            .push((from.clone(), to.clone()));
        rekey(&mut self.content, &old, &new);
        rekey(&mut self.durable, &old, &new);
        rekey(&mut self.renames, &old, &new);
    }

    /// Puts the tree at `root` back to what a power loss leaves, then takes what is left as
    /// synced, with the power on again.
    pub(crate) fn lose(&mut self, root: &Path) -> std::io::Result<TreeLoss> {
        let mut loss = TreeLoss::default();
        self.lose_folder(root, Path::new(""), &mut loss)?;
        let mut after = Tree::snapshot(root)?;
        after.events = std::mem::take(&mut self.events);
        after.cut = self.cut;
        *self = after;
        Ok(loss)
    }

    fn lose_folder(
        &mut self,
        root: &Path,
        relative: &Path,
        loss: &mut TreeLoss,
    ) -> std::io::Result<()> {
        let folder = root.join(relative);
        for (from, to) in self
            .renames
            .remove(relative)
            .unwrap_or_default()
            .into_iter()
            .rev()
        {
            let (old, new) = (relative.join(&from), relative.join(&to));
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): the power loss undoes a rename that was not synced"
            )]
            match std::fs::rename(folder.join(&to), folder.join(&from)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            rekey(&mut self.content, &new, &old);
            rekey(&mut self.durable, &new, &old);
            rekey(&mut self.renames, &new, &old);
            loss.unrenamed.push((old, new));
        }
        let durable = self.durable.get(relative).cloned().unwrap_or_default();
        for name in names(&folder)? {
            let child = relative.join(&name);
            let path = root.join(&child);
            if !durable.contains(&name) {
                if path.is_dir() {
                    std::fs::remove_dir_all(&path)?;
                } else {
                    std::fs::remove_file(&path)?;
                }
                forget(&mut self.content, &child);
                forget(&mut self.durable, &child);
                forget(&mut self.renames, &child);
                loss.vanished.push(child);
                continue;
            }
            if path.is_dir() {
                self.lose_folder(root, &child, loss)?;
                continue;
            }
            match self.content.get(&child) {
                Some(synced) => {
                    if std::fs::read(&path)? != *synced {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "debt(files): the power loss puts back a file's synced content"
                        )]
                        std::fs::write(&path, synced)?;
                        loss.reverted.push(child);
                    }
                }
                None => {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt(files): the power loss cuts a file to its synced length"
                    )]
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&path)?
                        .set_len(0)?;
                    loss.emptied.push(child);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(folder: &Path) -> BTreeSet<OsString> {
        names(folder).expect("names")
    }

    /// The export's own sequence: a partial folder written and synced, renamed into place and
    /// its parent synced. Lost before the parent's sync, the whole new export vanishes and
    /// the earlier one stays. After it, every file keeps its synced content, and a file never
    /// synced is left empty.
    #[test]
    fn a_renamed_folder_survives_only_once_its_parent_is_synced() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path();
        std::fs::create_dir(root.join("earlier")).expect("mkdir");
        std::fs::write(root.join("earlier/a"), b"kept").expect("write");
        let mut tree = Tree::snapshot(root).expect("snapshot");

        let write = |tree: &mut Tree, sync_b: bool| {
            std::fs::create_dir(root.join("p")).expect("mkdir");
            std::fs::write(root.join("p/a"), b"synced").expect("write");
            tree.file_synced(Path::new("p/a"), b"synced".to_vec());
            std::fs::write(root.join("p/b"), b"unsynced").expect("write");
            if sync_b {
                tree.file_synced(Path::new("p/b"), b"unsynced".to_vec());
            }
            tree.folder_synced(Path::new("p"), held(&root.join("p")));
            std::fs::rename(root.join("p"), root.join("d")).expect("rename");
            tree.renamed(Path::new(""), &"p".into(), &"d".into());
        };

        write(&mut tree, true);
        let loss = tree.lose(root).expect("lose");
        assert_eq!(loss.unrenamed, [(PathBuf::from("p"), PathBuf::from("d"))]);
        assert_eq!(loss.vanished, [PathBuf::from("p")]);
        assert_eq!(held(root), BTreeSet::from(["earlier".into()]));
        assert_eq!(
            std::fs::read(root.join("earlier/a")).expect("read"),
            b"kept"
        );

        write(&mut tree, false);
        tree.folder_synced(Path::new(""), held(root));
        std::fs::write(root.join("d/a"), b"changed after its sync").expect("write");
        let loss = tree.lose(root).expect("lose");
        assert!(loss.vanished.is_empty() && loss.unrenamed.is_empty());
        assert_eq!(loss.reverted, [PathBuf::from("d/a")]);
        assert_eq!(loss.emptied, [PathBuf::from("d/b")]);
        assert_eq!(std::fs::read(root.join("d/a")).expect("read"), b"synced");
        assert_eq!(std::fs::read(root.join("d/b")).expect("read"), b"");
    }

    /// After a cut no sync reaches the disk, and a rename still has to be undone.
    #[test]
    fn after_a_cut_syncs_are_lost_and_renames_are_undone() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path();
        let mut tree = Tree::snapshot(root).expect("snapshot");
        tree.cut = CutAt::Armed(1);
        std::fs::create_dir(root.join("p")).expect("mkdir");
        std::fs::write(root.join("p/a"), b"a").expect("write");
        tree.file_synced(Path::new("p/a"), b"a".to_vec());
        tree.folder_synced(Path::new("p"), held(&root.join("p")));
        assert!(tree.is_cut());
        std::fs::rename(root.join("p"), root.join("d")).expect("rename");
        tree.renamed(Path::new(""), &"p".into(), &"d".into());
        tree.folder_synced(Path::new(""), held(root));
        let loss = tree.lose(root).expect("lose");
        assert_eq!(loss.vanished, [PathBuf::from("p")]);
        assert!(held(root).is_empty());
        assert_eq!(tree.cut, CutAt::Fired(1));
        assert!(!tree.is_cut(), "the power is on again after the loss");
        assert_eq!(tree.events.len(), 4);
    }
}
