//! What a power loss leaves of a folder's entries, and of the files written outside SQLite.
//! Safe code.
//!
//! A name in a folder survives a power loss once the folder itself was synced after the name
//! appeared. A rename survives once the folder was synced after it. A file written outside
//! SQLite keeps the content it had when it was last synced. The model learns of a folder sync
//! from two places: SQLite's `unix` VFS, which syncs the folder on the first sync of a WAL or
//! rollback journal it opened ([`DirSync::Sqlite`]), and the store's own durable file writes,
//! which report each sync they make (`sw_store::faults::observe`).
//!
//! A deletion is taken as durable at once. The model does not bring a deleted file back.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;

/// Whether the folder is synced when SQLite first syncs a new WAL or journal, as the `unix`
/// VFS does (`UNIXFILE_DIRSYNC`, set in `unixOpen` for a journal or WAL opened with
/// `SQLITE_OPEN_CREATE`, used once in `unixSync`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DirSync {
    /// As the bundled SQLite does on Linux and the Mac.
    #[default]
    Sqlite,
    /// As a VFS that never syncs a folder would, or SQLite built with
    /// `SQLITE_DISABLE_DIRSYNC`: only the store's own folder syncs make a name durable.
    Ignored,
}

/// One folder's entries as a power loss would leave them.
#[derive(Debug, Default)]
pub(crate) struct Directory {
    pub(crate) dirsync: DirSync,
    /// The names the folder held when it was last synced.
    durable: BTreeSet<OsString>,
    /// Renames since the folder was last synced, oldest first.
    renames: Vec<(OsString, OsString)>,
    /// The content each file written outside SQLite had when it was last synced, by its
    /// current name.
    outside: BTreeMap<OsString, Vec<u8>>,
    /// Names that stand for files on another host, such as a backup copy a scenario keeps
    /// beside the store: a power loss here leaves them alone.
    elsewhere: BTreeSet<OsString>,
}

/// What a power loss did to a folder's entries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EntriesLost {
    /// Names that vanished: created since the folder was last synced.
    pub vanished: Vec<OsString>,
    /// Renames undone, each `(from, to)`: the file is back at `from`.
    pub unrenamed: Vec<(OsString, OsString)>,
    /// Files written outside SQLite whose content went back to its last sync.
    pub reverted: Vec<OsString>,
}

fn names(folder: &Path) -> std::io::Result<BTreeSet<OsString>> {
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(folder)? {
        names.insert(entry?.file_name());
    }
    Ok(names)
}

impl Directory {
    /// The folder as it is now, taken as durable: what was there before the model saw it.
    pub(crate) fn snapshot(folder: &Path, dirsync: DirSync) -> std::io::Result<Directory> {
        Ok(Directory {
            dirsync,
            durable: names(folder)?,
            ..Directory::default()
        })
    }

    /// The folder was synced: every name it holds now, and every rename so far, is durable.
    pub(crate) fn synced(&mut self, folder: &Path) -> std::io::Result<()> {
        self.durable = names(folder)?;
        self.renames.clear();
        Ok(())
    }

    /// A file written outside SQLite was synced with `content`.
    pub(crate) fn file_synced(&mut self, name: &OsStr, content: Vec<u8>) {
        self.outside.insert(name.to_owned(), content);
    }

    /// The file `name` stands for one on another host: no power loss here touches it.
    pub(crate) fn elsewhere(&mut self, name: &OsStr) {
        self.elsewhere.insert(name.to_owned());
    }

    /// A file was renamed. Its synced content, if the model knows it, goes with it.
    pub(crate) fn renamed(&mut self, from: &OsStr, to: &OsStr) {
        if let Some(content) = self.outside.remove(from) {
            self.outside.insert(to.to_owned(), content);
        }
        self.renames.push((from.to_owned(), to.to_owned()));
    }

    /// Puts the names that begin with `prefix` back to what a power loss leaves: renames
    /// since the last folder sync are undone, names created since then vanish, and files
    /// written outside SQLite go back to their synced content.
    pub(crate) fn lose(&mut self, folder: &Path, prefix: &OsStr) -> std::io::Result<EntriesLost> {
        let elsewhere = self.elsewhere.clone();
        let ours = |name: &OsStr| {
            name.as_encoded_bytes()
                .starts_with(prefix.as_encoded_bytes())
                && !elsewhere.contains(name)
        };
        let mut lost = EntriesLost::default();
        let mut kept = Vec::new();
        for (from, to) in std::mem::take(&mut self.renames).into_iter().rev() {
            if !ours(&from) && !ours(&to) {
                kept.push((from, to));
                continue;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): the power loss undoes a rename that was not synced"
            )]
            match std::fs::rename(folder.join(&to), folder.join(&from)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            if let Some(content) = self.outside.remove(&to) {
                self.outside.insert(from.clone(), content);
            }
            lost.unrenamed.push((from, to));
        }
        kept.reverse();
        self.renames = kept;
        for name in names(folder)? {
            if !ours(&name) || self.durable.contains(&name) {
                continue;
            }
            match std::fs::remove_file(folder.join(&name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            self.outside.remove(&name);
            lost.vanished.push(name);
        }
        for (name, content) in &self.outside {
            if ours(name) && self.durable.contains(name) {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt(files): the power loss puts back a file's synced content"
                )]
                std::fs::write(folder.join(name), content)?;
                lost.reverted.push(name.clone());
            }
        }
        Ok(lost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_created_and_a_rename_since_the_last_folder_sync_are_lost() {
        let dir = tempfile::tempdir().expect("dir");
        let folder = dir.path();
        std::fs::write(folder.join("s.old"), b"old").expect("write");
        let mut directory = Directory::snapshot(folder, DirSync::Sqlite).expect("snapshot");
        std::fs::write(folder.join("s.new"), b"new").expect("write");
        std::fs::write(folder.join("other.new"), b"other").expect("write");
        std::fs::rename(folder.join("s.old"), folder.join("s.aside")).expect("rename");
        directory.renamed(OsStr::new("s.old"), OsStr::new("s.aside"));
        let lost = directory.lose(folder, OsStr::new("s.")).expect("lose");
        assert_eq!(lost.vanished, [OsString::from("s.new")]);
        assert_eq!(
            lost.unrenamed,
            [(OsString::from("s.old"), OsString::from("s.aside"))]
        );
        assert_eq!(std::fs::read(folder.join("s.old")).expect("back"), b"old");
        assert!(
            folder.join("other.new").exists(),
            "another store's file is untouched"
        );
    }

    #[test]
    fn a_folder_sync_makes_names_and_renames_durable_and_content_goes_back_to_its_sync() {
        let dir = tempfile::tempdir().expect("dir");
        let folder = dir.path();
        let mut directory = Directory::snapshot(folder, DirSync::Sqlite).expect("snapshot");
        std::fs::write(folder.join("s.id.tmp"), b"one").expect("write");
        directory.file_synced(OsStr::new("s.id.tmp"), b"one".to_vec());
        std::fs::rename(folder.join("s.id.tmp"), folder.join("s.id")).expect("rename");
        directory.renamed(OsStr::new("s.id.tmp"), OsStr::new("s.id"));
        directory.synced(folder).expect("synced");
        std::fs::write(folder.join("s.id"), b"unsynced").expect("write");
        let lost = directory.lose(folder, OsStr::new("s.")).expect("lose");
        assert!(lost.vanished.is_empty() && lost.unrenamed.is_empty());
        assert_eq!(std::fs::read(folder.join("s.id")).expect("kept"), b"one");
    }
}
