//! The guest helper holds the same flock across an entire install or status refresh.
use crate::protocol::{Request, Status, invalid};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

#[derive(Clone, Debug)]
pub(crate) struct Guest {
    pub state: PathBuf,
    pub dir: PathBuf,
    pub platform: &'static str,
    pub serial: String,
    pub codec: u8,
}

#[derive(Debug)]
pub(crate) struct Fence {
    guest: Guest,
    file: PathBuf,
    boot: String,
    previous: String,
}

pub(crate) fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = NamedTempFile::new_in(path.parent().ok_or_else(invalid)?)?;
    tmp.write_all(bytes)?;
    tmp.persist(path)?;
    Ok(())
}

fn lock(dir: &Path) -> io::Result<File> {
    let path = dir.join("lock");
    let file = match File::create_new(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => File::open(path)?,
        Err(e) => return Err(e),
    };
    file.lock()?;
    Ok(file)
}

impl Guest {
    fn load(&self) -> io::Result<Value> {
        let state: Value = serde_json::from_slice(&fs::read(&self.state)?)?;
        if state.as_array().is_none_or(|rows| rows.len() != 1)
            || state[0]["serial"] != self.serial
            || state[0]["platform"] != self.platform
        {
            return Err(invalid());
        }
        Ok(state)
    }

    pub(crate) fn check(&self, req: &Request) -> Result<String, Status> {
        let state = self.load().map_err(|_| Status::Unavailable)?;
        let ready = state[0]["state"] == "ready";
        if (ready && req.boot.is_empty())
            || (!req.boot.is_empty() && state[0]["boot_id"] != req.boot)
        {
            return Err(Status::BootMismatch);
        }
        if !ready {
            return Err(Status::Unavailable);
        }
        match state[0]["controller"].as_str() {
            Some(name @ ("human" | "idle" | "agent")) => Ok(name.into()),
            _ => Err(Status::Unavailable),
        }
    }

    pub(crate) fn acquire(&self, req: &Request) -> Result<Fence, Status> {
        let _lock = lock(&self.dir).map_err(|_| Status::Unavailable)?;
        let previous = self.check(req)?;
        let file = self.dir.join("control-fence.json");
        let occupied = match file.symlink_metadata() {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return Err(Status::Unavailable),
        };
        if previous == "human" || occupied {
            return Err(Status::Busy);
        }
        let mut state = self.load().map_err(|_| Status::Unavailable)?;
        let record = json!({"controller":"human","boot_id":req.boot, "pid":std::process::id()});
        publish(&file, record.to_string().as_bytes()).map_err(|_| Status::Unavailable)?;
        state[0]["controller"] = json!("human");
        if publish(&self.state, state.to_string().as_bytes()).is_err() {
            let _ = fs::remove_file(&file);
            return Err(Status::Unavailable);
        }
        Ok(Fence {
            guest: self.clone(),
            file,
            boot: req.boot.clone(),
            previous,
        })
    }
}

impl Fence {
    pub(crate) fn check_android_boot(&self) -> io::Result<()> {
        crate::scrcpy::check_boot(&self.guest.serial, &self.boot)?;
        self.valid()
    }

    pub(crate) fn check_ios_boot(&self) -> io::Result<&str> {
        crate::ios::check_boot(&self.guest, &self.boot)?;
        self.valid()?;
        Ok(&self.guest.serial)
    }

    pub(crate) fn app_package(&self) -> Option<String> {
        let state = self.guest.load().ok()?;
        let pkg = state[0]["app_package"].as_str()?;
        (!pkg.is_empty() && !pkg.starts_with('-') && pkg.trim() == pkg && !pkg.contains('\0'))
            .then(|| pkg.to_owned())
    }

    pub(crate) fn valid(&self) -> io::Result<()> {
        let state = self.guest.load()?;
        if state[0]["boot_id"] != self.boot
            || state[0]["state"] != "ready"
            || state[0]["controller"] != "human"
            || !self.owned()?
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn owned(&self) -> io::Result<bool> {
        let record: Value = serde_json::from_slice(&fs::read(&self.file)?)?;
        Ok(record["boot_id"] == self.boot && record["pid"] == std::process::id())
    }

    fn restore(&self) -> io::Result<()> {
        let _lock = lock(self.file.parent().ok_or_else(invalid)?)?;
        if self.owned()? {
            let mut state = self.guest.load()?;
            if state[0]["boot_id"] == self.boot && state[0]["controller"] == "human" {
                state[0]["controller"] = json!(self.previous);
                publish(&self.guest.state, state.to_string().as_bytes())?;
            }
            fs::remove_file(&self.file)?;
        }
        Ok(())
    }
}

impl Drop for Fence {
    fn drop(&mut self) {
        if let Err(e) = self.restore() {
            eprintln!("could not restore control fence: {e}");
        }
    }
}
