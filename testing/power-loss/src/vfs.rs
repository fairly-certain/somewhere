//! The VFS itself: a thin wrapper over the default VFS that SQLite registered (`unix` on
//! Linux and the Mac). Every method calls the wrapped one. The wrapper only tells the
//! registry in `lib.rs` what changed, after the wrapped call succeeded.
//!
//! The VFS copies the wrapped `sqlite3_vfs` and replaces `xOpen`, `xDelete`, `szOsFile` and
//! the name. Every other method of the `unix` VFS ignores its `sqlite3_vfs` argument
//! (`UNUSED_PARAMETER` in the bundled SQLite 3.54.1: `unixAccess`, `unixFullPathname`,
//! `unixDlOpen` to `unixNextSystemCall`), so the copy calls them as they are. Each file this VFS opens holds
//! the wrapped VFS's file inline after its own header, and the io methods pass that one on.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

use rusqlite::ffi;

use crate::model::Change;
use crate::{CallKind, Gate, InstallFailure};

const NAME: &CStr = c"forge-power-loss";

/// The wrapped VFS, set once by [`register`].
static REAL: AtomicPtr<ffi::sqlite3_vfs> = AtomicPtr::new(ptr::null_mut());

/// One open file: SQLite's header, the path the model follows it by, and the wrapped VFS's
/// file at [`REAL_OFFSET`].
#[repr(C)]
struct File {
    base: ffi::sqlite3_file,
    tracked: Option<PathBuf>,
    /// The `unix` VFS syncs this file's folder on its first sync: a WAL or journal opened
    /// with `SQLITE_OPEN_CREATE` (`UNIXFILE_DIRSYNC`). The model mirrors it.
    dirsync: bool,
}

/// Where the wrapped file starts inside ours, aligned for any C structure.
const REAL_OFFSET: usize = std::mem::size_of::<File>().next_multiple_of(16);

/// The files SQLite asks for that a power loss acts on.
const TRACKED_KINDS: c_int =
    ffi::SQLITE_OPEN_MAIN_DB | ffi::SQLITE_OPEN_WAL | ffi::SQLITE_OPEN_MAIN_JOURNAL;

/// Registers the VFS as the process's default.
pub(crate) fn register() -> Result<(), InstallFailure> {
    // SAFETY: sqlite3_vfs_find with a null name initialises SQLite if needed and returns the
    // default VFS or null; it takes no pointer we own.
    let real = unsafe { ffi::sqlite3_vfs_find(ptr::null()) };
    if real.is_null() {
        return Err(InstallFailure::NoDefaultVfs);
    }
    REAL.store(real, Ordering::Release);
    // SAFETY: `real` is the non-null default VFS, which SQLite keeps for the life of the
    // process; reading the struct by value copies its fields.
    let mut ours: ffi::sqlite3_vfs = unsafe { ptr::read(real) };
    let real_size = usize::try_from(ours.szOsFile).unwrap_or(0);
    ours.szOsFile = c_int::try_from(REAL_OFFSET + real_size).unwrap_or(c_int::MAX);
    ours.pNext = ptr::null_mut();
    ours.zName = NAME.as_ptr();
    ours.xOpen = Some(x_open);
    ours.xDelete = Some(x_delete);
    let ours: &'static mut ffi::sqlite3_vfs = Box::leak(Box::new(ours));
    // SAFETY: `ours` is leaked, so it lives as long as the process, as SQLite requires of a
    // registered VFS; 1 makes it the default.
    let code = unsafe { ffi::sqlite3_vfs_register(ours, 1) };
    if code == ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(InstallFailure::Register(code))
    }
}

fn real_vfs() -> *mut ffi::sqlite3_vfs {
    REAL.load(Ordering::Acquire)
}

/// The wrapped file inside `file`.
///
/// # Safety
/// `file` points to an allocation of this VFS's `szOsFile` bytes.
unsafe fn real_file(file: *mut ffi::sqlite3_file) -> *mut ffi::sqlite3_file {
    // SAFETY: the caller guarantees the allocation holds REAL_OFFSET plus the wrapped
    // VFS's szOsFile bytes, so the offset stays inside it.
    unsafe { file.cast::<u8>().add(REAL_OFFSET).cast() }
}

/// The path the model follows `file` by, when it follows it.
///
/// # Safety
/// `file` is a file this VFS opened successfully and has not closed.
unsafe fn tracked<'a>(file: *mut ffi::sqlite3_file) -> Option<&'a Path> {
    // SAFETY: x_open wrote `tracked` before setting pMethods, and x_close drops it last.
    unsafe { (*file.cast::<File>()).tracked.as_deref() }
}

/// The wrapped file's io methods.
///
/// # Safety
/// `file` is a file this VFS opened successfully and has not closed.
unsafe fn real_methods<'a>(
    file: *mut ffi::sqlite3_file,
) -> (*mut ffi::sqlite3_file, &'a ffi::sqlite3_io_methods) {
    // SAFETY: the caller's guarantee; a successful wrapped xOpen set a non-null pMethods,
    // which stays valid until its xClose.
    unsafe {
        let real = real_file(file);
        (real, &*(*real).pMethods)
    }
}

unsafe extern "C" fn x_open(
    _vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    let real_vfs = real_vfs();
    // SAFETY: SQLite hands xOpen an allocation of szOsFile bytes; a null pMethods tells it
    // the open failed until we set ours.
    unsafe { (*file).pMethods = ptr::null() };
    let path = (!name.is_null() && flags & TRACKED_KINDS != 0)
        .then(|| {
            // SAFETY: a non-null name from SQLite is a NUL-terminated string that outlives
            // the call.
            let name = unsafe { CStr::from_ptr(name) };
            name.to_str().ok().map(PathBuf::from)
        })
        .flatten()
        .filter(|p| crate::opening(p));
    // SAFETY: file plus REAL_OFFSET is the wrapped file's space; the wrapped VFS is live.
    let real = unsafe { real_file(file) };
    // SAFETY: the wrapped xOpen is called with its own VFS and its own file space.
    let code = unsafe {
        match (*real_vfs).xOpen {
            Some(open) => open(real_vfs, name, real, flags, out_flags),
            None => ffi::SQLITE_CANTOPEN,
        }
    };
    if code != ffi::SQLITE_OK {
        // SAFETY: the wrapped xOpen left its pMethods null or valid, per the VFS contract.
        unsafe {
            if let Some(close) = (*real).pMethods.as_ref().and_then(|m| m.xClose) {
                close(real);
            }
        }
        if let Some(path) = &path {
            crate::closed(path);
        }
        return code;
    }
    let dirsync = path.is_some()
        && flags & ffi::SQLITE_OPEN_CREATE != 0
        && flags & (ffi::SQLITE_OPEN_WAL | ffi::SQLITE_OPEN_MAIN_JOURNAL) != 0;
    // SAFETY: `tracked` and `dirsync` lie inside our header of the allocation, which is
    // uninitialised, so they are written without dropping what was there.
    unsafe {
        ptr::write(ptr::addr_of_mut!((*file.cast::<File>()).tracked), path);
        ptr::write(ptr::addr_of_mut!((*file.cast::<File>()).dirsync), dirsync);
        (*file).pMethods = &METHODS;
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_delete(
    _vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    sync_dir: c_int,
) -> c_int {
    let real_vfs = real_vfs();
    // SAFETY: the wrapped xDelete is called with its own VFS and SQLite's name.
    let code = unsafe {
        match (*real_vfs).xDelete {
            Some(delete) => delete(real_vfs, name, sync_dir),
            None => ffi::SQLITE_IOERR,
        }
    };
    if code == ffi::SQLITE_OK && !name.is_null() {
        // SAFETY: a non-null name from SQLite is a NUL-terminated string.
        let name = unsafe { CStr::from_ptr(name) };
        if let Ok(path) = name.to_str() {
            crate::deleted(Path::new(path));
        }
    }
    code
}

static METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 3,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_unlock),
    xCheckReservedLock: Some(x_check_reserved_lock),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: Some(x_shm_map),
    xShmLock: Some(x_shm_lock),
    xShmBarrier: Some(x_shm_barrier),
    xShmUnmap: Some(x_shm_unmap),
    xFetch: Some(x_fetch),
    xUnfetch: Some(x_unfetch),
};

unsafe extern "C" fn x_close(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite closes only a file this VFS opened, once.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped file is open; its xClose ends it.
    let code = unsafe { methods.xClose.map_or(ffi::SQLITE_OK, |close| close(real)) };
    // SAFETY: x_open wrote `tracked`; reading it out moves it, and nothing reads it again.
    let path = unsafe { ptr::read(ptr::addr_of!((*file.cast::<File>()).tracked)) };
    if let Some(path) = path {
        crate::closed(&path);
    }
    code
}

unsafe extern "C" fn x_read(
    file: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    amount: c_int,
    offset: ffi::sqlite3_int64,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped xRead gets SQLite's own arguments.
    unsafe {
        methods
            .xRead
            .map_or(ffi::SQLITE_IOERR, |read| read(real, buf, amount, offset))
    }
}

unsafe extern "C" fn x_write(
    file: *mut ffi::sqlite3_file,
    buf: *const c_void,
    amount: c_int,
    offset: ffi::sqlite3_int64,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let path = unsafe { tracked(file) };
    if let Some(code) = refused_code(path, CallKind::Write, ffi::SQLITE_IOERR_WRITE) {
        return code;
    }
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped xWrite gets SQLite's own arguments.
    let code = unsafe {
        methods
            .xWrite
            .map_or(ffi::SQLITE_IOERR, |write| write(real, buf, amount, offset))
    };
    if code == ffi::SQLITE_OK
        && let Some(path) = path
    {
        let len = usize::try_from(amount).unwrap_or(0);
        // SAFETY: SQLite's buffer holds `amount` readable bytes for the call's duration.
        let data = unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), len) }.to_vec();
        crate::changed(
            path,
            Change::Write {
                offset: u64::try_from(offset).unwrap_or(0),
                data,
            },
        );
    }
    code
}

unsafe extern "C" fn x_truncate(file: *mut ffi::sqlite3_file, size: ffi::sqlite3_int64) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let path = unsafe { tracked(file) };
    if let Some(code) = refused_code(path, CallKind::Truncate, ffi::SQLITE_IOERR_TRUNCATE) {
        return code;
    }
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped xTruncate gets SQLite's own arguments.
    let code = unsafe {
        methods
            .xTruncate
            .map_or(ffi::SQLITE_IOERR, |truncate| truncate(real, size))
    };
    if code == ffi::SQLITE_OK
        && let Some(path) = path
    {
        crate::changed(
            path,
            Change::Truncate {
                size: u64::try_from(size).unwrap_or(0),
            },
        );
    }
    code
}

unsafe extern "C" fn x_sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let path = unsafe { tracked(file) };
    if let Some(code) = refused_code(path, CallKind::Sync, ffi::SQLITE_IOERR_FSYNC) {
        return code;
    }
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped xSync gets SQLite's own arguments.
    let code = unsafe {
        methods
            .xSync
            .map_or(ffi::SQLITE_IOERR, |sync| sync(real, flags))
    };
    if code == ffi::SQLITE_OK
        && let Some(path) = path
    {
        crate::synced(path, flags);
        // SAFETY: the file is open and x_open wrote `dirsync`; SQLite does not call one
        // file's methods from two threads at once.
        let dirsync = unsafe { &mut (*file.cast::<File>()).dirsync };
        if *dirsync {
            *dirsync = false;
            crate::sqlite_synced_folder(path);
        }
    }
    code
}

/// Returns the SQLite error code if the model refuses or injects a fault on a followed file.
fn refused_code(path: Option<&Path>, kind: CallKind, cut_code: c_int) -> Option<c_int> {
    match crate::before(path?, kind) {
        Gate::Proceed => None,
        Gate::Refuse => Some(cut_code),
        Gate::Fail(code) => Some(code),
    }
}

unsafe extern "C" fn x_file_size(
    file: *mut ffi::sqlite3_file,
    size: *mut ffi::sqlite3_int64,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        methods
            .xFileSize
            .map_or(ffi::SQLITE_IOERR, |f| f(real, size))
    }
}

unsafe extern "C" fn x_lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe { methods.xLock.map_or(ffi::SQLITE_IOERR, |f| f(real, level)) }
}

unsafe extern "C" fn x_unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        methods
            .xUnlock
            .map_or(ffi::SQLITE_IOERR, |f| f(real, level))
    }
}

unsafe extern "C" fn x_check_reserved_lock(file: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        methods
            .xCheckReservedLock
            .map_or(ffi::SQLITE_IOERR, |f| f(real, out))
    }
}

unsafe extern "C" fn x_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        methods
            .xFileControl
            .map_or(ffi::SQLITE_NOTFOUND, |f| f(real, op, arg))
    }
}

unsafe extern "C" fn x_sector_size(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe { methods.xSectorSize.map_or(4096, |f| f(real)) }
}

unsafe extern "C" fn x_device_characteristics(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe { methods.xDeviceCharacteristics.map_or(0, |f| f(real)) }
}

unsafe extern "C" fn x_shm_map(
    file: *mut ffi::sqlite3_file,
    page: c_int,
    size: c_int,
    extend: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments; a version 1 or 2 method table
    // has no shared memory, which SQLite reads as no WAL support.
    unsafe {
        match methods.xShmMap {
            Some(f) if methods.iVersion >= 2 => f(real, page, size, extend, out),
            _ => ffi::SQLITE_IOERR,
        }
    }
}

unsafe extern "C" fn x_shm_lock(
    file: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        match methods.xShmLock {
            Some(f) if methods.iVersion >= 2 => f(real, offset, n, flags),
            _ => ffi::SQLITE_IOERR,
        }
    }
}

unsafe extern "C" fn x_shm_barrier(file: *mut ffi::sqlite3_file) {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        if let Some(f) = methods.xShmBarrier.filter(|_| methods.iVersion >= 2) {
            f(real);
        }
    }
}

unsafe extern "C" fn x_shm_unmap(file: *mut ffi::sqlite3_file, delete: c_int) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        match methods.xShmUnmap {
            Some(f) if methods.iVersion >= 2 => f(real, delete),
            _ => ffi::SQLITE_OK,
        }
    }
}

unsafe extern "C" fn x_fetch(
    file: *mut ffi::sqlite3_file,
    offset: ffi::sqlite3_int64,
    amount: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments; without one, a null page
    // tells SQLite to read through xRead.
    unsafe {
        match methods.xFetch {
            Some(f) if methods.iVersion >= 3 => f(real, offset, amount, out),
            _ => {
                *out = ptr::null_mut();
                ffi::SQLITE_OK
            }
        }
    }
}

unsafe extern "C" fn x_unfetch(
    file: *mut ffi::sqlite3_file,
    offset: ffi::sqlite3_int64,
    page: *mut c_void,
) -> c_int {
    // SAFETY: SQLite calls io methods on an open file only.
    let (real, methods) = unsafe { real_methods(file) };
    // SAFETY: the wrapped method gets SQLite's own arguments.
    unsafe {
        match methods.xUnfetch {
            Some(f) if methods.iVersion >= 3 => f(real, offset, page),
            _ => ffi::SQLITE_OK,
        }
    }
}
