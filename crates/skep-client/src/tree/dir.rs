//! A folder held open, and what is done in it by its handle.
//!
//! A path is looked up again each time it is used, and by then a folder on the
//! way may be a symlink that leads elsewhere. So nothing of a working folder is
//! changed by a path: each folder on the way is opened by its one name in the
//! folder opened before it, and a symlink opens as none (TREE-RECORD-1575,
//! TREE-RECORD-1576). What is then done is done in the folder that was opened,
//! whatever stands at its name by that time.
//!
//! A folder that is held open can itself be moved, out of the working folder
//! too. So whoever changes one asks after the step whether it still stands
//! where it did, by its [`Id`], and undoes the step where it does not.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags, RawMode, RenameFlags, CWD};
use skep_util::file::OpenDir;

use super::source::Stat;

/// What tells one file of a machine from another: its filesystem's number and
/// its own.
pub(in crate::tree) type Id = (u64, u64);

/// What a look at a name told, a symlink not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::tree) struct Look {
    /// Its type and its permissions.
    pub mode: u32,
    /// Its size and its times.
    pub stat: Stat,
    /// Which file it is.
    pub id: Id,
}

impl Look {
    /// Returns whether it is of the type `kind`, one of `S_IFMT`'s.
    fn is(&self, kind: u32) -> bool {
        self.mode & 0o170_000 == kind
    }

    /// Returns whether it is a folder.
    pub fn is_dir(&self) -> bool {
        self.is(0o040_000)
    }

    /// Returns whether it is a file.
    pub fn is_file(&self) -> bool {
        self.is(0o100_000)
    }

    /// Returns whether it is a symlink.
    pub fn is_symlink(&self) -> bool {
        self.is(0o120_000)
    }
}

/// A folder held open.
#[derive(Debug)]
pub struct Dir {
    handle: fs::File,
    /// Where it was opened, for what is said of it.
    at: PathBuf,
    id: Id,
}

/// A name in a folder held open.
#[derive(Debug, Clone, Copy)]
pub struct Spot<'s> {
    dir: &'s Dir,
    name: &'s OsStr,
}

impl Spot<'_> {
    /// Returns the path it had when its folder was opened, for what is said of
    /// it.
    pub fn path(&self) -> PathBuf {
        self.dir.at.join(self.name)
    }
}

/// How a folder is opened: nothing that is no folder opens so.
const FOLDER: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

/// How one is opened that may be entered and not listed: to look at a name in
/// it, and for nothing else.
#[cfg(target_os = "linux")]
const ENTERED: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
/// The same, by the flag of its own that an Apple system has.
#[cfg(target_vendor = "apple")]
const ENTERED: OFlags = OFlags::from_bits_retain(0x4000_0000).union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
const ENTERED: OFlags = FOLDER;

fn mode_of(mode: u32) -> Mode {
    Mode::from_raw_mode(mode as RawMode)
}

/// Returns whether `e` says that no folder of its own stands at a name: a
/// symlink does, or a file.
pub(in crate::tree) fn is_no_folder(e: &io::Error) -> bool {
    let errno = rustix::io::Errno::from_io_error(e);
    matches!(errno, Some(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP))
}

impl Dir {
    fn of(handle: OwnedFd, at: PathBuf) -> io::Result<Dir> {
        let handle = fs::File::from(handle);
        let seen = handle.metadata()?;
        Ok(Dir { handle, at, id: (seen.dev(), seen.ino()) })
    }

    /// Opens the folder at `path`, wherever that leads: it is what a person
    /// named.
    pub(in crate::tree) fn open(path: &Path) -> io::Result<Dir> {
        Dir::of(rustix::fs::openat(CWD, path, FOLDER, Mode::empty())?, path.to_path_buf())
    }

    /// Opens the folder at `name` in this one. A symlink there opens as none
    /// ([`is_no_folder`]).
    pub(in crate::tree) fn enter(&self, name: &OsStr) -> io::Result<Dir> {
        let open = |flags: OFlags| rustix::fs::openat(&self.handle, name, flags | OFlags::NOFOLLOW, Mode::empty());
        let handle = match open(FOLDER) {
            Err(rustix::io::Errno::ACCESS) => open(ENTERED),
            opened => opened,
        };
        Dir::of(handle?, self.at.join(name))
    }

    /// Opens it once more.
    pub(in crate::tree) fn again(&self) -> io::Result<Dir> {
        Ok(Dir { handle: self.handle.try_clone()?, at: self.at.clone(), id: self.id })
    }

    /// Returns where it was opened, for what is said of it.
    pub(in crate::tree) fn at(&self) -> &Path {
        &self.at
    }

    /// Returns which folder it is.
    pub(in crate::tree) fn id(&self) -> Id {
        self.id
    }

    /// Returns `name` in it.
    pub(in crate::tree) fn spot<'s>(&'s self, name: &'s OsStr) -> Spot<'s> {
        Spot { dir: self, name }
    }

    /// Looks at what stands at `name`.
    // The figures of a look are of other widths on each system.
    #[allow(clippy::unnecessary_cast)]
    pub(in crate::tree) fn look(&self, name: &OsStr) -> io::Result<Look> {
        let seen = rustix::fs::statat(&self.handle, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let stat = Stat { size: seen.st_size as u64, modified: (seen.st_mtime as i64, seen.st_mtime_nsec as i64), changed: (seen.st_ctime as i64, seen.st_ctime_nsec as i64) };
        Ok(Look { mode: seen.st_mode as u32, stat, id: (seen.st_dev as u64, seen.st_ino as u64) })
    }

    /// Returns whether the system says that what stands at `name` may not be
    /// moved, though names may change in the folder: it is locked, as Finder
    /// locks a file, it may only grow, or a list of who may do what with it
    /// forbids that.
    ///
    /// Where the system does not tell, nothing is known to keep it there.
    pub(in crate::tree) fn is_locked(&self, name: &OsStr) -> io::Result<bool> {
        #[cfg(target_vendor = "apple")]
        {
            // The system's own question whether a name may be taken away
            // (`_DELETE_OK` of its `unistd.h`).
            const TAKEN_AWAY: rustix::fs::Access = rustix::fs::Access::from_bits_retain(1 << 12);
            let asked = rustix::fs::accessat(&self.handle, name, TAKEN_AWAY, AtFlags::SYMLINK_NOFOLLOW);
            Ok(matches!(asked, Err(rustix::io::Errno::PERM | rustix::io::Errno::ACCESS)))
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{StatxAttributes, StatxFlags};
            match rustix::fs::statx(&self.handle, name, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::empty()) {
                Ok(seen) => Ok(seen.stx_attributes.intersects(StatxAttributes::IMMUTABLE | StatxAttributes::APPEND)),
                // A system that does not tell.
                Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => Ok(false),
                Err(e) => Err(e.into()),
            }
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
        {
            let _ = name;
            Ok(false)
        }
    }

    /// Asks whether names may be made and taken away in it.
    pub(in crate::tree) fn takes_a_write(&self) -> io::Result<()> {
        use rustix::fs::Access;
        Ok(rustix::fs::accessat(&self.handle, ".", Access::WRITE_OK | Access::EXEC_OK, AtFlags::empty())?)
    }

    /// Lists every name in it, as the filesystem gives it, in order.
    pub(in crate::tree) fn names(&self) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.handle)? {
            let name = entry?.file_name().to_bytes().to_vec();
            if name != b"." && name != b".." {
                names.push(OsString::from_vec(name));
            }
        }
        names.sort();
        Ok(names)
    }

    /// Returns the target of the symlink at `name`.
    pub(in crate::tree) fn target(&self, name: &OsStr) -> io::Result<Vec<u8>> {
        Ok(rustix::fs::readlinkat(&self.handle, name, Vec::new())?.into_bytes())
    }

    /// Opens the file at `name` to be read. A symlink there is not followed, and
    /// a pipe there is not waited for.
    pub(in crate::tree) fn file(&self, name: &OsStr) -> io::Result<fs::File> {
        Ok(rustix::fs::openat(&self.handle, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())?.into())
    }

    /// Opens the file at `name` to be read and added to, made owner-only where
    /// none stands. A symlink there is not followed.
    pub(in crate::tree) fn appended(&self, name: &OsStr) -> io::Result<fs::File> {
        Ok(rustix::fs::openat(&self.handle, name, OFlags::RDWR | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, mode_of(0o600))?.into())
    }

    /// Opens the file at `name` to be written in place, made owner-only where
    /// none stands. A symlink there is not followed.
    pub(in crate::tree) fn written(&self, name: &OsStr) -> io::Result<fs::File> {
        Ok(rustix::fs::openat(&self.handle, name, OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, mode_of(0o600))?.into())
    }

    /// Makes a file at `name`, where nothing stands, with what the umask leaves
    /// of `mode`.
    pub(in crate::tree) fn new_file(&self, name: &OsStr, mode: u32) -> io::Result<fs::File> {
        Ok(rustix::fs::openat(&self.handle, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC, mode_of(mode))?.into())
    }

    /// Makes a symlink at `name` to `target`, whatever bytes it holds.
    pub(in crate::tree) fn new_symlink(&self, name: &OsStr, target: &[u8]) -> io::Result<()> {
        // The system takes one of no bytes on no filesystem alike.
        if target.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "it is empty"));
        }
        Ok(rustix::fs::symlinkat(OsStr::from_bytes(target), &self.handle, name)?)
    }

    /// Makes a folder at `name`, where nothing stands, with what the umask
    /// leaves of `mode`.
    pub(in crate::tree) fn new_folder(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        Ok(rustix::fs::mkdirat(&self.handle, name, mode_of(mode))?)
    }

    /// Takes away the file or the symlink at `name`.
    pub(in crate::tree) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(&self.handle, name, AtFlags::empty())?)
    }

    /// Takes away the folder at `name`, which holds nothing.
    pub(in crate::tree) fn remove_folder(&self, name: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(&self.handle, name, AtFlags::REMOVEDIR)?)
    }

    /// Gives what stands at `from` the name `to`, over what stands there.
    pub(in crate::tree) fn renamed(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::renameat(&self.handle, from, &self.handle, to)?)
    }

    /// Returns its handle, to wait for its names by.
    pub(in crate::tree) fn handle(&self) -> &fs::File {
        &self.handle
    }
}

/// Waits until the disk holds what `handle` is open on: a file's bytes, or a
/// folder's names. On a filesystem that takes no such wait they are as safe as
/// it makes them.
pub(in crate::tree) fn sync(handle: &fs::File) -> io::Result<()> {
    match rustix::fs::fsync(handle) {
        Err(rustix::io::Errno::NOTSUP | rustix::io::Errno::INVAL) => Ok(()),
        synced => Ok(synced?),
    }
}

/// Puts each of two things at the other's name, in one step.
pub(in crate::tree) fn exchange(one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
    Ok(rustix::fs::renameat_with(&one.dir.handle, one.name, &other.dir.handle, other.name, RenameFlags::EXCHANGE)?)
}

/// Puts what stands at `from` at `to`, in one step that fails where something
/// stands there.
pub(in crate::tree) fn place(from: Spot<'_>, to: Spot<'_>) -> io::Result<()> {
    Ok(rustix::fs::renameat_with(&from.dir.handle, from.name, &to.dir.handle, to.name, RenameFlags::NOREPLACE)?)
}

impl OpenDir for Dir {
    fn create_new(&self, name: &str, mode: u32) -> io::Result<fs::File> {
        self.new_file(OsStr::new(name), mode)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.renamed(OsStr::new(from), OsStr::new(to))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.remove_file(OsStr::new(name))
    }

    fn sync(&self) -> io::Result<()> {
        sync(&self.handle)
    }
}
