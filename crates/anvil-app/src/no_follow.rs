//! Chosen files and folders reached without following a link anywhere on
//! their path.
//!
//! A chosen path is canonical when it is recorded, and is checked to still
//! resolve to itself just before it is used. That check alone leaves a
//! window: a folder on the path renamed and replaced by a link in between
//! would send the open, create or rename that follows somewhere else. So the
//! path is walked here one folder at a time from the root, and a link at any
//! of them (on Windows also a junction or another reparse point that
//! redirects the path) is refused, never followed:
//!
//! - On Unix each folder is opened relative to the one above it, without
//!   following a link (`O_NOFOLLOW | O_DIRECTORY`). The file is then opened,
//!   created, renamed or removed relative to the opened folder (`openat`,
//!   `renameat`, `unlinkat`), so its path is never resolved again.
//! - On macOS (and Apple's other systems) a single open refuses a link at any
//!   folder on the path, and at the file itself (`O_NOFOLLOW_ANY`, macOS 11
//!   and later), so no folder above is opened: a protected folder such as
//!   Documents, Desktop or a removable volume above a chosen file is never
//!   opened for listing, which would need access to that whole folder. A file
//!   read opens the file directly; an export opens only its folder and then
//!   works relative to it as above.
//! - On Windows each folder is opened in turn as itself
//!   (`FILE_FLAG_OPEN_REPARSE_POINT`), checked not to be a link, and held open
//!   without delete sharing until the operation is done: a held folder cannot
//!   be renamed, removed or replaced, so the path, resolved again below it,
//!   still leads where it was walked. A file read is held the same way while
//!   it is opened. A folder or file that another program holds open with
//!   delete access cannot be held, and the operation fails.
//! - Elsewhere the path is used as it is.
//!
//! Each folder on the path must be one Anvil can open: on Windows and on Unix
//! other than Linux and macOS, one it can list.

use crate::file_grants::{FileId, file_id};
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
#[cfg(any(unix, windows))]
use std::path::Component;
use std::path::{Path, PathBuf};

/// A folder reached from the root without following a link.
pub(crate) struct Dir {
    /// The opened folder; everything below is resolved relative to it.
    #[cfg(unix)]
    fd: File,
    /// The folder's path. Everything below is resolved by path again, while
    /// `held` keeps it leading to the folder walked.
    #[cfg(not(unix))]
    path: PathBuf,
    /// Every folder on the path from the root, the folder itself last, held
    /// open so none can be renamed, removed or replaced until this is dropped.
    #[cfg(windows)]
    held: Vec<File>,
}

/// Deferred post-publish mode/ACL metadata for a non-secret output file that
/// stays owner-only (`0o600`, ACL-free) through publication (and, for dataset
/// sidecars, through companion JMX settlement so a macOS file-inheritable
/// `DELETE` denial ACE cannot block rollback).
pub(crate) struct PendingMetadata {
    #[cfg(unix)]
    file: File,
    #[cfg(unix)]
    desired_mode: u32,
}

/// A staged temporary file inside a [`Dir`]. On Unix, when the output folder
/// is shared/unprotected (or on macOS for owner-only files to strip inherited
/// ACLs before creation), the file is staged inside a freshly created `0o700`
/// private directory under a verified deletion-protected same-mount parent so
/// no other writer can swap the staged file before publish. On Windows, a
/// `DELETE`-capable handle is duplicated from exclusive creation and used for
/// both publication and cleanup.
pub(crate) enum StagedFile {
    #[cfg(not(windows))]
    Direct(OsString),
    #[cfg(windows)]
    Direct { handle: File },
    #[cfg(unix)]
    PrivateDir {
        parent: Option<File>,
        dir_name: OsString,
        dir_id: FileId,
        dir_fd: File,
        file_name: OsString,
        /// Retained staged descriptor + umask-applied mode for non-secret
        /// outputs that stay owner-only (`0o600`, ACL-free) through `renameat`
        /// and receive final mode/ACL metadata at settlement.
        post_publish_meta: Option<(File, u32)>,
    },
}

impl StagedFile {
    #[allow(clippy::needless_pass_by_ref_mut)]
    pub(crate) fn take_pending_metadata(&mut self) -> Option<PendingMetadata> {
        #[cfg(unix)]
        if let StagedFile::PrivateDir { post_publish_meta, .. } = self {
            return post_publish_meta.take().map(|(file, desired_mode)| PendingMetadata { file, desired_mode });
        }
        None
    }
}

/// Reserved advisory lock filename inside an export output directory.
pub(crate) const EXPORT_LOCK_NAME: &str = ".anvil-export.lock";

/// A verified owner-only (`0o700`, ACL-free on macOS) scratch directory
/// pinned by an open descriptor inside a verified deletion-protected,
/// same-mount parent (`&self.fd` or a canonical fallback temp directory).
#[cfg(unix)]
struct PrivateScratchDir {
    parent: Option<File>,
    parent_path: Option<PathBuf>,
    dir_name: OsString,
    dir_id: FileId,
    dir_fd: File,
}

#[cfg(unix)]
impl PrivateScratchDir {
    fn display_entry(&self, entry: &OsStr) -> OsString {
        let mut p = self.parent_path.clone().unwrap_or_default();
        p.push(&self.dir_name);
        p.push(entry);
        p.into_os_string()
    }

    fn remove_empty_dir(self, fallback_parent: &File) {
        use rustix::fs::{AtFlags, FileType, statat};
        let parent_ref = self.parent.as_ref().unwrap_or(fallback_parent);
        let same_dir = matches!(
            statat(parent_ref, &self.dir_name, AtFlags::SYMLINK_NOFOLLOW),
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::Directory
                    && ({
                        #[allow(clippy::unnecessary_cast)]
                        let id: FileId = (st.st_dev as u64, st.st_ino as u64);
                        id == self.dir_id
                    })
        );
        drop(self.dir_fd);
        if same_dir {
            let _ = rustix::fs::unlinkat(parent_ref, &self.dir_name, AtFlags::REMOVEDIR);
        }
    }
}

/// A backup of a pre-existing regular file atomically moved aside inside a
/// pinned private directory (Unix) or this [`Dir`] (Windows/fallback), used to
/// roll back a sidecar replacement if the companion test plan fails to publish.
pub(crate) struct ExistingBackup {
    name: OsString,
    #[cfg(unix)]
    scratch: PrivateScratchDir,
    #[cfg(unix)]
    entry_name: OsString,
    #[cfg(unix)]
    expected_id: FileId,
    #[cfg(unix)]
    orig_fd: File,
    #[cfg(windows)]
    handle: File,
}

impl ExistingBackup {
    pub(crate) fn name(&self) -> &OsStr {
        &self.name
    }

    pub(crate) fn into_name(self) -> OsString {
        self.name
    }
}

/// Outcome of an ownership-verified rollback of a published sibling file.
pub(crate) enum RollbackOutcome {
    /// Ownership matched the live staged handle and the file was safely removed
    /// or restored from its backup without clobbering any concurrent entry.
    /// If removing the verified quarantined copy failed, `quarantine_left`
    /// carries its path and cleanup error.
    #[cfg(any(unix, windows))]
    Restored { quarantine_left: Option<(OsString, io::Error)> },
    /// Ownership did not match (or atomic quarantine was unavailable), so
    /// rollback was skipped; any backup was preserved on disk. If a swapped
    /// entry could not be moved back out of quarantine without clobbering a
    /// newer file, `quarantine_left` carries its filename and error for recovery.
    Skipped { backup_name: Option<OsString>, quarantine_left: Option<(OsString, io::Error)> },
    /// Ownership matched and our published entry was quarantined, but restoring
    /// the previous backup via no-clobber rename failed; the backup was
    /// preserved. `quarantine_left` carries any quarantine removal error.
    #[cfg(any(unix, windows))]
    Failed { backup_name: OsString, err: io::Error, quarantine_left: Option<(OsString, io::Error)> },
}

fn not_absolute() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "the path is not absolute and normalized")
}

/// Open the absolute, normalized `path` for reading if it is a regular file;
/// `None` when it is not, a link at it or at a folder on it included. A FIFO
/// or device never blocks the open: it is opened non-blocking (which does not
/// change how a regular file reads) and never as a controlling terminal, and
/// the opened handle is checked.
#[cfg(target_vendor = "apple")]
pub(crate) fn open_regular(path: &Path) -> io::Result<Option<(File, Metadata)>> {
    use rustix::fs::{Mode, OFlags};
    if !is_normalized(path) {
        return Err(not_absolute());
    }
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::NOFOLLOW_ANY | OFlags::CLOEXEC;
    regular(rustix::fs::open(path, flags, Mode::empty()))
}

/// Open the absolute, normalized `path` for reading if it is a regular file;
/// `None` when it is not, a link at it or at a folder on it included
/// ([`Dir::open_regular`]).
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn open_regular(path: &Path) -> io::Result<Option<(File, Metadata)>> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(None);
    };
    let Some(dir) = Dir::open(parent)? else {
        return Ok(None);
    };
    dir.open_regular(name)
}

/// Whether `path` is the root followed only by folder and file names.
#[cfg(target_vendor = "apple")]
fn is_normalized(path: &Path) -> bool {
    let mut components = path.components();
    components.next() == Some(Component::RootDir) && components.all(|c| matches!(c, Component::Normal(_)))
}

#[cfg(unix)]
impl Dir {
    /// Open the folder at the absolute, normalized `path`; `None` when a
    /// folder on it (or the folder itself) is a link or not a folder. Only
    /// the folder itself is opened.
    #[cfg(target_vendor = "apple")]
    pub(crate) fn open(path: &Path) -> io::Result<Option<Dir>> {
        use rustix::fs::{Mode, OFlags};
        if !is_normalized(path) {
            return Err(not_absolute());
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW_ANY | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(path, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(e) if is_link(e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        // The check that counts is on the opened handle.
        if !fd.metadata()?.is_dir() {
            return Ok(None);
        }
        Ok(Some(Dir { fd }))
    }

    /// Open the folder at the absolute, normalized `path`; `None` when a
    /// folder on it (or the folder itself) is a link or not a folder.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) fn open(path: &Path) -> io::Result<Option<Dir>> {
        use rustix::fs::{Mode, OFlags};
        // Opening a folder only to walk below it needs no permission to list
        // it where the platform allows that.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let access = OFlags::PATH;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let access = OFlags::RDONLY;
        let flags = access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir: Option<File> = None;
        for component in path.components() {
            let opened = match (component, &dir) {
                (Component::RootDir, None) => rustix::fs::open("/", flags, Mode::empty()),
                (Component::Normal(name), Some(parent)) => rustix::fs::openat(parent, name, flags, Mode::empty()),
                _ => return Err(not_absolute()),
            };
            let next = match opened {
                Ok(fd) => File::from(fd),
                Err(e) if is_link(e) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            // The check that counts is on the opened handle.
            if !next.metadata()?.is_dir() {
                return Ok(None);
            }
            dir = Some(next);
        }
        let fd = dir.ok_or_else(not_absolute)?;
        Ok(Some(Dir { fd }))
    }

    /// The folder's identity (device and inode).
    pub(crate) fn id(&self) -> io::Result<FileId> {
        file_id(&self.fd, &self.fd.metadata()?)
    }

    /// Open `name` in this folder for reading if it is a regular file; `None`
    /// when it is not, a link included. A FIFO or device never blocks the
    /// open: it is opened non-blocking (which does not change how a regular
    /// file reads) and never as a controlling terminal, and the opened handle
    /// is checked.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) fn open_regular(&self, name: &OsStr) -> io::Result<Option<(File, Metadata)>> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        regular(rustix::fs::openat(&self.fd, name, flags, Mode::empty()))
    }

    /// Create `name` in this folder for writing. Anything already there under
    /// that name, a link included, makes it fail: nothing existing is opened
    /// or followed. When `owner_only` is true, enforces `0o600` on the open
    /// descriptor, clears any inherited macOS extended ACL, and verifies
    /// effective owner-only permissions before returning (failing closed and
    /// unlinking the newly created file if privacy cannot be established).
    pub(crate) fn create_new(&self, name: &OsStr, owner_only: bool) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::from_raw_mode(if owner_only { 0o600 } else { 0o666 });
        let file = File::from(rustix::fs::openat(&self.fd, name, flags, mode)?);
        if owner_only && let Err(err) = enforce_owner_only(&file) {
            drop(file);
            let _ = self.remove_file(name);
            return Err(err);
        }
        Ok(file)
    }

    /// Rename `from` to `to` within this folder. A link at `to` is replaced,
    /// not followed.
    pub(crate) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::renameat(&self.fd, from, &self.fd, to)?)
    }

    /// Atomically publish `from` at `to` within this folder only if `to` does
    /// not already exist (a file, folder, or symlink, even dangling, fails
    /// with `AlreadyExists` without clobbering it). Uses an atomic exclusive
    /// rename (`RENAME_NOREPLACE` / `RENAME_EXCL`) where supported so FAT32 and
    /// exFAT volumes without hard links work, falling back to `linkat` +
    /// `unlinkat` only when the filesystem or OS lacks exclusive rename.
    pub(crate) fn publish_no_clobber(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        rename_no_clobber(&self.fd, from, &self.fd, to)
    }

    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(&self.fd, name, rustix::fs::AtFlags::empty())?)
    }

    /// Create a verified owner-only (`0o700`, ACL-free on macOS) scratch
    /// directory pinned by an open descriptor inside a verified
    /// deletion-protected, same-mount parent (`&self.fd` when protected, else
    /// a canonical `temp_dir()` / `/tmp` fallback on the same mount). Fails
    /// closed before moving any file if no protected storage is available.
    fn create_private_scratch_dir(&self, prefix: &str) -> io::Result<PrivateScratchDir> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, statat};
        use std::os::unix::fs::MetadataExt;

        let my_uid = current_euid();
        let self_meta = self.fd.metadata()?;

        let create_in = |parent_ref: &File, parent_path: Option<PathBuf>| -> io::Result<PrivateScratchDir> {
            let dir_name = OsString::from(format!("{prefix}-{}", uuid::Uuid::new_v4().simple()));
            rustix::fs::mkdirat(parent_ref, &dir_name, Mode::from_raw_mode(0o700))?;
            let cleanup_dir_by_uid = || {
                if let Ok(st) = statat(parent_ref, &dir_name, AtFlags::SYMLINK_NOFOLLOW)
                    && FileType::from_raw_mode(st.st_mode) == FileType::Directory
                    && {
                        #[allow(clippy::unnecessary_cast)]
                        let uid = st.st_uid as u32;
                        uid == my_uid
                    }
                {
                    let _ = rustix::fs::unlinkat(parent_ref, &dir_name, AtFlags::REMOVEDIR);
                }
            };
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let dir_fd = match rustix::fs::openat(parent_ref, &dir_name, dir_flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(err) => {
                    cleanup_dir_by_uid();
                    return Err(err.into());
                }
            };
            let dir_meta = match dir_fd.metadata() {
                Ok(meta) => meta,
                Err(err) => {
                    drop(dir_fd);
                    cleanup_dir_by_uid();
                    return Err(err);
                }
            };
            if dir_meta.uid() != my_uid {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "cannot verify ownership of private scratch directory"));
            }
            let dir_id = match file_id(&dir_fd, &dir_meta) {
                Ok(id) => id,
                Err(err) => {
                    drop(dir_fd);
                    cleanup_dir_by_uid();
                    return Err(err);
                }
            };
            if let Err(err) = enforce_owner_only_mode(&dir_fd, 0o700) {
                let scratch = PrivateScratchDir { parent: None, parent_path, dir_name, dir_id, dir_fd };
                scratch.remove_empty_dir(parent_ref);
                return Err(err);
            }
            Ok(PrivateScratchDir { parent: None, parent_path, dir_name, dir_id, dir_fd })
        };

        if is_protected_unix_parent(&self.fd, &self_meta, my_uid) {
            match create_in(&self.fd, None) {
                Ok(scratch) => return Ok(scratch),
                Err(err) if matches!(err.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem) => {}
                Err(err) => return Err(err),
            }
        }
        for candidate in [std::env::temp_dir(), std::path::PathBuf::from("/tmp")] {
            let Ok(canon) = std::fs::canonicalize(&candidate) else {
                continue;
            };
            let Some(tmp) = Dir::open(&canon).ok().flatten() else {
                continue;
            };
            let Ok(tmp_meta) = tmp.fd.metadata() else {
                continue;
            };
            if !same_mount(&self.fd, &self_meta, &tmp.fd, &tmp_meta) || !is_protected_unix_parent(&tmp.fd, &tmp_meta, my_uid) {
                continue;
            }
            let parent_fd = tmp.fd;
            match create_in(&parent_fd, Some(canon)) {
                Ok(mut scratch) => {
                    scratch.parent = Some(parent_fd);
                    return Ok(scratch);
                }
                Err(err) if matches!(err.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot safely isolate backup or quarantine without a verified same-mount private parent",
        ))
    }

    /// Stage a new temporary file on the same mount as this folder inside a
    /// verified private directory so no other writer can swap the staged file
    /// before `publish_staged_no_clobber` or `rename_staged`, while preserving
    /// the destination directory's file-creation group and default/inheritable
    /// ACL for non-secret outputs.
    pub(crate) fn stage_new(&self, owner_only: bool) -> io::Result<(File, StagedFile)> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, statat};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let my_uid = current_euid();
        let self_meta = self.fd.metadata()?;
        let self_protected = is_protected_unix_parent(&self.fd, &self_meta, my_uid);

        // Every caller passes a verified deletion-protected parent (`&self.fd`
        // when `self_protected` is true, or a same-mount verified protected
        // temp parent), so private staging dirs are never created inside an
        // unprotected shared directory where another user could swap or unlink
        // them before open or cleanup.
        let stage_in_private_dir = |parent_ref: &File,
                                    preserve_dest_setgid: bool,
                                    defer_non_secret_meta: bool|
         -> io::Result<(File, StagedFile)> {
            let dir_name = OsString::from(format!(".anvil-stage-{}", uuid::Uuid::new_v4().simple()));
            rustix::fs::mkdirat(parent_ref, &dir_name, Mode::from_raw_mode(0o700))?;
            let cleanup_dir_by_uid = || {
                if let Ok(st) = statat(parent_ref, &dir_name, AtFlags::SYMLINK_NOFOLLOW)
                    && FileType::from_raw_mode(st.st_mode) == FileType::Directory
                    && {
                        #[allow(clippy::unnecessary_cast)]
                        let uid = st.st_uid as u32;
                        uid == my_uid
                    }
                {
                    let _ = rustix::fs::unlinkat(parent_ref, &dir_name, AtFlags::REMOVEDIR);
                }
            };
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let dir_fd = match rustix::fs::openat(parent_ref, &dir_name, dir_flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(err) => {
                    cleanup_dir_by_uid();
                    return Err(err.into());
                }
            };
            let dir_meta = match dir_fd.metadata() {
                Ok(meta) => meta,
                Err(err) => {
                    drop(dir_fd);
                    cleanup_dir_by_uid();
                    return Err(err);
                }
            };
            if dir_meta.uid() != my_uid {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "cannot verify ownership of private staging directory"));
            }
            let dir_id = match file_id(&dir_fd, &dir_meta) {
                Ok(id) => id,
                Err(err) => {
                    drop(dir_fd);
                    cleanup_dir_by_uid();
                    return Err(err);
                }
            };
            let remove_stage_dir = |fd: File| {
                drop(fd);
                self.remove_private_stage_dir(if std::ptr::eq(parent_ref, &self.fd) { None } else { Some(parent_ref) }, &dir_name, dir_id);
            };
            // On non-Apple Unix, when preserving destination setgid/default-ACL
            // inheritance for a non-secret output inside `&self.fd`, keep the
            // kernel-inherited setgid bit intact whenever `mkdirat(..., 0o700)`
            // already left zero group/other bits (which also caps Linux access
            // `ACL_MASK` to 0); otherwise enforce strict `0o700`.
            let needs_strict_chmod = !preserve_dest_setgid || owner_only || (dir_meta.permissions().mode() & 0o077) != 0;
            if needs_strict_chmod && let Err(err) = enforce_owner_only_mode(&dir_fd, 0o700) {
                remove_stage_dir(dir_fd);
                return Err(err);
            }
            // On Linux, strip any default POSIX ACL inherited from an external
            // temp parent BEFORE creating `"staged"` so `openat(..., 0o666)`
            // applies the process umask cleanly instead of widening
            // `created_mode` via the temp parent's default ACL.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if !preserve_dest_setgid
                && !owner_only
                && let Err(err) = clear_linux_posix_xattr(&dir_fd, c"system.posix_acl_default")
            {
                remove_stage_dir(dir_fd);
                return Err(err);
            }
            let file_name = OsString::from("staged");
            let file_flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let file_mode = Mode::from_raw_mode(if owner_only { 0o600 } else { 0o666 });
            let file = match rustix::fs::openat(&dir_fd, &file_name, file_flags, file_mode) {
                Ok(fd) => File::from(fd),
                Err(err) => {
                    remove_stage_dir(dir_fd);
                    return Err(err.into());
                }
            };
            if owner_only && let Err(err) = enforce_owner_only_mode(&file, 0o600) {
                drop(file);
                let _ = rustix::fs::unlinkat(&dir_fd, &file_name, AtFlags::empty());
                remove_stage_dir(dir_fd);
                return Err(err);
            }
            let post_publish_meta = if !owner_only && defer_non_secret_meta {
                // Capture the umask-applied creation mode, keep the staged
                // file owner-only (`0o600`, ACL-free) through publication
                // (and dataset settlement) so an inherited macOS
                // delete-denial ACE cannot block rename or rollback, and
                // let the caller finalize mode/ACL via `finalize_metadata`
                // once publication has settled.
                let created_mode = match file.metadata() {
                    Ok(m) => m.permissions().mode() & 0o777,
                    Err(err) => {
                        drop(file);
                        let _ = rustix::fs::unlinkat(&dir_fd, &file_name, AtFlags::empty());
                        remove_stage_dir(dir_fd);
                        return Err(err);
                    }
                };
                if let Err(err) = enforce_owner_only_mode(&file, 0o600) {
                    drop(file);
                    let _ = rustix::fs::unlinkat(&dir_fd, &file_name, AtFlags::empty());
                    remove_stage_dir(dir_fd);
                    return Err(err);
                }
                match file.try_clone() {
                    Ok(cloned) => Some((cloned, created_mode)),
                    Err(err) => {
                        drop(file);
                        let _ = rustix::fs::unlinkat(&dir_fd, &file_name, AtFlags::empty());
                        remove_stage_dir(dir_fd);
                        return Err(err);
                    }
                }
            } else {
                None
            };
            Ok((file, StagedFile::PrivateDir { parent: None, dir_name, dir_id, dir_fd, file_name, post_publish_meta }))
        };

        if self_protected {
            if self_meta.uid() != my_uid {
                return stage_in_private_dir(&self.fd, !cfg!(target_vendor = "apple"), false);
            }
            #[cfg(target_vendor = "apple")]
            if owner_only {
                return stage_in_private_dir(&self.fd, false, false);
            }
            let tmp = OsString::from(format!(".anvil-{}.partial", uuid::Uuid::new_v4().simple()));
            let file = self.create_new(&tmp, owner_only)?;
            return Ok((file, StagedFile::Direct(tmp)));
        }

        // For shared, unprotected, or macOS ACL-bearing destination folders,
        // never create staging subdirectories inside `&self.fd`. Stage inside
        // a private `0o700` directory under a verified same-mount protected
        // parent (`temp_dir()`, `/tmp`), validating destination group and
        // non-secret ACL compatibility before publication and deferring final
        // mode/macOS ACL application to `finalize_metadata` after settlement.
        for candidate in [std::env::temp_dir(), std::path::PathBuf::from("/tmp")] {
            let Some(tmp) = std::fs::canonicalize(&candidate).ok().and_then(|p| Dir::open(&p).ok().flatten()) else {
                continue;
            };
            let Ok(tmp_meta) = tmp.fd.metadata() else {
                continue;
            };
            if !same_mount(&self.fd, &self_meta, &tmp.fd, &tmp_meta) || !is_protected_unix_parent(&tmp.fd, &tmp_meta, my_uid) {
                continue;
            }
            let parent_fd = tmp.fd;
            match stage_in_private_dir(&parent_fd, false, !owner_only) {
                Ok((file, StagedFile::PrivateDir { dir_name, dir_id, dir_fd, file_name, post_publish_meta, .. })) => {
                    let staged = StagedFile::PrivateDir { parent: Some(parent_fd), dir_name, dir_id, dir_fd, file_name, post_publish_meta };
                    if !owner_only && let Err(err) = prepare_external_non_secret_metadata(&self.fd, &self_meta, &file) {
                        drop(file);
                        self.cleanup_staged(&staged);
                        return Err(err);
                    }
                    return Ok((file, staged));
                }
                Ok(_) => unreachable!(),
                Err(err) if matches!(err.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem) => continue,
                Err(err) => return Err(err),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot safely stage output in a shared directory without a verified same-mount private staging parent",
        ))
    }

    fn remove_private_stage_dir(&self, parent: Option<&File>, dir_name: &OsStr, dir_id: FileId) {
        use rustix::fs::{AtFlags, FileType, statat};
        let parent_ref = parent.unwrap_or(&self.fd);
        if let Ok(st) = statat(parent_ref, dir_name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) == FileType::Directory
        {
            #[allow(clippy::unnecessary_cast)]
            let id: FileId = (st.st_dev as u64, st.st_ino as u64);
            if id == dir_id {
                let _ = rustix::fs::unlinkat(parent_ref, dir_name, AtFlags::REMOVEDIR);
            }
        }
    }

    pub(crate) fn publish_staged_no_clobber(&self, staged: &StagedFile, to: &OsStr) -> io::Result<()> {
        match staged {
            StagedFile::Direct(from) => self.publish_no_clobber(from, to),
            StagedFile::PrivateDir { parent, dir_name, dir_id, dir_fd, file_name, .. } => {
                rename_no_clobber(dir_fd, file_name, &self.fd, to)?;
                self.remove_private_stage_dir(parent.as_ref(), dir_name, *dir_id);
                Ok(())
            }
        }
    }

    pub(crate) fn rename_staged(&self, staged: &StagedFile, to: &OsStr) -> io::Result<()> {
        match staged {
            StagedFile::Direct(from) => self.rename(from, to),
            StagedFile::PrivateDir { parent, dir_name, dir_id, dir_fd, file_name, .. } => {
                rustix::fs::renameat(dir_fd, file_name, &self.fd, to)?;
                self.remove_private_stage_dir(parent.as_ref(), dir_name, *dir_id);
                Ok(())
            }
        }
    }

    pub(crate) fn finalize_metadata(&self, meta: PendingMetadata) -> io::Result<()> {
        finalize_non_secret_metadata(&self.fd, &meta.file, meta.desired_mode)
    }

    pub(crate) fn cleanup_staged(&self, staged: &StagedFile) {
        match staged {
            StagedFile::Direct(name) => {
                let _ = self.remove_file(name);
            }
            StagedFile::PrivateDir { parent, dir_name, dir_id, dir_fd, file_name, .. } => {
                use rustix::fs::AtFlags;
                let _ = rustix::fs::unlinkat(dir_fd, file_name, AtFlags::empty());
                self.remove_private_stage_dir(parent.as_ref(), dir_name, *dir_id);
            }
        }
    }

    pub(crate) fn has_file_identity(&self) -> bool {
        true
    }

    /// No-follow metadata lookup of `name` inside this opened folder
    /// (`fstatat` with `AT_SYMLINK_NOFOLLOW`, requiring no read permission on
    /// the entry itself). Returns `Ok(None)` only when `name` does not exist;
    /// otherwise `Ok(Some((is_symlink, Some((dev, ino)))))`.
    pub(crate) fn entry_identity(&self, name: &OsStr) -> io::Result<Option<(bool, Option<FileId>)>> {
        use rustix::fs::{AtFlags, FileType, statat};
        use rustix::io::Errno;
        match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                #[allow(clippy::unnecessary_cast)]
                let id = (st.st_dev as u64, st.st_ino as u64);
                Ok(Some((FileType::from_raw_mode(st.st_mode) == FileType::Symlink, Some(id))))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether this directory sits on a filesystem with stable file identities
    /// across renames and verified live support for atomic exclusive rename
    /// (`RENAME_NOREPLACE` / `RENAME_EXCL`), required for safe dataset
    /// replacement and rollback (rejecting FAT/exFAT and filesystems such as
    /// Linux NFS that reject `RENAME_NOREPLACE`).
    pub(crate) fn supports_reliable_identity(&self) -> io::Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let st = rustix::fs::fstatfs(&self.fd)?;
            #[allow(clippy::unnecessary_cast)]
            let fs_type = st.f_type as u64;
            // FAT (MSDOS_SUPER_MAGIC = 0x4d44) and exFAT (EXFAT_SUPER_MAGIC = 0x2011_bab0)
            // derive inode numbers from directory entries, which can change on rename.
            if matches!(fs_type, 0x4d44 | 0x2011_bab0) {
                return Ok(false);
            }
        }
        #[cfg(target_vendor = "apple")]
        {
            let st = rustix::fs::fstatfs(&self.fd)?;
            let bytes: Vec<u8> = st.f_fstypename.iter().map(|&c| c as u8).take_while(|&b| b != 0).collect();
            let fs_name = std::str::from_utf8(&bytes).unwrap_or("");
            if fs_name.eq_ignore_ascii_case("msdos") || fs_name.eq_ignore_ascii_case("exfat") || fs_name.eq_ignore_ascii_case("fat") {
                return Ok(false);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            return Ok(false);
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use rustix::fs::{AtFlags, FileType, Mode, OFlags, statat};
            use std::os::unix::fs::MetadataExt;

            let my_uid = current_euid();
            let self_meta = self.fd.metadata()?;

            let is_probe_unavail = |e: &io::Error| matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem);
            let run_probe_in = |probe_parent: &File| -> io::Result<Option<bool>> {
                let probe_dir = OsString::from(format!(".anvil-probe-{}", uuid::Uuid::new_v4().simple()));
                match rustix::fs::mkdirat(probe_parent, &probe_dir, Mode::from_raw_mode(0o700)) {
                    Ok(()) => {}
                    Err(e) => {
                        let io_err: io::Error = e.into();
                        if is_probe_unavail(&io_err) {
                            return Ok(None);
                        }
                        return Err(io_err);
                    }
                }
                let cleanup_dir_by_uid = || {
                    // Clean up the newly created scratch directory if we can
                    // verify (without following symlinks) under the verified
                    // parent that it is a directory owned by us.
                    if let Ok(st) = statat(probe_parent, &probe_dir, AtFlags::SYMLINK_NOFOLLOW)
                        && FileType::from_raw_mode(st.st_mode) == FileType::Directory
                        && {
                            #[allow(clippy::unnecessary_cast)]
                            let uid = st.st_uid as u32;
                            uid == my_uid
                        }
                    {
                        let _ = rustix::fs::unlinkat(probe_parent, &probe_dir, AtFlags::REMOVEDIR);
                    }
                };
                let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let probe_fd = match rustix::fs::openat(probe_parent, &probe_dir, dir_flags, Mode::empty()) {
                    Ok(fd) => File::from(fd),
                    Err(e) => {
                        cleanup_dir_by_uid();
                        let io_err: io::Error = e.into();
                        if is_probe_unavail(&io_err) {
                            return Ok(None);
                        }
                        return Err(io_err);
                    }
                };
                // Verify ownership BEFORE mutating permissions/ACLs or cleaning up
                // so we can never chmod, clear ACLs on, or remove another writer's
                // directory.
                let dir_meta = match probe_fd.metadata() {
                    Ok(meta) => meta,
                    Err(err) => {
                        drop(probe_fd);
                        cleanup_dir_by_uid();
                        if is_probe_unavail(&err) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                };
                if dir_meta.uid() != my_uid {
                    return Ok(None);
                }
                let probe_dir_id = match file_id(&probe_fd, &dir_meta) {
                    Ok(id) => id,
                    Err(err) => {
                        drop(probe_fd);
                        cleanup_dir_by_uid();
                        if is_probe_unavail(&err) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                };
                let cleanup_dir = |fd: File| {
                    let same_dir = matches!(
                        statat(probe_parent, &probe_dir, AtFlags::SYMLINK_NOFOLLOW),
                        Ok(st)
                            if FileType::from_raw_mode(st.st_mode) == FileType::Directory
                                && ({
                                    #[allow(clippy::unnecessary_cast)]
                                    let id: FileId = (st.st_dev as u64, st.st_ino as u64);
                                    id == probe_dir_id
                                })
                    );
                    drop(fd);
                    if same_dir {
                        let _ = rustix::fs::unlinkat(probe_parent, &probe_dir, AtFlags::REMOVEDIR);
                    }
                };
                if let Err(err) = enforce_owner_only_mode(&probe_fd, 0o700) {
                    cleanup_dir(probe_fd);
                    if is_probe_unavail(&err) {
                        return Ok(None);
                    }
                    return Err(err);
                }
                let src = OsStr::new("src");
                let dst = OsStr::new("dst");
                let file_flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let file = match rustix::fs::openat(&probe_fd, src, file_flags, Mode::from_raw_mode(0o600)) {
                    Ok(fd) => File::from(fd),
                    Err(err) => {
                        cleanup_dir(probe_fd);
                        let io_err: io::Error = err.into();
                        if is_probe_unavail(&io_err) {
                            return Ok(None);
                        }
                        return Err(io_err);
                    }
                };
                let src_id = match file.metadata().and_then(|m| file_id(&file, &m)) {
                    Ok(id) => id,
                    Err(err) => {
                        if let Ok(st) = statat(&probe_fd, src, AtFlags::SYMLINK_NOFOLLOW)
                            && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                            && {
                                #[allow(clippy::unnecessary_cast)]
                                let uid = st.st_uid as u32;
                                uid == my_uid
                            }
                        {
                            let _ = rustix::fs::unlinkat(&probe_fd, src, AtFlags::empty());
                        }
                        drop(file);
                        cleanup_dir(probe_fd);
                        if is_probe_unavail(&err) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                };
                // Keep `file` open across the rename and cleanup identity check so
                // `src_id` cannot be recycled and cleanup unlinks only our entry.
                let unlink_if_owned = |name: &OsStr| {
                    if let Ok(st) = statat(&probe_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                        && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    {
                        #[allow(clippy::unnecessary_cast)]
                        let id: FileId = (st.st_dev as u64, st.st_ino as u64);
                        if id == src_id {
                            let _ = rustix::fs::unlinkat(&probe_fd, name, AtFlags::empty());
                        }
                    }
                };
                let unlink_owned_by_uid = |name: &OsStr| {
                    if let Ok(st) = statat(&probe_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                        && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                        && {
                            #[allow(clippy::unnecessary_cast)]
                            let uid = st.st_uid as u32;
                            uid == my_uid
                        }
                    {
                        let _ = rustix::fs::unlinkat(&probe_fd, name, AtFlags::empty());
                    }
                };
                let res = match rename_no_clobber_atomic(&probe_fd, src, &probe_fd, dst) {
                    Ok(()) => match statat(&probe_fd, dst, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => {
                            #[allow(clippy::unnecessary_cast)]
                            let dst_id: FileId = (st.st_dev as u64, st.st_ino as u64);
                            if dst_id == src_id {
                                let _ = rustix::fs::unlinkat(&probe_fd, dst, AtFlags::empty());
                                Ok(Some(true))
                            } else {
                                unlink_owned_by_uid(dst);
                                unlink_if_owned(src);
                                Ok(Some(false))
                            }
                        }
                        Ok(_) => {
                            unlink_if_owned(src);
                            Ok(Some(false))
                        }
                        Err(err) => {
                            unlink_if_owned(src);
                            let io_err: io::Error = err.into();
                            if is_probe_unavail(&io_err) { Ok(None) } else { Err(io_err) }
                        }
                    },
                    Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                        unlink_if_owned(src);
                        Ok(Some(false))
                    }
                    Err(err) if is_probe_unavail(&err) => {
                        unlink_if_owned(src);
                        Ok(None)
                    }
                    Err(err) => {
                        unlink_if_owned(src);
                        Err(err)
                    }
                };
                drop(file);
                cleanup_dir(probe_fd);
                res
            };

            // Try `&self.fd` first when it is itself a verified protected parent;
            // otherwise (or if subdirectory creation is denied there, e.g. by a
            // macOS ACL allowing file creation only), try verified same-mount
            // fallback parents (`temp_dir()`, `/tmp`). If no protected parent on
            // this mount can run the probe, return `Ok(false)` so fresh
            // no-clobber exports proceed while existing-file replacement fails closed.
            if is_protected_unix_parent(&self.fd, &self_meta, my_uid)
                && let Some(supported) = run_probe_in(&self.fd)?
            {
                return Ok(supported);
            }
            for candidate in [std::env::temp_dir(), std::path::PathBuf::from("/tmp")] {
                let Some(tmp) = std::fs::canonicalize(&candidate).ok().and_then(|p| Dir::open(&p).ok().flatten()) else {
                    continue;
                };
                let Ok(tmp_meta) = tmp.fd.metadata() else {
                    continue;
                };
                if !same_mount(&self.fd, &self_meta, &tmp.fd, &tmp_meta) || !is_protected_unix_parent(&tmp.fd, &tmp_meta, my_uid) {
                    continue;
                }
                if let Some(supported) = run_probe_in(&tmp.fd)? {
                    return Ok(supported);
                }
            }
            Ok(false)
        }
    }

    /// Return a live keep-alive handle to a freshly staged file whose open
    /// descriptor pins the OS file object against identity reuse through
    /// settlement. On Unix the staged descriptor itself serves as that handle.
    pub(crate) fn staged_keepalive(&self, _staged: &StagedFile, file: File) -> io::Result<File> {
        Ok(file)
    }

    /// Verify that `name` currently resolves (without following links) to the
    /// exact live OS file object pinned by `live_handle`.
    pub(crate) fn verify_live_entry(&self, name: &OsStr, live_handle: &File) -> io::Result<bool> {
        let live_meta = live_handle.metadata()?;
        let live_id = file_id(live_handle, &live_meta)?;
        Ok(matches!(self.entry_identity(name)?, Some((false, Some(cur))) if cur == live_id))
    }

    /// Acquire an exclusive cross-process `flock` on a stable lock file opened
    /// without following links inside this pinned directory. Initializes and
    /// verifies new lock files under a private temporary name before publishing
    /// via no-clobber rename (so a failed init can never expose or unlink the
    /// canonical lock name and split exporters across two inodes), requires
    /// group alignment only when access depends on group ownership (allowing
    /// `1777` root-owned `/tmp` directories for ordinary users), opens existing
    /// entries with `O_NONBLOCK` without `O_CREAT`, and reports actionable
    /// errors if an existing lock cannot be locked exclusively.
    pub(crate) fn lock_exclusive(&self) -> io::Result<(File, FileId)> {
        use rustix::fs::{Gid, Mode, OFlags};
        use rustix::io::Errno;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir_meta = self.fd.metadata()?;
        let dir_mode = dir_meta.permissions().mode();
        let dir_gid = dir_meta.gid();
        let group_writable = dir_mode & 0o020 != 0;
        let world_writable = dir_mode & 0o002 != 0;
        let need_group_owner = group_writable && !world_writable;
        let mut target_mode: u32 = 0o600;
        if group_writable {
            target_mode |= 0o060;
        }
        if world_writable {
            target_mode |= 0o006;
        }

        let create_flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let open_rw_flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let open_ro_flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        #[allow(clippy::unnecessary_cast)]
        let create_mode = Mode::from_raw_mode(target_mode as rustix::fs::RawMode);

        let mut last_err = None;
        for _ in 0..8 {
            match rustix::fs::openat(&self.fd, EXPORT_LOCK_NAME, open_rw_flags, Mode::empty()) {
                Ok(fd) => {
                    let file = File::from(fd);
                    let meta = file.metadata()?;
                    if !meta.is_file() {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "export directory lock is not a regular file"));
                    }
                    let id = file_id(&file, &meta)?;
                    file.lock()?;
                    return Ok((file, id));
                }
                Err(Errno::ACCESS) => match rustix::fs::openat(&self.fd, EXPORT_LOCK_NAME, open_ro_flags, Mode::empty()) {
                    Ok(fd) => {
                        let file = File::from(fd);
                        let meta = file.metadata()?;
                        if !meta.is_file() {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "export directory lock is not a regular file"));
                        }
                        let id = file_id(&file, &meta)?;
                        file.lock().map_err(|err| {
                            io::Error::new(
                                err.kind(),
                                format!(
                                    "cannot lock existing '{EXPORT_LOCK_NAME}' without write permission ({err}); grant write access or remove the stale lock file"
                                ),
                            )
                        })?;
                        return Ok((file, id));
                    }
                    Err(Errno::NOENT) => continue,
                    Err(e) => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("cannot open existing '{EXPORT_LOCK_NAME}' ({e}); grant write access or remove the stale lock file"),
                        ));
                    }
                },
                Err(Errno::NOENT) => {
                    // Initialize and verify a private candidate before exposing
                    // it at the canonical lock name via no-clobber publish so a
                    // failed initialization never leaves or unlinks a visible
                    // `.anvil-export.lock`.
                    let candidate = OsString::from(format!(".anvil-export-lock-{}.partial", uuid::Uuid::new_v4().simple()));
                    let fd = match rustix::fs::openat(&self.fd, &candidate, create_flags, create_mode) {
                        Ok(fd) => fd,
                        Err(e) => {
                            last_err = Some(e.into());
                            break;
                        }
                    };
                    let file = File::from(fd);
                    let meta = match file.metadata() {
                        Ok(m) => m,
                        Err(err) => {
                            drop(file);
                            let _ = self.remove_file(&candidate);
                            return Err(err);
                        }
                    };
                    if !meta.is_file() {
                        drop(file);
                        let _ = self.remove_file(&candidate);
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "export directory lock is not a regular file"));
                    }
                    if group_writable && meta.gid() != dir_gid {
                        match rustix::fs::fchown(&file, None, Some(Gid::from_raw(dir_gid))) {
                            Ok(()) => {}
                            Err(err) if need_group_owner => {
                                drop(file);
                                let _ = self.remove_file(&candidate);
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    format!(
                                        "cannot align '{EXPORT_LOCK_NAME}' group ownership with shared output directory (gid {dir_gid}): {err}; set the directory setgid bit or adjust group permissions"
                                    ),
                                ));
                            }
                            Err(_) => {}
                        }
                    }
                    #[allow(clippy::unnecessary_cast)]
                    if let Err(err) = rustix::fs::fchmod(&file, Mode::from_raw_mode(target_mode as rustix::fs::RawMode)) {
                        drop(file);
                        let _ = self.remove_file(&candidate);
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("cannot set shared permissions ({target_mode:04o}) on '{EXPORT_LOCK_NAME}': {err}"),
                        ));
                    }
                    let meta = match file.metadata() {
                        Ok(m) => m,
                        Err(err) => {
                            drop(file);
                            let _ = self.remove_file(&candidate);
                            return Err(err);
                        }
                    };
                    let actual_mode = meta.permissions().mode() & 0o777;
                    if (need_group_owner && (meta.gid() != dir_gid || actual_mode & 0o060 != 0o060))
                        || (world_writable && (actual_mode & 0o006 != 0o006 || (group_writable && actual_mode & 0o060 != 0o060)))
                    {
                        drop(file);
                        let _ = self.remove_file(&candidate);
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "cannot verify shared write permissions on '{EXPORT_LOCK_NAME}' (mode {actual_mode:04o}, gid {}); check output directory permissions",
                                meta.gid()
                            ),
                        ));
                    }
                    match self.publish_no_clobber(&candidate, OsStr::new(EXPORT_LOCK_NAME)) {
                        Ok(()) => {
                            let id = file_id(&file, &meta)?;
                            file.lock()?;
                            return Ok((file, id));
                        }
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                            drop(file);
                            let _ = self.remove_file(&candidate);
                            continue;
                        }
                        Err(err) => {
                            drop(file);
                            let _ = self.remove_file(&candidate);
                            return Err(err);
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(e.into());
                    break;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("could not open export directory lock file")))
    }

    /// Whether `name` resolves to the same OS file identity as an existing
    /// `.anvil-export.lock` entry in this directory (catches Unicode case-fold,
    /// NFC/NFD, or hard-link aliases even for writers that do not lock).
    pub(crate) fn entry_aliases_export_lock(&self, name: &OsStr) -> io::Result<bool> {
        let Some((_, Some(lock_id))) = self.entry_identity(OsStr::new(EXPORT_LOCK_NAME))? else {
            return Ok(false);
        };
        Ok(matches!(self.entry_identity(name)?, Some((_, Some(dest_id))) if dest_id == lock_id))
    }

    /// Back up an existing regular file `name` inside this folder without
    /// following symlinks by holding a live no-follow descriptor across an
    /// atomic exclusive move (`rename_no_clobber_atomic`) and verifying the
    /// moved entry still matches that live file object's OS identity.
    /// On Linux/Android this uses an `O_PATH` metadata-only descriptor (working
    /// even on mode-`000` files); on macOS it pins the file with a read or
    /// write descriptor, so replacing an existing dataset file with neither
    /// read nor write permission (e.g. mode `000`) returns an actionable
    /// `PermissionDenied` error (other non-Apple Unix targets reject
    /// replacement via `supports_reliable_identity`).
    /// Refuses replacement up front on filesystems without reliable file
    /// identity or atomic exclusive rename. Because `name` is atomically
    /// vacated, the caller always publishes the replacement via no-clobber so a
    /// concurrently installed file can never be overwritten. If post-move
    /// verification fails, attempts a no-clobber return to `name` and reports
    /// the backup filename (qualified if preservation cannot be verified) and
    /// error if returning it fails.
    pub(crate) fn backup_existing_regular(&self, name: &OsStr) -> io::Result<Option<ExistingBackup>> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, statat};
        use rustix::io::Errno;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let orig_fd = {
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            match openat(&self.fd, name, flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(Errno::NOENT) => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let orig_fd = {
            let ro_flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            match openat(&self.fd, name, ro_flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "destination is a symbolic link; refusing to back up or replace a symlink",
                    ));
                }
                Err(Errno::ISDIR) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "destination is not a regular file"));
                }
                Err(Errno::ACCESS) => {
                    match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                        Err(Errno::NOENT) => return Ok(None),
                        Err(e) => return Err(e.into()),
                        Ok(st) => {
                            let ft = FileType::from_raw_mode(st.st_mode);
                            if ft == FileType::Symlink {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "destination is a symbolic link; refusing to back up or replace a symlink",
                                ));
                            }
                            if ft != FileType::RegularFile {
                                return Err(io::Error::new(io::ErrorKind::InvalidInput, "destination is not a regular file"));
                            }
                        }
                    }
                    let wo_flags = OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                    match openat(&self.fd, name, wo_flags, Mode::empty()) {
                        Ok(fd) => File::from(fd),
                        Err(Errno::NOENT) => return Ok(None),
                        Err(Errno::LOOP) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "destination is a symbolic link; refusing to back up or replace a symlink",
                            ));
                        }
                        Err(Errno::ISDIR) => {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "destination is not a regular file"));
                        }
                        Err(Errno::ACCESS) => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "cannot pin existing dataset file for safe replacement without read or write permission on this platform; grant read or write permission on the existing file (for example, chmod u+r) or remove it first",
                            ));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) => return Err(e.into()),
            }
        };

        let st = fstat(&orig_fd)?;
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Symlink {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination is a symbolic link; refusing to back up or replace a symlink",
            ));
        }
        if ft != FileType::RegularFile {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "destination is not a regular file"));
        }
        #[allow(clippy::unnecessary_cast)]
        let expected_id: FileId = (st.st_dev as u64, st.st_ino as u64);
        if !self.supports_reliable_identity()? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cannot safely replace an existing dataset file on a filesystem without reliable file identity or atomic exclusive rename",
            ));
        }
        // Create the pinned private backup directory BEFORE moving `name` so
        // if protected same-mount storage is unavailable we fail closed without
        // touching the existing dataset.
        let scratch = self.create_private_scratch_dir(".anvil-backup")?;
        let entry_name = OsString::from("backup");
        // Keep `orig_fd` open across the atomic move, verification, and entire
        // backup lifetime so the kernel cannot recycle `expected_id` and no
        // other writer can tamper with the backup inside `scratch.dir_fd`.
        if let Err(err) = rename_no_clobber_atomic(&self.fd, name, &scratch.dir_fd, &entry_name) {
            scratch.remove_empty_dir(&self.fd);
            return Err(err);
        }
        let verify = match statat(&scratch.dir_fd, &entry_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let moved_ft = FileType::from_raw_mode(st.st_mode);
                #[allow(clippy::unnecessary_cast)]
                let actual_id: FileId = (st.st_dev as u64, st.st_ino as u64);
                if moved_ft == FileType::Symlink {
                    Err("moved entry is a symbolic link".to_string())
                } else if moved_ft == FileType::RegularFile && actual_id == expected_id {
                    Ok(())
                } else {
                    Err("destination changed concurrently before backup move".to_string())
                }
            }
            Err(Errno::NOENT) => Err("moved backup disappeared during verification".to_string()),
            Err(err) => Err(io::Error::from(err).to_string()),
        };
        if let Err(reason) = verify {
            let restore_res = rename_no_clobber_atomic(&scratch.dir_fd, &entry_name, &self.fd, name);
            drop(orig_fd);
            return match restore_res {
                Ok(()) => {
                    scratch.remove_empty_dir(&self.fd);
                    Err(io::Error::other(format!("cannot verify moved dataset backup ({reason}); moved entry returned to destination")))
                }
                Err(restore_err) => {
                    let preserved = scratch.display_entry(&entry_name);
                    let location = if statat(&scratch.dir_fd, &entry_name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
                        format!("moved entry preserved at {}", preserved.to_string_lossy())
                    } else {
                        format!("moved entry preservation at {} could not be verified", preserved.to_string_lossy())
                    };
                    Err(io::Error::other(format!(
                        "cannot verify moved dataset backup ({reason}) and could not return it to destination ({restore_err}); {location}"
                    )))
                }
            };
        }
        let display = scratch.display_entry(&entry_name);
        Ok(Some(ExistingBackup { name: display, scratch, entry_name, expected_id, orig_fd }))
    }

    /// Abort a moved backup before replacement landed, verifying it still
    /// matches the pinned original handle inside its private directory before
    /// restoring via atomic no-clobber rename so a concurrent entry is never
    /// overwritten, and returning the preserved backup path alongside the error
    /// on failure.
    pub(crate) fn abort_backup(&self, backup: ExistingBackup, target: &OsStr) -> std::result::Result<(), (OsString, io::Error)> {
        use rustix::fs::{AtFlags, FileType, statat};
        let ExistingBackup { name, scratch, entry_name, expected_id, orig_fd } = backup;
        let matches = matches!(
            statat(&scratch.dir_fd, &entry_name, AtFlags::SYMLINK_NOFOLLOW),
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && ({
                        #[allow(clippy::unnecessary_cast)]
                        let id: FileId = (st.st_dev as u64, st.st_ino as u64);
                        id == expected_id
                    })
        );
        if !matches {
            drop(orig_fd);
            return Err((name, io::Error::other("backup entry no longer matches pinned original file")));
        }
        if let Err(err) = rename_no_clobber_atomic(&scratch.dir_fd, &entry_name, &self.fd, target) {
            drop(orig_fd);
            return Err((name, err));
        }
        drop(orig_fd);
        scratch.remove_empty_dir(&self.fd);
        Ok(())
    }

    /// Roll back a published `target` only if it still names the live object
    /// pinned by `live_handle`, preserving any concurrently installed entry.
    /// Quarantines `target` into a pinned `0o700` private directory via
    /// strictly atomic exclusive rename (never `linkat`/`unlinkat`),
    /// re-verifies the quarantined entry against the live handle before
    /// unlinking it inside that private directory, and restores `backup` via
    /// atomic no-clobber rename.
    pub(crate) fn rollback_owned(&self, target: &OsStr, live_handle: File, backup: Option<ExistingBackup>) -> RollbackOutcome {
        use rustix::fs::{AtFlags, FileType, statat};
        let live_id_now = |h: &File| -> Option<FileId> { h.metadata().and_then(|m| file_id(h, &m)).ok() };
        let Some(expected_id) = live_id_now(&live_handle) else {
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        };
        if !matches!(self.entry_identity(target), Ok(Some((false, Some(cur)))) if cur == expected_id) {
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        }
        let Ok(quarantine_dir) = self.create_private_scratch_dir(".anvil-rollback") else {
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        };
        let q_entry = OsStr::new("quarantine");
        if rename_no_clobber_atomic(&self.fd, target, &quarantine_dir.dir_fd, q_entry).is_err() {
            quarantine_dir.remove_empty_dir(&self.fd);
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        }
        let live_matches = live_id_now(&live_handle).is_some_and(|live_id| {
            matches!(
                statat(&quarantine_dir.dir_fd, q_entry, AtFlags::SYMLINK_NOFOLLOW),
                Ok(st)
                    if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                        && ({
                            #[allow(clippy::unnecessary_cast)]
                            let q_id: FileId = (st.st_dev as u64, st.st_ino as u64);
                            q_id == live_id
                        })
            )
        });
        if !live_matches {
            // A concurrent writer swapped `target` right before quarantine; put
            // their entry back atomically without clobbering anything newer and
            // surface the quarantine path + error if restoration fails.
            let quarantine_left = match rename_no_clobber_atomic(&quarantine_dir.dir_fd, q_entry, &self.fd, target) {
                Ok(()) => {
                    quarantine_dir.remove_empty_dir(&self.fd);
                    None
                }
                Err(err) => Some((quarantine_dir.display_entry(q_entry), err)),
            };
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left };
        }
        let restore_result = match backup {
            Some(b) => self.abort_backup(b, target),
            None => Ok(()),
        };
        let quarantine_left = match rustix::fs::unlinkat(&quarantine_dir.dir_fd, q_entry, AtFlags::empty()) {
            Ok(()) => {
                drop(live_handle);
                quarantine_dir.remove_empty_dir(&self.fd);
                None
            }
            Err(err) => {
                let q_path = quarantine_dir.display_entry(q_entry);
                drop(live_handle);
                Some((q_path, err.into()))
            }
        };
        match restore_result {
            Ok(()) => RollbackOutcome::Restored { quarantine_left },
            Err((backup_name, err)) => RollbackOutcome::Failed { backup_name, err, quarantine_left },
        }
    }

    pub(crate) fn discard_backup(&self, backup: ExistingBackup) -> std::result::Result<(), (OsString, io::Error)> {
        use rustix::fs::{AtFlags, FileType, statat};
        let ExistingBackup { name, scratch, entry_name, expected_id, orig_fd } = backup;
        let matches = matches!(
            statat(&scratch.dir_fd, &entry_name, AtFlags::SYMLINK_NOFOLLOW),
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && ({
                        #[allow(clippy::unnecessary_cast)]
                        let id: FileId = (st.st_dev as u64, st.st_ino as u64);
                        id == expected_id
                    })
        );
        if !matches {
            drop(orig_fd);
            return Err((name, io::Error::other("backup entry no longer matches pinned original file")));
        }
        if let Err(err) = rustix::fs::unlinkat(&scratch.dir_fd, &entry_name, AtFlags::empty()) {
            drop(orig_fd);
            return Err((name, err.into()));
        }
        drop(orig_fd);
        scratch.remove_empty_dir(&self.fd);
        Ok(())
    }
}

/// Strictly atomic exclusive rename (`RENAME_NOREPLACE` / `RENAME_EXCL`) with
/// NO `linkat`/`unlinkat` fallback, used when quarantining or returning a live
/// destination so a concurrent swap can never be unlinked.
#[cfg(unix)]
fn rename_no_clobber_atomic(from_dir: &File, from: &OsStr, to_dir: &File, to: &OsStr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::RenameFlags;
        use rustix::io::Errno;
        match rustix::fs::renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            Err(Errno::EXIST) => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
            Err(e) if matches!(e, Errno::NOSYS | Errno::INVAL) || e == Errno::OPNOTSUPP || e == Errno::NOTSUP => {
                Err(io::Error::new(io::ErrorKind::Unsupported, format!("atomic exclusive rename unsupported: {e}")))
            }
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = (from_dir, from, to_dir, to);
        Err(io::Error::new(io::ErrorKind::Unsupported, "atomic exclusive rename unsupported on this platform"))
    }
}

/// Atomically move `from` in `from_dir` to `to` in `to_dir` only when `to`
/// does not already exist. Prefers atomic exclusive rename (`RENAME_NOREPLACE`
/// on Linux, `RENAME_EXCL` on Apple) so filesystems without hard-link support
/// (FAT32, exFAT) succeed, falling back to `linkat` + `unlinkat` only when
/// exclusive rename is unsupported.
#[cfg(unix)]
fn rename_no_clobber(from_dir: &File, from: &OsStr, to_dir: &File, to: &OsStr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::RenameFlags;
        use rustix::io::Errno;
        match rustix::fs::renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(Errno::EXIST) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
            Err(Errno::NOSYS | Errno::NOTSUP | Errno::INVAL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    rustix::fs::linkat(from_dir, from, to_dir, to, rustix::fs::AtFlags::empty())?;
    let _ = rustix::fs::unlinkat(from_dir, from, rustix::fs::AtFlags::empty());
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` takes no pointers, cannot fail, and returns `uid_t` (`u32`).
    unsafe { geteuid() }
}

/// Whether two open Unix directory descriptors live on the same mount so
/// `renameat` between them will not fail with `EXDEV`. On Linux/Android,
/// distinct bind mounts can share `st_dev`, so `/proc/self/fdinfo/<fd>`
/// `mnt_id` is also compared (failing closed if mount IDs cannot be read).
#[cfg(unix)]
fn same_mount(a: &File, a_meta: &Metadata, b: &File, b_meta: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    if a_meta.dev() != b_meta.dev() {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let mnt_id = |f: &File| -> Option<u64> {
            let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd())).ok()?;
            text.lines().find_map(|line| line.strip_prefix("mnt_id:")).and_then(|v| v.trim().parse::<u64>().ok())
        };
        match (mnt_id(a), mnt_id(b)) {
            (Some(ma), Some(mb)) => ma == mb,
            _ => false,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (a, b);
        true
    }
}

/// Validate and apply pre-publish destination group and Linux POSIX default
/// ACL compatibility for a non-secret file staged outside `&self.fd`. Fails
/// closed if the destination group cannot be applied/verified or if a Linux
/// destination's default POSIX ACL cannot be read/parsed, and strips any
/// spurious access ACL inherited from an external temp directory on Linux.
#[cfg(unix)]
fn prepare_external_non_secret_metadata(dest_dir: &File, dest_meta: &Metadata, file: &File) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Some(default_acl) = read_linux_posix_acl_via_procfs(dest_dir, c"system.posix_acl_default")? {
            let _ = derive_linux_access_acl_from_default(&default_acl, 0o666)?;
        }
        clear_linux_posix_xattr(file, c"system.posix_acl_access")?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = dest_dir;
    }

    let inherit_group = cfg!(target_vendor = "apple") || (dest_meta.permissions().mode() & 0o2000) != 0;
    if inherit_group {
        let file_meta = file.metadata()?;
        if file_meta.gid() != dest_meta.gid() {
            rustix::fs::fchown(file, None, Some(rustix::fs::Gid::from_raw(dest_meta.gid())))?;
            let after = file.metadata()?;
            if after.gid() != dest_meta.gid() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cannot verify destination group ownership on staged output file",
                ));
            }
        }
    }
    Ok(())
}

/// Apply the final umask-derived mode (or Linux POSIX.1e default-ACL-derived
/// access ACL and mode) and macOS file-inheritable extended ACL onto a
/// non-secret output file through its retained descriptor AFTER publication
/// settles (so a macOS file-inheritable `DELETE` denial ACE never blocks
/// publication or dataset rollback).
#[cfg(unix)]
fn finalize_non_secret_metadata(dest_dir: &File, file: &File, desired_mode: u32) -> io::Result<()> {
    use rustix::fs::Mode;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(default_acl) = read_linux_posix_acl_via_procfs(dest_dir, c"system.posix_acl_default")? {
        let (access_acl, expected_mode) = derive_linux_access_acl_from_default(&default_acl, 0o666)?;
        set_linux_posix_xattr(file, c"system.posix_acl_access", &access_acl)?;
        let actual = file.metadata()?.permissions().mode() & 0o777;
        if actual != expected_mode {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cannot verify final POSIX ACL permissions on published output file (expected {expected_mode:04o}, got {actual:04o})"
                ),
            ));
        }
        return Ok(());
    }

    #[allow(clippy::unnecessary_cast)]
    rustix::fs::fchmod(file, Mode::from_raw_mode((desired_mode & 0o777) as rustix::fs::RawMode))?;
    let actual = file.metadata()?.permissions().mode() & 0o777;
    if actual != (desired_mode & 0o777) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot verify final permissions on published output file (expected {:04o}, got {:04o})", desired_mode & 0o777, actual),
        ));
    }
    #[cfg(target_vendor = "apple")]
    {
        inherit_macos_file_acl(dest_dir, file)?;
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = dest_dir;
    }
    Ok(())
}

/// Read a POSIX ACL extended attribute on a pinned Linux directory descriptor
/// that may have been opened with `O_PATH` (where `fgetxattr` returns `EBADF`)
/// by addressing `/proc/self/fd/<fd>` directly on the kernel's pinned dentry.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn read_linux_posix_acl_via_procfs(fd_file: &File, attr_name: &std::ffi::CStr) -> io::Result<Option<Vec<u8>>> {
    use std::ffi::{CString, c_char, c_void};
    use std::os::fd::AsRawFd;

    const ERANGE: i32 = 34;
    const ENODATA: i32 = 61;
    const ENOTSUP: i32 = 95;

    unsafe extern "C" {
        fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    }

    let proc_path = CString::new(format!("/proc/self/fd/{}", fd_file.as_raw_fd()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid procfs fd path"))?;
    for _ in 0..4 {
        // SAFETY: `proc_path` and `attr_name` are valid NUL-terminated C strings;
        // passing NULL/0 queries the attribute size on the kernel's pinned dentry
        // without writing memory.
        let rc = unsafe { getxattr(proc_path.as_ptr(), attr_name.as_ptr(), std::ptr::null_mut(), 0) };
        if rc == 0 {
            return Ok(None);
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(ENODATA | ENOTSUP)) {
                return Ok(None);
            }
            return Err(err);
        }
        let mut buf = vec![0u8; rc as usize];
        // SAFETY: `buf` is writable for `buf.len()` bytes and `proc_path`/`attr_name` are valid C strings.
        let got = unsafe { getxattr(proc_path.as_ptr(), attr_name.as_ptr(), buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if got >= 0 {
            buf.truncate(got as usize);
            return Ok((!buf.is_empty()).then_some(buf));
        }
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(ENODATA | ENOTSUP)) {
            return Ok(None);
        }
        if err.raw_os_error() == Some(ERANGE) {
            continue;
        }
        return Err(err);
    }
    Err(io::Error::other("POSIX default ACL changed repeatedly while reading"))
}

/// Derive a Linux `system.posix_acl_access` xattr payload and resulting file
/// permission mode (`0o777`) from a parent directory's `system.posix_acl_default`
/// xattr using the Linux kernel's POSIX.1e `posix_acl_create_masq` rules
/// (intersecting `base_mode`, ignoring `umask`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn derive_linux_access_acl_from_default(default_acl: &[u8], base_mode: u16) -> io::Result<(Vec<u8>, u32)> {
    const POSIX_ACL_XATTR_VERSION: u32 = 0x0002;
    const ACL_USER_OBJ: u16 = 0x01;
    const ACL_USER: u16 = 0x02;
    const ACL_GROUP_OBJ: u16 = 0x04;
    const ACL_GROUP: u16 = 0x08;
    const ACL_MASK: u16 = 0x10;
    const ACL_OTHER: u16 = 0x20;

    if default_acl.len() < 4 || !(default_acl.len() - 4).is_multiple_of(8) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed Linux POSIX default ACL xattr length"));
    }
    let version = u32::from_le_bytes(default_acl[0..4].try_into().unwrap());
    if version != POSIX_ACL_XATTR_VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unsupported Linux POSIX ACL xattr version {version}")));
    }

    let mut entries: Vec<(u16, u16, u32)> = Vec::with_capacity((default_acl.len() - 4) / 8);
    let mut has_mask = false;
    let mut has_named = false;
    for chunk in default_acl[4..].as_chunks::<8>().0 {
        let tag = u16::from_le_bytes(chunk[0..2].try_into().unwrap());
        let perm = u16::from_le_bytes(chunk[2..4].try_into().unwrap());
        let id = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        if perm > 7 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed Linux POSIX ACL permission bits"));
        }
        match tag {
            ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER => {}
            ACL_USER | ACL_GROUP => has_named = true,
            ACL_MASK => has_mask = true,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown Linux POSIX ACL tag {tag:#x}"))),
        }
        entries.push((tag, perm, id));
    }
    if has_named && !has_mask {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Linux POSIX default ACL has named entries without ACL_MASK"));
    }

    let mut user_bits: Option<u16> = None;
    let mut group_bits: Option<u16> = None;
    let mut other_bits: Option<u16> = None;
    let mut out = Vec::with_capacity(default_acl.len());
    out.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
    for (tag, mut perm, id) in entries {
        match tag {
            ACL_USER_OBJ => {
                perm &= (base_mode >> 6) & 7;
                user_bits = Some(perm);
            }
            ACL_MASK => {
                perm &= (base_mode >> 3) & 7;
                group_bits = Some(perm);
            }
            ACL_GROUP_OBJ => {
                if !has_mask {
                    perm &= (base_mode >> 3) & 7;
                    group_bits = Some(perm);
                }
            }
            ACL_OTHER => {
                perm &= base_mode & 7;
                other_bits = Some(perm);
            }
            ACL_USER | ACL_GROUP => {}
            _ => unreachable!(),
        }
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    let (Some(u), Some(g), Some(o)) = (user_bits, group_bits, other_bits) else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Linux POSIX default ACL is missing required base entries"));
    };
    let expected_mode = (u32::from(u) << 6) | (u32::from(g) << 3) | u32::from(o);
    Ok((out, expected_mode))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn set_linux_posix_xattr(file: &File, attr_name: &std::ffi::CStr, value: &[u8]) -> io::Result<()> {
    use std::ffi::{c_char, c_int, c_void};
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn fsetxattr(fd: c_int, name: *const c_char, value: *const c_void, size: usize, flags: c_int) -> c_int;
    }

    // SAFETY: `file` is an open descriptor, `attr_name` is a valid CStr, and
    // `value` is readable for `value.len()` bytes.
    if unsafe { fsetxattr(file.as_raw_fd(), attr_name.as_ptr(), value.as_ptr().cast::<c_void>(), value.len(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn clear_linux_posix_xattr(file: &File, attr_name: &std::ffi::CStr) -> io::Result<()> {
    use std::ffi::{c_char, c_int};
    use std::os::fd::AsRawFd;

    const ENODATA: i32 = 61;
    const ENOTSUP: i32 = 95;

    unsafe extern "C" {
        fn fremovexattr(fd: c_int, name: *const c_char) -> c_int;
    }

    // SAFETY: `file` is open and `attr_name` is a valid NUL-terminated CStr.
    let rc = unsafe { fremovexattr(file.as_raw_fd(), attr_name.as_ptr()) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(ENODATA | ENOTSUP)) {
        return Ok(());
    }
    Err(err)
}

/// Copy any `ACL_ENTRY_FILE_INHERIT` extended ACL entries from `dest_dir` onto
/// `file` with Darwin's standard regular-file inheritance flag transform
/// (`ACL_ENTRY_INHERITED` set; propagation flags cleared).
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn inherit_macos_file_acl(dest_dir: &File, file: &File) -> io::Result<()> {
    use std::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;

    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_LAST_ENTRY: c_int = -2;
    const ACL_ENTRY_INHERITED: c_int = 1 << 4;
    const ACL_ENTRY_FILE_INHERIT: c_int = 1 << 5;
    const ACL_ENTRY_DIRECTORY_INHERIT: c_int = 1 << 6;
    const ACL_ENTRY_LIMIT_INHERIT: c_int = 1 << 7;
    const ACL_ENTRY_ONLY_INHERIT: c_int = 1 << 8;
    const ENOENT: i32 = 2;
    const ENOTSUP: i32 = 45;

    unsafe extern "C" {
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry_p: *mut *mut c_void) -> c_int;
        fn acl_create_entry_np(acl_p: *mut *mut c_void, entry_p: *mut *mut c_void, entry_index: c_int) -> c_int;
        fn acl_copy_entry(dest_d: *mut c_void, src_d: *mut c_void) -> c_int;
        fn acl_get_flagset_np(obj_p: *mut c_void, flagset_p: *mut *mut c_void) -> c_int;
        fn acl_get_flag_np(flagset_d: *mut c_void, flag: c_int) -> c_int;
        fn acl_add_flag_np(flagset_d: *mut c_void, flag: c_int) -> c_int;
        fn acl_delete_flag_np(flagset_d: *mut c_void, flag: c_int) -> c_int;
        fn acl_free(obj_p: *mut c_void) -> c_int;
    }

    // SAFETY: `dest_dir` is an open descriptor; `parent_acl` is freed before return.
    let parent_acl = unsafe { acl_get_fd_np(dest_dir.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if parent_acl.is_null() {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(ENOENT | ENOTSUP)) {
            return Ok(());
        }
        return Err(err);
    }
    // SAFETY: `acl_init(0)` allocates an empty `acl_t` (or NULL on OOM).
    let mut out_acl = unsafe { acl_init(0) };
    if out_acl.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            acl_free(parent_acl);
        }
        return Err(err);
    }

    let mut entry_id = ACL_FIRST_ENTRY;
    let mut src_entry: *mut c_void = std::ptr::null_mut();
    let mut copied = 0usize;
    let mut res = Ok(());
    while unsafe { acl_get_entry(parent_acl, entry_id, &mut src_entry) } == 0 {
        entry_id = ACL_NEXT_ENTRY;
        let mut src_flags: *mut c_void = std::ptr::null_mut();
        if unsafe { acl_get_flagset_np(src_entry, &mut src_flags) } != 0 {
            continue;
        }
        if unsafe { acl_get_flag_np(src_flags, ACL_ENTRY_FILE_INHERIT) } != 1 {
            continue;
        }
        let mut dst_entry: *mut c_void = std::ptr::null_mut();
        if unsafe { acl_create_entry_np(&mut out_acl, &mut dst_entry, ACL_LAST_ENTRY) } != 0
            || unsafe { acl_copy_entry(dst_entry, src_entry) } != 0
        {
            res = Err(io::Error::last_os_error());
            break;
        }
        let mut dst_flags: *mut c_void = std::ptr::null_mut();
        if unsafe { acl_get_flagset_np(dst_entry, &mut dst_flags) } == 0 {
            for flag in [ACL_ENTRY_FILE_INHERIT, ACL_ENTRY_DIRECTORY_INHERIT, ACL_ENTRY_LIMIT_INHERIT, ACL_ENTRY_ONLY_INHERIT] {
                let _ = unsafe { acl_delete_flag_np(dst_flags, flag) };
            }
            let _ = unsafe { acl_add_flag_np(dst_flags, ACL_ENTRY_INHERITED) };
        }
        copied += 1;
    }

    if res.is_ok() && copied > 0 {
        // SAFETY: `file` is open and `out_acl` is a valid `acl_t`.
        if unsafe { acl_set_fd_np(file.as_raw_fd(), out_acl, ACL_TYPE_EXTENDED) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ENOTSUP) {
                res = Err(err);
            }
        }
    }
    unsafe {
        acl_free(out_acl);
        acl_free(parent_acl);
    }
    res
}

/// Only a caller-owned directory with zero group/other write bits
/// (`(mode & 0o022) == 0`, which on Linux also forces any POSIX `ACL_MASK`
/// write bit to zero) or a root-owned system sticky parent (`uid == 0` +
/// sticky bit `0o1000`, e.g. `/tmp`) prevents another non-root user from
/// unlinking or replacing our entries by name. On macOS, also verify zero
/// extended ACL entries so an ACL cannot grant delete/write rights despite
/// restrictive mode bits.
#[cfg(unix)]
fn is_protected_unix_parent(fd: &File, meta: &Metadata, my_uid: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = meta.permissions().mode();
    let posix_safe = (meta.uid() == 0 && (mode & 0o1000) != 0) || (meta.uid() == my_uid && (mode & 0o022) == 0);
    if !posix_safe {
        return false;
    }
    #[cfg(target_vendor = "apple")]
    {
        has_no_macos_acl(fd)
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = fd;
        true
    }
}

/// Enforce owner-only permissions on a newly created open file descriptor
/// before any secret bytes are written: `fchmod(0o600)` (which also zeroes
/// Linux POSIX `ACL_MASK`), clear any inherited macOS extended ACL, and verify
/// both the resulting mode and absence of ACL entries. Fails closed if privacy
/// cannot be established.
#[cfg(unix)]
fn enforce_owner_only(file: &File) -> io::Result<()> {
    enforce_owner_only_mode(file, 0o600)
}

#[cfg(unix)]
fn enforce_owner_only_mode(file: &File, expected_mode: u32) -> io::Result<()> {
    use rustix::fs::Mode;
    use std::os::unix::fs::PermissionsExt;

    #[allow(clippy::unnecessary_cast)]
    rustix::fs::fchmod(file, Mode::from_raw_mode(expected_mode as rustix::fs::RawMode))?;
    #[cfg(target_vendor = "apple")]
    clear_and_verify_macos_acl(file)?;

    let mode = file.metadata()?.permissions().mode() & 0o7777;
    if mode != expected_mode {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot verify owner-only permissions on new entry (mode {:04o})", mode),
        ));
    }
    Ok(())
}

/// Clear any inherited extended ACL on `file` and confirm no ACL entries
/// remain. Fails closed on unexpected errors so an inherited macOS ACL can
/// never grant another user read access to a secret file.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn clear_and_verify_macos_acl(file: &File) -> io::Result<()> {
    use std::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;

    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ENOENT: i32 = 2;
    const ENOTSUP: i32 = 45;

    unsafe extern "C" {
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
        fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry_p: *mut *mut c_void) -> c_int;
        fn acl_free(obj_p: *mut c_void) -> c_int;
    }

    let fd = file.as_raw_fd();
    // SAFETY: `acl_init(0)` allocates an empty macOS `acl_t` (or NULL on OOM).
    let empty = unsafe { acl_init(0) };
    if empty.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a valid open descriptor and `empty` is a valid `acl_t`;
    // `acl_free` releases `empty` unconditionally afterwards.
    let set_rc = unsafe { acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) };
    let set_err = if set_rc != 0 { Some(io::Error::last_os_error()) } else { None };
    unsafe {
        acl_free(empty);
    }
    if let Some(err) = set_err
        && err.raw_os_error() != Some(ENOTSUP)
    {
        return Err(err);
    }

    // Verify no extended ACL entries remain on the descriptor.
    // SAFETY: `fd` is open; a non-NULL `acl` is freed before returning.
    let current = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
    if current.is_null() {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(ENOENT | ENOTSUP)) {
            return Ok(());
        }
        return Err(err);
    }
    let mut entry: *mut c_void = std::ptr::null_mut();
    // SAFETY: `current` is a valid `acl_t` returned by `acl_get_fd_np`.
    let has_entry = unsafe { acl_get_entry(current, ACL_FIRST_ENTRY, &mut entry) == 0 };
    unsafe {
        acl_free(current);
    }
    if has_entry {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "cannot clear inherited ACL on owner-only file"));
    }
    Ok(())
}

/// Return `true` only when `file` is confirmed to carry zero extended macOS
/// ACL entries (or when extended ACLs are unsupported on the filesystem).
/// Validates the returned `acl_t` handle with `acl_valid` before accepting
/// Darwin's documented `acl_get_entry == -1` / `EINVAL` empty-ACL result,
/// failing closed (`false`) if an ACL is present or cannot be inspected.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn has_no_macos_acl(file: &File) -> bool {
    use std::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;

    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ENOENT: i32 = 2;
    const EINVAL: i32 = 22;
    const ENOTSUP: i32 = 45;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
        fn acl_valid(acl: *mut c_void) -> c_int;
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry_p: *mut *mut c_void) -> c_int;
        fn acl_free(obj_p: *mut c_void) -> c_int;
    }

    // SAFETY: `file` is an open descriptor; a non-NULL `acl` is freed below.
    let current = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if current.is_null() {
        let err = io::Error::last_os_error();
        return matches!(err.raw_os_error(), Some(ENOENT | ENOTSUP));
    }
    // SAFETY: `current` is a non-NULL `acl_t` returned by `acl_get_fd_np`.
    let valid = unsafe { acl_valid(current) == 0 };
    let is_empty = if valid {
        let mut entry: *mut c_void = std::ptr::null_mut();
        // SAFETY: `current` was validated above by `acl_valid`; on Darwin an
        // empty valid `acl_t` returns `-1` with `errno == EINVAL`.
        let rc = unsafe { acl_get_entry(current, ACL_FIRST_ENTRY, &mut entry) };
        rc == -1 && io::Error::last_os_error().raw_os_error() == Some(EINVAL)
    } else {
        false
    };
    unsafe {
        acl_free(current);
    }
    is_empty
}

/// The file just opened without following a link, if it is a regular file;
/// `None` when it is not, a link included.
#[cfg(unix)]
fn regular(opened: rustix::io::Result<rustix::fd::OwnedFd>) -> io::Result<Option<(File, Metadata)>> {
    let file = match opened {
        Ok(fd) => File::from(fd),
        Err(e) if is_link(e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // The check that counts is on the opened handle.
    let meta = file.metadata()?;
    Ok(meta.is_file().then_some((file, meta)))
}

/// Whether opening without following a link failed because of one (or
/// because a folder on the path is not a folder).
#[cfg(unix)]
fn is_link(e: rustix::io::Errno) -> bool {
    use rustix::io::Errno;
    // FreeBSD reports a link not followed as EMLINK.
    [Errno::LOOP, Errno::NOTDIR, Errno::MLINK].contains(&e)
}

#[cfg(windows)]
impl Dir {
    /// Open the folder at the absolute, normalized `path`; `None` when a
    /// folder on it (or the folder itself) is a link or not a folder.
    pub(crate) fn open(path: &Path) -> io::Result<Option<Dir>> {
        let mut walked = PathBuf::new();
        let mut held: Vec<File> = Vec::new();
        for component in path.components() {
            match component {
                Component::Prefix(_) if held.is_empty() => {
                    walked.push(component);
                    continue;
                }
                Component::RootDir | Component::Normal(_) => walked.push(component),
                _ => return Err(not_absolute()),
            }
            let Some((folder, meta)) = hold(&walked)? else {
                return Ok(None);
            };
            if !meta.is_dir() {
                return Ok(None);
            }
            held.push(folder);
        }
        if held.is_empty() {
            return Err(not_absolute());
        }
        Ok(Some(Dir { path: walked, held }))
    }

    /// The folder's identity (volume serial number and file index).
    pub(crate) fn id(&self) -> io::Result<FileId> {
        let folder = self.held.last().ok_or_else(not_absolute)?;
        file_id(folder, &folder.metadata()?)
    }

    /// Open `name` in this folder for reading if it is a regular file; `None`
    /// when it is not, a link included. The file is held as itself while it
    /// is opened for reading, so the name still leads to it.
    pub(crate) fn open_regular(&self, name: &OsStr) -> io::Result<Option<(File, Metadata)>> {
        let path = self.path.join(name);
        let Some((itself, meta)) = hold(&path)? else {
            return Ok(None);
        };
        if !meta.is_file() {
            return Ok(None);
        }
        // Opened again normally, so a file kept by a cloud provider is read
        // as its contents rather than its placeholder.
        let file = File::open(&path)?;
        let opened = file.metadata()?;
        if !opened.is_file() || file_id(&file, &opened)? != file_id(&itself, &meta)? {
            return Ok(None);
        }
        Ok(Some((file, opened)))
    }

    /// Create `name` in this folder for writing. Anything already there under
    /// that name, a link included, makes it fail: nothing existing is opened
    /// or followed.
    pub(crate) fn create_new(&self, name: &OsStr, owner_only: bool) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        let _ = owner_only;
        std::fs::OpenOptions::new()
            .write(true)
            .access_mode(GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES)
            .create_new(true)
            .share_mode(FILE_SHARE_ALL)
            .open(self.path.join(name))
    }

    /// Whether this held folder sits on NTFS, where 64-bit
    /// `BY_HANDLE_FILE_INFORMATION` file IDs remain unique and stable across
    /// renames while a handle is open (excluding FAT/exFAT and ReFS, whose
    /// 128-bit IDs can collide when truncated to 64 bits).
    #[allow(unsafe_code)]
    pub(crate) fn supports_reliable_identity(&self) -> io::Result<bool> {
        use std::os::windows::io::AsRawHandle;

        unsafe extern "system" {
            fn GetVolumeInformationByHandleW(
                hfile: *mut std::ffi::c_void,
                lp_volume_name_buffer: *mut u16,
                n_volume_name_size: u32,
                lp_volume_serial_number: *mut u32,
                lp_maximum_component_length: *mut u32,
                lp_file_system_flags: *mut u32,
                lp_file_system_name_buffer: *mut u16,
                n_file_system_name_size: u32,
            ) -> i32;
        }

        let folder = self.held.last().ok_or_else(not_absolute)?;
        let mut fs_flags: u32 = 0;
        let mut fs_name_buf = [0u16; 64];
        // SAFETY: `folder.as_raw_handle()` is a valid open directory handle;
        // `fs_name_buf` is a writable UTF-16 buffer of length `fs_name_buf.len()`.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                folder.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut fs_flags,
                fs_name_buf.as_mut_ptr(),
                fs_name_buf.len() as u32,
            )
        };
        if ok == 0 {
            return Ok(false);
        }
        let len = fs_name_buf.iter().position(|&c| c == 0).unwrap_or(fs_name_buf.len());
        let fs_name = String::from_utf16_lossy(&fs_name_buf[..len]);
        Ok(fs_name.eq_ignore_ascii_case("NTFS"))
    }

    /// Return a `DELETE`-capable keep-alive handle duplicated directly from
    /// the exclusively created staged handle (zero pathname re-open gap), then
    /// drop `write_file`.
    pub(crate) fn staged_keepalive(&self, staged: &StagedFile, write_file: File) -> io::Result<File> {
        let StagedFile::Direct { handle } = staged;
        let live = handle.try_clone()?;
        drop(write_file);
        Ok(live)
    }

    /// Verify that `name` currently resolves (without following links) to the
    /// exact live OS file object pinned by `live_handle`.
    pub(crate) fn verify_live_entry(&self, name: &OsStr, live_handle: &File) -> io::Result<bool> {
        let live_meta = live_handle.metadata()?;
        let live_id = file_id(live_handle, &live_meta)?;
        Ok(matches!(self.entry_identity(name)?, Some((false, Some(cur))) if cur == live_id))
    }

    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        std::fs::remove_file(self.path.join(name))
    }

    pub(crate) fn stage_new(&self, owner_only: bool) -> io::Result<(File, StagedFile)> {
        let tmp = OsString::from(format!(".anvil-{}.partial", uuid::Uuid::new_v4().simple()));
        let file = self.create_new(&tmp, owner_only)?;
        let handle = match file.try_clone() {
            Ok(h) => h,
            Err(err) => {
                let _ = delete_by_handle(&file);
                drop(file);
                return Err(err);
            }
        };
        Ok((file, StagedFile::Direct { handle }))
    }

    pub(crate) fn publish_staged_no_clobber(&self, staged: &StagedFile, to: &OsStr) -> io::Result<()> {
        let StagedFile::Direct { handle } = staged;
        rename_handle_no_clobber(handle, &self.path.join(to))
    }

    pub(crate) fn rename_staged(&self, staged: &StagedFile, to: &OsStr) -> io::Result<()> {
        let StagedFile::Direct { handle } = staged;
        rename_handle_replace(handle, &self.path.join(to))
    }

    pub(crate) fn finalize_metadata(&self, _meta: PendingMetadata) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn cleanup_staged(&self, staged: &StagedFile) {
        let StagedFile::Direct { handle } = staged;
        let _ = delete_by_handle(handle);
    }

    pub(crate) fn has_file_identity(&self) -> bool {
        true
    }

    /// No-follow metadata lookup of `name` inside this held folder using
    /// attribute-only access (requiring no read permission on the file data).
    /// Returns `Ok(None)` only when `name` does not exist; otherwise
    /// `Ok(Some((is_symlink, Some((volume_serial, file_index)))))`.
    pub(crate) fn entry_identity(&self, name: &OsStr) -> io::Result<Option<(bool, Option<FileId>)>> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let opened = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(self.path.join(name));
        let file = match opened {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        let id = file_id(&file, &meta)?;
        Ok(Some((meta.file_type().is_symlink(), Some(id))))
    }

    /// Acquire an exclusive cross-process lock on a stable, writable lock file
    /// opened without following links inside this held directory so concurrent
    /// exports targeting the same folder serialize regardless of `%TMP%`.
    pub(crate) fn lock_exclusive(&self) -> io::Result<(File, FileId)> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let lock_path = self.path.join(EXPORT_LOCK_NAME);
        let file =
            std::fs::OpenOptions::new().create(true).read(true).write(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&lock_path)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "export directory lock is a symbolic link or not a regular file"));
        }
        let id = file_id(&file, &meta)?;
        file.lock()?;
        Ok((file, id))
    }

    pub(crate) fn entry_aliases_export_lock(&self, name: &OsStr) -> io::Result<bool> {
        let Some((_, Some(lock_id))) = self.entry_identity(OsStr::new(EXPORT_LOCK_NAME))? else {
            return Ok(false);
        };
        Ok(matches!(self.entry_identity(name)?, Some((_, Some(dest_id))) if dest_id == lock_id))
    }

    pub(crate) fn backup_existing_regular(&self, name: &OsStr) -> io::Result<Option<ExistingBackup>> {
        use std::os::windows::fs::OpenOptionsExt;
        const DELETE: u32 = 0x0001_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let path = self.path.join(name);
        let opened = std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&path);
        let file = match opened {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination is a symbolic link; refusing to back up or replace a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "destination is not a regular file"));
        }
        let expected_id = file_id(&file, &meta)?;
        if !self.supports_reliable_identity()? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cannot safely replace an existing dataset file on a filesystem without reliable file identity or atomic exclusive rename",
            ));
        }
        let backup = OsString::from(format!(".anvil-backup-{}.partial", uuid::Uuid::new_v4().simple()));
        // Rename via the verified `DELETE` handle itself (never by pathname)
        // and retain `file` through restore or discard so another directory
        // writer can never swap the backup target out from under us.
        rename_handle_no_clobber(&file, &self.path.join(&backup))?;
        let verify = match self.entry_identity(&backup) {
            Ok(Some((false, Some(actual_id)))) if actual_id == expected_id => Ok(()),
            Ok(Some((true, _))) => Err("moved entry is a symbolic link".to_string()),
            Ok(Some((false, _))) => Err("destination changed concurrently before backup move".to_string()),
            Ok(None) => Err("moved backup disappeared during verification".to_string()),
            Err(err) => Err(err.to_string()),
        };
        if let Err(reason) = verify {
            let restore_res = rename_handle_no_clobber(&file, &path);
            drop(file);
            return match restore_res {
                Ok(()) => {
                    Err(io::Error::other(format!("cannot verify moved dataset backup ({reason}); moved entry returned to destination")))
                }
                Err(restore_err) => {
                    let location = if matches!(self.entry_identity(&backup), Ok(Some(_))) {
                        format!("moved entry preserved at {}", backup.to_string_lossy())
                    } else {
                        format!("moved entry preservation at {} could not be verified", backup.to_string_lossy())
                    };
                    Err(io::Error::other(format!(
                        "cannot verify moved dataset backup ({reason}) and could not return it to destination ({restore_err}); {location}"
                    )))
                }
            };
        }
        Ok(Some(ExistingBackup { name: backup, handle: file }))
    }

    pub(crate) fn abort_backup(&self, backup: ExistingBackup, target: &OsStr) -> std::result::Result<(), (OsString, io::Error)> {
        let ExistingBackup { name, handle } = backup;
        if let Err(err) = rename_handle_no_clobber(&handle, &self.path.join(target)) {
            drop(handle);
            return Err((name, err));
        }
        drop(handle);
        Ok(())
    }

    pub(crate) fn rollback_owned(&self, target: &OsStr, live_handle: File, backup: Option<ExistingBackup>) -> RollbackOutcome {
        let live_id_now = |h: &File| -> Option<FileId> { h.metadata().and_then(|m| file_id(h, &m)).ok() };
        let Some(expected_id) = live_id_now(&live_handle) else {
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        };
        if !matches!(self.entry_identity(target), Ok(Some((false, Some(cur)))) if cur == expected_id) {
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        }
        let quarantine = OsString::from(format!(".anvil-rollback-{}.partial", uuid::Uuid::new_v4().simple()));
        // Quarantine using the verified `live_handle` directly so a concurrent
        // entry installed at `target` can never be moved or deleted.
        if rename_handle_no_clobber(&live_handle, &self.path.join(&quarantine)).is_err() {
            return RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None };
        }
        let restore_result = match backup {
            Some(b) => self.abort_backup(b, target),
            None => Ok(()),
        };
        let quarantine_left = match delete_by_handle(&live_handle) {
            Ok(()) => None,
            Err(err) => Some((quarantine, err)),
        };
        drop(live_handle);
        match restore_result {
            Ok(()) => RollbackOutcome::Restored { quarantine_left },
            Err((backup_name, err)) => RollbackOutcome::Failed { backup_name, err, quarantine_left },
        }
    }

    pub(crate) fn discard_backup(&self, backup: ExistingBackup) -> std::result::Result<(), (OsString, io::Error)> {
        let ExistingBackup { name, handle } = backup;
        if let Err(err) = delete_by_handle(&handle) {
            drop(handle);
            return Err((name, err));
        }
        drop(handle);
        Ok(())
    }
}

/// Atomically rename the exact file object pinned by `handle` to `dest_path`
/// only when `dest_path` does not already exist (`ReplaceIfExists = FALSE`).
#[cfg(windows)]
fn rename_handle_no_clobber(handle: &File, dest_path: &Path) -> io::Result<()> {
    rename_handle_with_replace(handle, dest_path, false)
}

/// Atomically rename the exact file object pinned by `handle` to `dest_path`,
/// replacing any existing entry at `dest_path` (`ReplaceIfExists = TRUE`).
#[cfg(windows)]
fn rename_handle_replace(handle: &File, dest_path: &Path) -> io::Result<()> {
    rename_handle_with_replace(handle, dest_path, true)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn rename_handle_with_replace(handle: &File, dest_path: &Path, replace_if_exists: bool) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_RENAME_INFO_CLASS: u32 = 3;
    const FILE_RENAME_INFO_EX_CLASS: u32 = 22;
    const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
    const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    #[repr(C)]
    struct FileRenameInfo {
        replace_if_exists_or_flags: u32,
        root_directory: *mut c_void,
        file_name_length: u32,
        file_name: [u16; 1],
    }

    unsafe extern "system" {
        fn SetFileInformationByHandle(
            h_file: *mut c_void,
            file_information_class: u32,
            lp_file_information: *const c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    let wide: Vec<u16> = dest_path.as_os_str().encode_wide().collect();
    let name_bytes = wide
        .len()
        .checked_mul(2)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination path too long"))?;
    let header_offset = std::mem::offset_of!(FileRenameInfo, file_name);
    let total_bytes = header_offset
        .checked_add((wide.len() + 1) * 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination path too long"))?;
    let total_u32 = u32::try_from(total_bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "destination path too long"))?;
    let word_count = total_bytes.div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; word_count];
    let base = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: `buf` is pointer-aligned (`usize`) and at least `total_bytes`
    // long, which exceeds `size_of::<FileRenameInfo>()` (matching both Win32
    // `FILE_RENAME_INFO` and `FILE_RENAME_INFO_EX`) and fits all UTF-16 units
    // plus NUL terminator starting at `header_offset`.
    unsafe {
        let info = base.cast::<FileRenameInfo>();
        (*info).root_directory = std::ptr::null_mut();
        (*info).file_name_length = name_bytes;
        std::ptr::copy_nonoverlapping(wide.as_ptr(), base.add(header_offset).cast::<u16>(), wide.len());
        *base.add(header_offset + wide.len() * 2).cast::<u16>() = 0;

        if replace_if_exists {
            // Match `std::fs::rename` by preferring `FileRenameInfoEx` with
            // POSIX semantics (so replacing an open destination that permits
            // delete sharing succeeds), falling back to classic `FileRenameInfo`
            // on filesystems/OS builds that do not support the extended class.
            for (info_class, flags) in [
                (FILE_RENAME_INFO_EX_CLASS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS),
                (FILE_RENAME_INFO_EX_CLASS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS),
            ] {
                (*info).replace_if_exists_or_flags = flags;
                if SetFileInformationByHandle(handle.as_raw_handle(), info_class, base.cast::<c_void>(), total_u32) != 0 {
                    return Ok(());
                }
                let err = io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)) {
                    return Err(err);
                }
            }
        }

        (*info).replace_if_exists_or_flags = u32::from(replace_if_exists);
        if SetFileInformationByHandle(handle.as_raw_handle(), FILE_RENAME_INFO_CLASS, base.cast::<c_void>(), total_u32) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Mark the exact file object pinned by `handle` for deletion on handle close
/// so concurrent directory swaps can never redirect deletion to another file.
/// Prefers `FileDispositionInfoEx` with `IGNORE_READONLY_ATTRIBUTE` (so
/// read-only backups are removed cleanly) and falls back to
/// `FileDispositionInfo` on filesystems that do not support the extended class.
#[cfg(windows)]
#[allow(unsafe_code)]
fn delete_by_handle(handle: &File) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
    const FILE_DISPOSITION_INFO_EX_CLASS: u32 = 21;
    const FILE_DISPOSITION_FLAG_DELETE: u32 = 0x0000_0001;
    const FILE_DISPOSITION_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;
    const FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE: u32 = 0x0000_0010;
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    #[repr(C)]
    struct FileDispositionInfoEx {
        flags: u32,
    }

    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }

    unsafe extern "system" {
        fn SetFileInformationByHandle(
            h_file: *mut c_void,
            file_information_class: u32,
            lp_file_information: *const c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    let raw = handle.as_raw_handle();
    for flags in [
        FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    ] {
        let info_ex = FileDispositionInfoEx { flags };
        // SAFETY: `handle` is open with `DELETE` access and `info_ex` matches Win32 `FILE_DISPOSITION_INFO_EX`.
        if unsafe {
            SetFileInformationByHandle(
                raw,
                FILE_DISPOSITION_INFO_EX_CLASS,
                (&raw const info_ex).cast::<c_void>(),
                std::mem::size_of::<FileDispositionInfoEx>() as u32,
            )
        } != 0
        {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)) {
            return Err(err);
        }
    }

    let info = FileDispositionInfo { delete_file: 1 };
    // SAFETY: `handle` is open with `DELETE` access and `info` matches Win32 `FILE_DISPOSITION_INFO`.
    if unsafe {
        SetFileInformationByHandle(
            raw,
            FILE_DISPOSITION_INFO_CLASS,
            (&raw const info).cast::<c_void>(),
            std::mem::size_of::<FileDispositionInfo>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open `path` itself, a link or other reparse point at it included, and hold
/// it: without delete sharing it cannot be renamed, removed or replaced while
/// the handle is open. `None` when it is a link or a junction.
#[cfg(windows)]
fn hold(path: &Path) -> io::Result<Option<(File, Metadata)>> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // Needed to open a folder.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // Read access, not attributes only: a handle without data access
    // reserves no sharing, so it would not keep the path from changing.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    // A symbolic link or junction (a name-surrogate reparse point) redirects
    // the path; other reparse points, such as a cloud provider's, do not.
    Ok((!meta.file_type().is_symlink()).then_some((file, meta)))
}

#[cfg(not(any(unix, windows)))]
impl Dir {
    pub(crate) fn open(path: &Path) -> io::Result<Option<Dir>> {
        if !path.is_absolute() {
            return Err(not_absolute());
        }
        Ok(std::fs::metadata(path)?.is_dir().then(|| Dir { path: path.to_path_buf() }))
    }

    pub(crate) fn id(&self) -> io::Result<FileId> {
        let folder = File::open(&self.path)?;
        file_id(&folder, &folder.metadata()?)
    }

    pub(crate) fn open_regular(&self, name: &OsStr) -> io::Result<Option<(File, Metadata)>> {
        let file = File::open(self.path.join(name))?;
        let meta = file.metadata()?;
        Ok(meta.is_file().then_some((file, meta)))
    }

    pub(crate) fn create_new(&self, name: &OsStr, owner_only: bool) -> io::Result<File> {
        let _ = owner_only;
        std::fs::OpenOptions::new().write(true).create_new(true).open(self.path.join(name))
    }

    pub(crate) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        std::fs::rename(self.path.join(from), self.path.join(to))
    }

    pub(crate) fn publish_no_clobber(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        std::fs::hard_link(self.path.join(from), self.path.join(to))?;
        let _ = self.remove_file(from);
        Ok(())
    }

    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        std::fs::remove_file(self.path.join(name))
    }

    pub(crate) fn stage_new(&self, owner_only: bool) -> io::Result<(File, StagedFile)> {
        let tmp = OsString::from(format!(".anvil-{}.partial", uuid::Uuid::new_v4().simple()));
        let file = self.create_new(&tmp, owner_only)?;
        Ok((file, StagedFile::Direct(tmp)))
    }

    pub(crate) fn publish_staged_no_clobber(&self, staged: &StagedFile, to: &OsStr) -> io::Result<()> {
        match staged {
            StagedFile::Direct(from) => self.publish_no_clobber(from, to),
        }
    }

    pub(crate) fn rename_staged(&self, staged: &StagedFile, to: &OsStr) -> io::Result<()> {
        match staged {
            StagedFile::Direct(from) => self.rename(from, to),
        }
    }

    pub(crate) fn finalize_metadata(&self, _meta: PendingMetadata) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn cleanup_staged(&self, staged: &StagedFile) {
        match staged {
            StagedFile::Direct(name) => {
                let _ = self.remove_file(name);
            }
        }
    }

    pub(crate) fn lock_exclusive(&self) -> io::Result<(File, FileId)> {
        let file =
            std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(false).open(self.path.join(EXPORT_LOCK_NAME))?;
        let meta = file.metadata()?;
        let id = file_id(&file, &meta)?;
        file.lock()?;
        Ok((file, id))
    }

    pub(crate) fn has_file_identity(&self) -> bool {
        false
    }

    pub(crate) fn entry_identity(&self, name: &OsStr) -> io::Result<Option<(bool, Option<FileId>)>> {
        match std::fs::symlink_metadata(self.path.join(name)) {
            Ok(meta) => Ok(Some((meta.file_type().is_symlink(), None))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn entry_aliases_export_lock(&self, _name: &OsStr) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn supports_reliable_identity(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn staged_keepalive(&self, _staged: &StagedFile, file: File) -> io::Result<File> {
        Ok(file)
    }

    pub(crate) fn verify_live_entry(&self, _name: &OsStr, _live_handle: &File) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn backup_existing_regular(&self, name: &OsStr) -> io::Result<Option<ExistingBackup>> {
        let path = self.path.join(name);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination is a symbolic link; refusing to back up or replace a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "destination is not a regular file"));
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cannot safely replace an existing dataset file on a platform without reliable file identity",
        ))
    }

    pub(crate) fn abort_backup(&self, backup: ExistingBackup, target: &OsStr) -> std::result::Result<(), (OsString, io::Error)> {
        if let Err(err) = self.publish_no_clobber(&backup.name, target) {
            return Err((backup.name, err));
        }
        Ok(())
    }

    pub(crate) fn rollback_owned(&self, _target: &OsStr, _live_handle: File, backup: Option<ExistingBackup>) -> RollbackOutcome {
        // Fallback platforms lack reliable inode identities; preserve any backup.
        RollbackOutcome::Skipped { backup_name: backup.map(ExistingBackup::into_name), quarantine_left: None }
    }

    pub(crate) fn discard_backup(&self, backup: ExistingBackup) -> std::result::Result<(), (OsString, io::Error)> {
        if let Err(err) = self.remove_file(&backup.name) {
            return Err((backup.name, err));
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{Dir, open_regular};
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_folder_on_the_path_that_is_a_link_is_not_followed() {
        let root = tempfile::tempdir().unwrap();
        // The temporary folder itself may sit below a link (macOS /var).
        let root = std::fs::canonicalize(root.path()).unwrap();
        let chosen = root.join("chosen");
        std::fs::create_dir_all(chosen.join("inner")).unwrap();
        let rows = chosen.join("inner/rows.csv");
        std::fs::write(&rows, "id\n1\n").unwrap();
        assert!(Dir::open(&chosen.join("inner")).unwrap().is_some());
        assert!(open_regular(&rows).unwrap().is_some());

        // The chosen folder swapped for a link to another one with the same
        // layout.
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("inner")).unwrap();
        std::fs::write(elsewhere.join("inner/rows.csv"), "secret\n").unwrap();
        std::fs::rename(&chosen, root.join("moved")).unwrap();
        symlink(&elsewhere, &chosen).unwrap();
        assert!(Dir::open(&chosen.join("inner")).unwrap().is_none());
        assert!(Dir::open(&chosen).unwrap().is_none());
        assert!(open_regular(&rows).unwrap().is_none());
        // The real folder still opens.
        assert!(Dir::open(&elsewhere.join("inner")).unwrap().is_some());
        assert!(open_regular(&elsewhere.join("inner/rows.csv")).unwrap().is_some());
    }

    #[test]
    fn an_opened_folder_is_used_even_if_its_path_is_swapped_for_a_link_later() {
        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let chosen = root.join("chosen");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&chosen).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let dir = Dir::open(&chosen).unwrap().unwrap();
        std::fs::rename(&chosen, root.join("moved")).unwrap();
        symlink(&elsewhere, &chosen).unwrap();
        let mut file = dir.create_new(OsStr::new("out.partial"), false).unwrap();
        std::io::Write::write_all(&mut file, b"report").unwrap();
        drop(file);
        dir.rename(OsStr::new("out.partial"), OsStr::new("out.json")).unwrap();
        // Written in the folder opened, never through the link.
        assert_eq!(std::fs::read(root.join("moved/out.json")).unwrap(), b"report");
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
    }

    #[test]
    fn a_link_in_place_of_the_file_is_not_followed_or_created_through() {
        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let target = root.join("target.txt");
        std::fs::write(&target, "secret").unwrap();
        symlink(&target, root.join("link.txt")).unwrap();
        let dir = Dir::open(&root).unwrap().unwrap();
        assert!(open_regular(&root.join("link.txt")).unwrap().is_none());
        assert!(dir.create_new(OsStr::new("link.txt"), false).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"secret");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_default_acl_derives_posix_access_acl_and_mode() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2u32.to_le_bytes()); // POSIX_ACL_XATTR_VERSION
        for (tag, perm, id) in [
            (0x01u16, 7u16, u32::MAX), // ACL_USER_OBJ rwx -> rw (6)
            (0x02u16, 7u16, 1001u32),  // ACL_USER rwx (kept; masked by ACL_MASK)
            (0x04u16, 5u16, u32::MAX), // ACL_GROUP_OBJ r-x (kept; masked by ACL_MASK)
            (0x10u16, 7u16, u32::MAX), // ACL_MASK rwx -> rw (6)
            (0x20u16, 5u16, u32::MAX), // ACL_OTHER r-x -> r-- (4)
        ] {
            raw.extend_from_slice(&tag.to_le_bytes());
            raw.extend_from_slice(&perm.to_le_bytes());
            raw.extend_from_slice(&id.to_le_bytes());
        }
        let (derived, mode) = super::derive_linux_access_acl_from_default(&raw, 0o666).unwrap();
        assert_eq!(mode, 0o664);
        assert_eq!(derived.len(), raw.len());
        // Verify ACL_USER_OBJ=6, ACL_USER=7, ACL_GROUP_OBJ=5, ACL_MASK=6, ACL_OTHER=4.
        let perms: Vec<u16> = derived[4..].as_chunks::<8>().0.iter().map(|c| u16::from_le_bytes([c[2], c[3]])).collect();
        assert_eq!(perms, vec![6, 7, 5, 6, 4]);
    }
}

#[cfg(all(test, windows))]
pub(crate) mod windows_tests {
    use super::{Dir, open_regular};
    use std::path::Path;

    /// Make `link` a junction to the folder `target` (unlike a symbolic link,
    /// one needs neither administrator rights nor developer mode).
    pub(crate) fn junction(link: &Path, target: &Path) {
        let out = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(out.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn a_junction_on_the_path_is_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("inner")).unwrap();
        std::fs::write(elsewhere.join("inner").join("rows.csv"), "secret\n").unwrap();
        junction(&temp.path().join("chosen"), &temp.path().join("elsewhere"));
        // Not canonicalized: that would resolve the junction.
        let chosen = root.join("chosen");
        assert!(Dir::open(&chosen).unwrap().is_none());
        assert!(Dir::open(&chosen.join("inner")).unwrap().is_none());
        assert!(open_regular(&chosen.join("inner").join("rows.csv")).unwrap().is_none());
        // The real folder still opens.
        assert!(Dir::open(&elsewhere.join("inner")).unwrap().is_some());
        assert!(open_regular(&elsewhere.join("inner").join("rows.csv")).unwrap().is_some());
    }

    #[test]
    fn a_held_folder_cannot_be_moved_aside_until_it_is_released() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let parent = root.join("parent");
        let chosen = parent.join("chosen");
        std::fs::create_dir_all(&chosen).unwrap();
        let dir = Dir::open(&chosen).unwrap().unwrap();
        // Neither the folder nor one above it can be renamed to make room for
        // a junction in its place.
        assert!(std::fs::rename(&chosen, parent.join("moved")).is_err());
        assert!(std::fs::rename(&parent, root.join("moved")).is_err());
        assert!(std::fs::metadata(&chosen).unwrap().is_dir());
        drop(dir);
        std::fs::rename(&parent, root.join("moved")).unwrap();
    }
}
