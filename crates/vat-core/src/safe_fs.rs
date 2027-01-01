//! Zero-trust host filesystem boundary helpers.
//!
//! Every host-side read or write touching guest-writable directories (`workspace`,
//! `home`, `snapshots`, `transcripts`) MUST go through these helpers:
//! - Opens use `O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file verification so
//!   symlinks, FIFOs, sockets, and device nodes can never redirect host I/O or
//!   stall the runtime.
//! - Writes verify no symlink exists along ancestor components under the guest
//!   root and atomically replace via a `create_new` temporary file with explicit
//!   permissions (e.g. `0600`) + `rename`.
//! - Directory walks and recursive copies enforce strict depth, file-count, and
//!   total-byte caps and never copy symlinks or special files.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_SNAPSHOT_DEPTH: usize = 32;
pub const MAX_SNAPSHOT_FILES: usize = 10_000;
pub const MAX_SNAPSHOT_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_SESSION_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TRANSCRIPT_POLL_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TRANSCRIPT_LINE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_WALK_DEPTH: usize = 32;
pub const MAX_WALK_ENTRIES: usize = 10_000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy)]
pub struct CopyLimits {
    pub max_depth: usize,
    pub max_files: usize,
    pub max_bytes: u64,
}

impl Default for CopyLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_SNAPSHOT_DEPTH,
            max_files: MAX_SNAPSHOT_FILES,
            max_bytes: MAX_SNAPSHOT_BYTES,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CopyStats {
    pub files_copied: usize,
    pub bytes_copied: u64,
    pub skipped_special: usize,
}

/// Ensures `path` stays lexically inside `root` (no `..` escape) and that no
/// existing component beneath `root` (including ancestors of `path`) is a symlink.
/// When `check_leaf` is true, also rejects a symlink at `path` itself.
#[syntropy::guardrail(reason = "symlink and path traversal confinement invariant")]
pub fn ensure_confined_no_symlinks(root: &Path, path: &Path, check_leaf: bool) -> io::Result<()> {
    let rel = path.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "path {} escapes confined root {}",
                path.display(),
                root.display()
            ),
        )
    })?;

    if let Ok(meta) = std::fs::symlink_metadata(root)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("confined root {} is a symlink", root.display()),
        ));
    }

    let comps: Vec<Component<'_>> = rel.components().collect();
    let mut cur = root.to_path_buf();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Normal(part) => cur.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("illegal path component in {}", path.display()),
                ));
            }
        }
        let is_leaf = idx + 1 == comps.len();
        if is_leaf && !check_leaf {
            break;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to traverse symlink {}", cur.display()),
                    ));
                }
                if !is_leaf && !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("non-directory ancestor {}", cur.display()),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Safely creates directory `dir` under `root`, checking every component for
/// symlinks before creating missing directories.
pub fn create_dir_all_confined(root: &Path, dir: &Path) -> io::Result<()> {
    ensure_confined_no_symlinks(root, dir, true)?;
    let rel = dir.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory escapes confined root",
        )
    })?;
    let mut cur = root.to_path_buf();
    if !cur.exists() {
        std::fs::create_dir_all(&cur)?;
    }
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            continue;
        };
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("unsafe directory component {}", cur.display()),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Opens an existing regular file without following symlinks and without
/// blocking on FIFOs / device nodes (`O_NOFOLLOW | O_NONBLOCK` + `fstat`).
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    Ok(file)
}

/// Opens an existing regular file under `root` with full ancestor symlink check.
pub fn open_regular_nofollow_under(root: &Path, path: &Path) -> io::Result<File> {
    ensure_confined_no_symlinks(root, path, true)?;
    open_regular_nofollow(path)
}

/// Reads a regular file safely into a UTF-8 string up to `max_bytes`.
pub fn read_to_string_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
    let file = open_regular_nofollow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds max allowed size ({} > {max_bytes})",
                path.display(),
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} grew past max allowed size {max_bytes}",
                path.display()
            ),
        ));
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Reads a regular file under `root` safely up to `max_bytes`.
pub fn read_to_string_bounded_under(
    root: &Path,
    path: &Path,
    max_bytes: usize,
) -> io::Result<String> {
    ensure_confined_no_symlinks(root, path, true)?;
    read_to_string_bounded(path, max_bytes)
}

/// Atomically writes `content` to `path` with explicit Unix mode (e.g. `0o600`)
/// from file creation via `create_new` temporary file + `rename`.
/// Never follows a leaf symlink (POSIX `rename` atomically replaces it) and,
/// when `confined_root` is provided, rejects any symlink ancestor under it.
pub fn atomic_write_file(
    confined_root: Option<&Path>,
    path: &Path,
    content: &[u8],
    mode: u32,
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {} has no parent directory", path.display()),
        )
    })?;

    if let Some(root) = confined_root {
        ensure_confined_no_symlinks(root, path, false)?;
        create_dir_all_confined(root, parent)?;
    } else {
        std::fs::create_dir_all(parent)?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_dir()
    {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            format!("cannot overwrite directory {}", path.display()),
        ));
    }

    let tmp_path = unique_temp_path(parent, path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }

    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content)?;
        f.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Copies a single regular file safely without following symlinks or blocking on
/// FIFOs, enforcing `max_bytes`.
pub fn copy_file_nofollow(src: &Path, dst: &Path, max_bytes: u64) -> io::Result<u64> {
    let src_file = open_regular_nofollow(src)?;
    let meta = src_file.metadata()?;
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds copy limit ({} > {max_bytes})",
                src.display(),
                meta.len()
            ),
        ));
    }
    let parent = dst.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path has no parent",
        )
    })?;
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, dst);
    let mut dst_opts = OpenOptions::new();
    dst_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let src_mode = meta.permissions().mode() & 0o777;
        dst_opts.mode(if src_mode == 0 { 0o644 } else { src_mode });
    }

    let copy_res = (|| -> io::Result<u64> {
        let mut dst_file = dst_opts.open(&tmp_path)?;
        let mut limited = src_file.take(max_bytes.saturating_add(1));
        let copied = io::copy(&mut limited, &mut dst_file)?;
        if copied > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("file {} grew past copy limit {max_bytes}", src.display()),
            ));
        }
        dst_file.flush()?;
        Ok(copied)
    })();

    match copy_res {
        Ok(copied) => {
            if let Err(err) = std::fs::rename(&tmp_path, dst) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
            Ok(copied)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Recursively copies only regular files and directories from `src` to `dst`,
/// skipping all symlinks, FIFOs, sockets, and device nodes, and enforcing depth,
/// file-count, and total-byte caps.
pub fn copy_dir_safe(src: &Path, dst: &Path, limits: &CopyLimits) -> io::Result<CopyStats> {
    let src_meta = std::fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("copy source {} is not a real directory", src.display()),
        ));
    }
    let mut stats = CopyStats::default();
    copy_dir_inner(src, dst, 0, limits, &mut stats)?;
    Ok(stats)
}

fn copy_dir_inner(
    src: &Path,
    dst: &Path,
    depth: usize,
    limits: &CopyLimits,
    stats: &mut CopyStats,
) -> io::Result<()> {
    if depth > limits.max_depth {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "snapshot directory depth exceeds limit {} at {}",
                limits.max_depth,
                src.display()
            ),
        ));
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_inner(&src_path, &dst_path, depth + 1, limits, stats)?;
        } else if ft.is_file() {
            stats.files_copied += 1;
            if stats.files_copied > limits.max_files {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("snapshot file count exceeds limit {}", limits.max_files),
                ));
            }
            let remaining = limits.max_bytes.saturating_sub(stats.bytes_copied);
            let copied = copy_file_nofollow(&src_path, &dst_path, remaining)?;
            stats.bytes_copied = stats.bytes_copied.saturating_add(copied);
        } else {
            // Skip symlinks, FIFOs, Unix sockets, block/char devices.
            stats.skipped_special += 1;
        }
    }
    Ok(())
}

pub fn set_mode_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn set_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn unique_temp_path(parent: &Path, target: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    parent.join(format!(".vat-tmp-{stem}-{pid}-{seq}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vat-safe-fs-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_rejects_symlink_and_fifo() {
        let dir = temp_dir("nofollow");
        let real = dir.join("real.txt");
        std::fs::write(&real, "secret").unwrap();

        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = open_regular_nofollow(&link).unwrap_err();
        assert!(
            err.kind() == io::ErrorKind::PermissionDenied
                || err.raw_os_error() == Some(libc::ELOOP),
            "unexpected symlink error: {err:?}"
        );

        let fifo = dir.join("pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        let err = open_regular_nofollow(&fifo).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_never_follows_leaf_symlink_and_blocks_dir_symlink() {
        let dir = temp_dir("atomic");
        let host_secret = dir.join("host_secret.txt");
        std::fs::write(&host_secret, "ORIGINAL").unwrap();

        let guest_home = dir.join("guest_home");
        std::fs::create_dir_all(guest_home.join(".claude")).unwrap();

        // Leaf symlink attack: must replace symlink atomically without modifying host_secret.
        let cred = guest_home.join(".claude").join(".credentials.json");
        std::os::unix::fs::symlink(&host_secret, &cred).unwrap();
        atomic_write_file(Some(&guest_home), &cred, b"GUEST_TOKEN", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&host_secret).unwrap(), "ORIGINAL");
        assert!(
            !std::fs::symlink_metadata(&cred)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&cred).unwrap(), "GUEST_TOKEN");

        // Parent directory symlink attack: must fail closed.
        let evil_dir = guest_home.join(".codex");
        let host_dir = dir.join("host_dir");
        std::fs::create_dir_all(&host_dir).unwrap();
        std::os::unix::fs::symlink(&host_dir, &evil_dir).unwrap();
        let err = atomic_write_file(
            Some(&guest_home),
            &evil_dir.join("auth.json"),
            b"PWN",
            0o600,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!host_dir.join("auth.json").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_safe_skips_symlinks_and_enforces_caps() {
        let dir = temp_dir("copydir");
        let src = dir.join("src");
        let dst = dir.join("dst");
        let host_secret = dir.join("host_secret");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(&host_secret, "TOP_SECRET").unwrap();
        std::fs::write(src.join("ok.txt"), "hello").unwrap();
        std::os::unix::fs::symlink(&host_secret, src.join("escape.txt")).unwrap();

        let stats = copy_dir_safe(&src, &dst, &CopyLimits::default()).unwrap();
        assert_eq!(stats.files_copied, 1);
        assert_eq!(stats.skipped_special, 1);
        assert!(dst.join("ok.txt").exists());
        assert!(dst.join("escape.txt").symlink_metadata().is_err());

        // Byte cap enforcement.
        let dst2 = dir.join("dst2");
        let tiny = CopyLimits {
            max_depth: 4,
            max_files: 10,
            max_bytes: 3,
        };
        assert!(copy_dir_safe(&src, &dst2, &tiny).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
