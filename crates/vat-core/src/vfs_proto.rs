//! Pure-Rust Linux `/dev/fuse` kernel ABI 7.x wire codec (zero `libfuse` C dependency).

pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 31;
pub const FUSE_ROOT_ID: u64 = 1;

// FUSE open flags returned in `fuse_open_out.open_flags`.
pub const FOPEN_DIRECT_IO: u32 = 1 << 0;

// FUSE init capability flags.
pub const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
pub const FUSE_BIG_WRITES: u32 = 1 << 5;

// FUSE setattr valid bitmask.
pub const FATTR_SIZE: u32 = 1 << 3;

// Linux open flag for truncation (consistent across x86_64 and aarch64).
pub const LINUX_O_TRUNC: u32 = 0o1000;

// POSIX file type mode bits and dirent `d_type` values.
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const DT_DIR: u32 = 4;
pub const DT_REG: u32 = 8;

// Linux FUSE opcodes (`include/uapi/linux/fuse.h`).
pub const OP_LOOKUP: u32 = 1;
pub const OP_FORGET: u32 = 2;
pub const OP_GETATTR: u32 = 3;
pub const OP_SETATTR: u32 = 4;
pub const OP_MKDIR: u32 = 9;
pub const OP_UNLINK: u32 = 10;
pub const OP_RMDIR: u32 = 11;
pub const OP_RENAME: u32 = 12;
pub const OP_OPEN: u32 = 14;
pub const OP_READ: u32 = 15;
pub const OP_WRITE: u32 = 16;
pub const OP_STATFS: u32 = 17;
pub const OP_RELEASE: u32 = 18;
pub const OP_FSYNC: u32 = 20;
pub const OP_SETXATTR: u32 = 21;
pub const OP_GETXATTR: u32 = 22;
pub const OP_LISTXATTR: u32 = 23;
pub const OP_REMOVEXATTR: u32 = 24;
pub const OP_FLUSH: u32 = 25;
pub const OP_INIT: u32 = 26;
pub const OP_OPENDIR: u32 = 27;
pub const OP_READDIR: u32 = 28;
pub const OP_RELEASEDIR: u32 = 29;
pub const OP_FSYNCDIR: u32 = 30;
pub const OP_ACCESS: u32 = 34;
pub const OP_CREATE: u32 = 35;
pub const OP_INTERRUPT: u32 = 36;
pub const OP_DESTROY: u32 = 38;
pub const OP_BATCH_FORGET: u32 = 42;
pub const OP_RENAME2: u32 = 45;
pub const OP_LSEEK: u32 = 46;

// Linux errno numbers (identical across x86_64 and aarch64).
pub const ERR_ENOENT: i32 = 2;
pub const ERR_EIO: i32 = 5;
pub const ERR_EACCES: i32 = 13;
pub const ERR_EEXIST: i32 = 17;
pub const ERR_ENOTDIR: i32 = 20;
pub const ERR_EISDIR: i32 = 21;
pub const ERR_EINVAL: i32 = 22;
pub const ERR_EFBIG: i32 = 27;
pub const ERR_ENOSYS: i32 = 38;
pub const ERR_ENOTEMPTY: i32 = 39;

pub const IN_HEADER_LEN: usize = 40;
pub const OUT_HEADER_LEN: usize = 16;
pub const FUSE_ATTR_LEN: usize = 88;
pub const FUSE_ENTRY_OUT_LEN: usize = 128;
pub const FUSE_ATTR_OUT_LEN: usize = 104;
pub const FUSE_OPEN_OUT_LEN: usize = 16;
pub const FUSE_WRITE_OUT_LEN: usize = 8;
pub const FUSE_STATFS_OUT_LEN: usize = 80;
pub const FUSE_INIT_OUT_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

impl FuseInHeader {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < IN_HEADER_LEN {
            return None;
        }
        Some(Self {
            len: read_u32(buf, 0)?,
            opcode: read_u32(buf, 4)?,
            unique: read_u64(buf, 8)?,
            nodeid: read_u64(buf, 16)?,
            uid: read_u32(buf, 24)?,
            gid: read_u32(buf, 28)?,
            pid: read_u32(buf, 32)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInitIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
}

impl FuseInitIn {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 16 {
            return None;
        }
        Some(Self {
            major: read_u32(body, 0)?,
            minor: read_u32(body, 4)?,
            max_readahead: read_u32(body, 8)?,
            flags: read_u32(body, 12)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseSetattrIn {
    pub valid: u32,
    pub fh: u64,
    pub size: u64,
    pub mode: u32,
}

impl FuseSetattrIn {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 72 {
            return None;
        }
        Some(Self {
            valid: read_u32(body, 0)?,
            fh: read_u64(body, 8)?,
            size: read_u64(body, 16)?,
            mode: read_u32(body, 68)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseOpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

impl FuseOpenIn {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 8 {
            return None;
        }
        Some(Self {
            flags: read_u32(body, 0)?,
            open_flags: read_u32(body, 4)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseCreateIn {
    pub flags: u32,
    pub mode: u32,
    pub name: String,
}

impl FuseCreateIn {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 16 {
            return None;
        }
        let name = parse_cstr(&body[16..])?;
        Some(Self {
            flags: read_u32(body, 0)?,
            mode: read_u32(body, 4)?,
            name,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
}

impl FuseReadIn {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 20 {
            return None;
        }
        Some(Self {
            fh: read_u64(body, 0)?,
            offset: read_u64(body, 8)?,
            size: read_u32(body, 16)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseWriteIn<'a> {
    pub fh: u64,
    pub offset: u64,
    pub data: &'a [u8],
}

impl<'a> FuseWriteIn<'a> {
    pub fn parse(body: &'a [u8]) -> Option<Self> {
        if body.len() < 40 {
            return None;
        }
        let fh = read_u64(body, 0)?;
        let offset = read_u64(body, 8)?;
        let size = read_u32(body, 16)? as usize;
        let payload = body.get(40..)?;
        let actual = payload.len().min(size);
        Some(Self {
            fh,
            offset,
            data: &payload[..actual],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseMkdirIn {
    pub mode: u32,
    pub name: String,
}

impl FuseMkdirIn {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 8 {
            return None;
        }
        let name = parse_cstr(&body[8..])?;
        Some(Self {
            mode: read_u32(body, 0)?,
            name,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseRenameIn {
    pub newdir: u64,
    pub old_name: String,
    pub new_name: String,
}

impl FuseRenameIn {
    pub fn parse(body: &[u8], is_rename2: bool) -> Option<Self> {
        let header_len = if is_rename2 { 16 } else { 8 };
        if body.len() < header_len {
            return None;
        }
        let newdir = read_u64(body, 0)?;
        let (old_name, new_name) = parse_two_cstrs(&body[header_len..])?;
        Some(Self {
            newdir,
            old_name,
            new_name,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseAttr {
    pub ino: u64,
    pub size: u64,
    pub is_dir: bool,
    pub mode: u32,
    pub nlink: u32,
    pub mtime_sec: u64,
}

impl FuseAttr {
    pub fn dir(ino: u64, mtime_sec: u64) -> Self {
        Self {
            ino,
            size: 4096,
            is_dir: true,
            mode: S_IFDIR | 0o755,
            nlink: 2,
            mtime_sec,
        }
    }

    pub fn file(ino: u64, size: u64, mtime_sec: u64) -> Self {
        Self {
            ino,
            size,
            is_dir: false,
            mode: S_IFREG | 0o644,
            nlink: 1,
            mtime_sec,
        }
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        let blocks = self.size.div_ceil(512);
        push_u64(out, self.ino);
        push_u64(out, self.size);
        push_u64(out, blocks);
        push_u64(out, self.mtime_sec); // atime
        push_u64(out, self.mtime_sec); // mtime
        push_u64(out, self.mtime_sec); // ctime
        push_u32(out, 0); // atimensec
        push_u32(out, 0); // mtimensec
        push_u32(out, 0); // ctimensec
        push_u32(out, self.mode);
        push_u32(out, self.nlink);
        push_u32(out, 1000); // uid (standard `user`)
        push_u32(out, 1000); // gid
        push_u32(out, 0); // rdev
        push_u32(out, 4096); // blksize
        push_u32(out, 0); // flags
    }
}

pub fn parse_cstr(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

pub fn parse_two_cstrs(bytes: &[u8]) -> Option<(String, String)> {
    let first_end = bytes.iter().position(|&b| b == 0)?;
    if first_end == 0 {
        return None;
    }
    let first = String::from_utf8_lossy(&bytes[..first_end]).into_owned();
    let rest = bytes.get(first_end + 1..)?;
    let second = parse_cstr(rest)?;
    Some((first, second))
}

pub fn encode_response(unique: u64, error: i32, payload: &[u8]) -> Vec<u8> {
    let total_len = (OUT_HEADER_LEN + payload.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    push_u32(&mut out, total_len);
    push_i32(&mut out, error);
    push_u64(&mut out, unique);
    out.extend_from_slice(payload);
    out
}

pub fn encode_error(unique: u64, errno: i32) -> Vec<u8> {
    let neg = if errno > 0 { -errno } else { errno };
    encode_response(unique, neg, &[])
}

pub fn encode_empty_ok(unique: u64) -> Vec<u8> {
    encode_response(unique, 0, &[])
}

pub fn encode_init_out(unique: u64, req: FuseInitIn) -> Vec<u8> {
    let minor = req.minor.min(FUSE_KERNEL_MINOR_VERSION);
    let wanted_flags = FUSE_BIG_WRITES | FUSE_ATOMIC_O_TRUNC;
    let flags = req.flags & wanted_flags;
    let mut body = Vec::with_capacity(FUSE_INIT_OUT_LEN);
    push_u32(&mut body, FUSE_KERNEL_VERSION);
    push_u32(&mut body, minor);
    push_u32(&mut body, req.max_readahead.min(131_072));
    push_u32(&mut body, flags);
    push_u16(&mut body, 16); // max_background
    push_u16(&mut body, 12); // congestion_threshold
    push_u32(&mut body, 131_072); // max_write (128 KiB)
    push_u32(&mut body, 1); // time_gran
    push_u16(&mut body, 32); // max_pages
    push_u16(&mut body, 0); // map_alignment
    push_u32(&mut body, 0); // flags2
    push_u32(&mut body, 0); // max_stack_depth
    for _ in 0..6 {
        push_u32(&mut body, 0); // unused[6]
    }
    encode_response(unique, 0, &body)
}

pub fn encode_entry_out(
    unique: u64,
    attr: FuseAttr,
    entry_valid_sec: u64,
    attr_valid_sec: u64,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(FUSE_ENTRY_OUT_LEN);
    write_entry_out(&mut body, attr, entry_valid_sec, attr_valid_sec);
    encode_response(unique, 0, &body)
}

pub fn encode_create_out(
    unique: u64,
    attr: FuseAttr,
    fh: u64,
    open_flags: u32,
    entry_valid_sec: u64,
    attr_valid_sec: u64,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(FUSE_ENTRY_OUT_LEN + FUSE_OPEN_OUT_LEN);
    write_entry_out(&mut body, attr, entry_valid_sec, attr_valid_sec);
    write_open_out(&mut body, fh, open_flags);
    encode_response(unique, 0, &body)
}

pub fn encode_attr_out(unique: u64, attr: FuseAttr, attr_valid_sec: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(FUSE_ATTR_OUT_LEN);
    push_u64(&mut body, attr_valid_sec);
    push_u32(&mut body, 0); // attr_valid_nsec
    push_u32(&mut body, 0); // dummy
    attr.write_to(&mut body);
    encode_response(unique, 0, &body)
}

pub fn encode_open_out(unique: u64, fh: u64, open_flags: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(FUSE_OPEN_OUT_LEN);
    write_open_out(&mut body, fh, open_flags);
    encode_response(unique, 0, &body)
}

pub fn encode_write_out(unique: u64, written: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(FUSE_WRITE_OUT_LEN);
    push_u32(&mut body, written);
    push_u32(&mut body, 0);
    encode_response(unique, 0, &body)
}

pub fn encode_statfs_out(unique: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(FUSE_STATFS_OUT_LEN);
    push_u64(&mut body, 1_048_576); // blocks
    push_u64(&mut body, 524_288); // bfree
    push_u64(&mut body, 524_288); // bavail
    push_u64(&mut body, 1_000_000); // files
    push_u64(&mut body, 999_000); // ffree
    push_u32(&mut body, 4096); // bsize
    push_u32(&mut body, 255); // namelen
    push_u32(&mut body, 4096); // frsize
    push_u32(&mut body, 0); // padding
    for _ in 0..6 {
        push_u32(&mut body, 0); // spare[6]
    }
    encode_response(unique, 0, &body)
}

/// Appends one 8-byte-aligned `fuse_dirent` record to `buf` if it fits within `max_len`.
pub fn append_dirent(
    buf: &mut Vec<u8>,
    max_len: usize,
    ino: u64,
    next_off: u64,
    file_type: u32,
    name: &str,
) -> bool {
    let name_bytes = name.as_bytes();
    let rec_len = (24 + name_bytes.len() + 7) & !7;
    if buf.len() + rec_len > max_len {
        return false;
    }
    push_u64(buf, ino);
    push_u64(buf, next_off);
    push_u32(buf, name_bytes.len() as u32);
    push_u32(buf, file_type);
    buf.extend_from_slice(name_bytes);
    let pad = rec_len - (24 + name_bytes.len());
    buf.resize(buf.len() + pad, 0);
    true
}

fn write_entry_out(out: &mut Vec<u8>, attr: FuseAttr, entry_valid: u64, attr_valid: u64) {
    push_u64(out, attr.ino);
    push_u64(out, 1); // generation
    push_u64(out, entry_valid);
    push_u64(out, attr_valid);
    push_u32(out, 0); // entry_valid_nsec
    push_u32(out, 0); // attr_valid_nsec
    attr.write_to(out);
}

fn write_open_out(out: &mut Vec<u8>, fh: u64, open_flags: u32) {
    push_u64(out, fh);
    push_u32(out, open_flags);
    push_i32(out, 0); // backing_id
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(buf.get(off..off + 8)?.try_into().ok()?))
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_ne_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_ne_bytes());
}

fn push_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_ne_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_ne_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_exact_linux_kernel_fuse_struct_sizes() {
        let attr = FuseAttr::file(42, 128, 1_700_000_000);
        let mut raw_attr = Vec::new();
        attr.write_to(&mut raw_attr);
        assert_eq!(raw_attr.len(), FUSE_ATTR_LEN);

        let entry = encode_entry_out(7, attr, 1, 1);
        assert_eq!(entry.len(), OUT_HEADER_LEN + FUSE_ENTRY_OUT_LEN);

        let attr_out = encode_attr_out(8, attr, 1);
        assert_eq!(attr_out.len(), OUT_HEADER_LEN + FUSE_ATTR_OUT_LEN);

        let open_out = encode_open_out(9, 100, FOPEN_DIRECT_IO);
        assert_eq!(open_out.len(), OUT_HEADER_LEN + FUSE_OPEN_OUT_LEN);

        let create_out = encode_create_out(10, attr, 101, FOPEN_DIRECT_IO, 1, 1);
        assert_eq!(
            create_out.len(),
            OUT_HEADER_LEN + FUSE_ENTRY_OUT_LEN + FUSE_OPEN_OUT_LEN
        );

        let write_out = encode_write_out(11, 512);
        assert_eq!(write_out.len(), OUT_HEADER_LEN + FUSE_WRITE_OUT_LEN);

        let statfs_out = encode_statfs_out(12);
        assert_eq!(statfs_out.len(), OUT_HEADER_LEN + FUSE_STATFS_OUT_LEN);

        let init_out = encode_init_out(
            13,
            FuseInitIn {
                major: 7,
                minor: 41,
                max_readahead: 262_144,
                flags: FUSE_BIG_WRITES | FUSE_ATOMIC_O_TRUNC,
            },
        );
        assert_eq!(init_out.len(), OUT_HEADER_LEN + FUSE_INIT_OUT_LEN);
        assert_eq!(read_u32(&init_out, OUT_HEADER_LEN), Some(7));
        assert_eq!(read_u32(&init_out, OUT_HEADER_LEN + 4), Some(31));
    }

    #[test]
    fn aligns_dirents_to_8_bytes_and_parses_rename_names() {
        let mut buf = Vec::new();
        assert!(append_dirent(&mut buf, 128, 1, 1, DT_DIR, "."));
        assert_eq!(buf.len(), 32); // 24 + 1 -> padded to 32
        assert!(append_dirent(&mut buf, 128, 2, 2, DT_REG, "hello.txt"));
        assert_eq!(buf.len(), 32 + 40); // 24 + 9 -> padded to 40
        assert!(!append_dirent(&mut buf, 80, 3, 3, DT_REG, "too-long.txt"));

        let (a, b) = parse_two_cstrs(b"old.rs\0new.rs\0").unwrap();
        assert_eq!(a, "old.rs");
        assert_eq!(b, "new.rs");
    }
}
