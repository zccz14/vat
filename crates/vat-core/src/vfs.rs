//! OS-level transparent virtual filesystem (`/dev/fuse`) for Linux KVM guests.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{Value, json};

use crate::oracle::{ToolCallRequest, ToolCallResult};
use crate::vfs_proto::*;

const MAX_VFS_FILE_BYTES: u64 = 32 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_VFS_CONCURRENT_WORKERS: usize = 32;

const INO_STUB_CODEX: u64 = 2;
const INO_STUB_CLAUDE: u64 = 3;
const INO_STUB_CLAUDE_JSON: u64 = 4;
const INO_STUB_GEMINI: u64 = 5;
const FIRST_DYNAMIC_INO: u64 = 10;

pub trait VfsOracleClient: Send + Sync {
    fn call(&self, req: ToolCallRequest) -> Result<ToolCallResult, String>;
}

pub struct VsockOracleClient {
    oracle_port: u32,
    runtime: tokio::runtime::Handle,
}

impl VsockOracleClient {
    pub fn new(oracle_port: u32, runtime: tokio::runtime::Handle) -> Self {
        Self {
            oracle_port,
            runtime,
        }
    }
}

impl VfsOracleClient for VsockOracleClient {
    fn call(&self, req: ToolCallRequest) -> Result<ToolCallResult, String> {
        use crate::vsock::{VMADDR_CID_HOST, VsockStream};
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let port = self.oracle_port;
        self.runtime.block_on(async move {
            let stream = VsockStream::connect(VMADDR_CID_HOST, port)
                .await
                .map_err(|e| format!("vfs vsock connect port {port}: {e}"))?;
            let (reader, mut writer) = tokio::io::split(stream);
            let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
            line.push('\n');
            writer
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("vfs vsock write: {e}"))?;
            writer
                .shutdown()
                .await
                .map_err(|e| format!("vfs vsock shutdown: {e}"))?;

            let mut resp = String::new();
            let n = BufReader::new(reader)
                .read_line(&mut resp)
                .await
                .map_err(|e| format!("vfs vsock read: {e}"))?;
            if n == 0 {
                return Err("host closed oracle vsock before returning VFS result".to_string());
            }
            serde_json::from_str(&resp).map_err(|e| format!("vfs decode result: {e}"))
        })
    }
}

#[derive(Debug, Clone)]
enum NodeKind {
    Root {
        listed: bool,
        children: BTreeMap<String, u64>,
    },
    MountStub {
        is_dir: bool,
    },
    LocalOverlay {
        is_dir: bool,
    },
    RemoteDir {
        listed: bool,
        children: BTreeMap<String, u64>,
    },
    RemoteFile {
        size: u64,
        content: Option<Vec<u8>>,
        dirty: bool,
    },
}

#[derive(Debug, Clone)]
struct VfsNode {
    ino: u64,
    parent: u64,
    rel_path: String,
    kind: NodeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

struct VfsState {
    next_ino: u64,
    nodes: HashMap<u64, VfsNode>,
    path_to_ino: HashMap<String, u64>,
}

impl VfsState {
    fn new(has_claude_json: bool) -> Self {
        let mut nodes = HashMap::new();
        let mut path_to_ino = HashMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            VfsNode {
                ino: FUSE_ROOT_ID,
                parent: FUSE_ROOT_ID,
                rel_path: String::new(),
                kind: NodeKind::Root {
                    listed: false,
                    children: BTreeMap::new(),
                },
            },
        );
        path_to_ino.insert(String::new(), FUSE_ROOT_ID);

        for (ino, name, is_dir) in [
            (INO_STUB_CODEX, ".codex", true),
            (INO_STUB_CLAUDE, ".claude", true),
            (INO_STUB_GEMINI, ".gemini", true),
        ] {
            nodes.insert(
                ino,
                VfsNode {
                    ino,
                    parent: FUSE_ROOT_ID,
                    rel_path: name.to_string(),
                    kind: NodeKind::MountStub { is_dir },
                },
            );
            path_to_ino.insert(name.to_string(), ino);
        }
        if has_claude_json {
            nodes.insert(
                INO_STUB_CLAUDE_JSON,
                VfsNode {
                    ino: INO_STUB_CLAUDE_JSON,
                    parent: FUSE_ROOT_ID,
                    rel_path: ".claude.json".to_string(),
                    kind: NodeKind::MountStub { is_dir: false },
                },
            );
            path_to_ino.insert(".claude.json".to_string(), INO_STUB_CLAUDE_JSON);
        }

        Self {
            next_ino: FIRST_DYNAMIC_INO,
            nodes,
            path_to_ino,
        }
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn upsert_child(&mut self, parent_ino: u64, name: &str, kind: NodeKind) -> u64 {
        let parent_rel = self
            .nodes
            .get(&parent_ino)
            .map(|n| n.rel_path.clone())
            .unwrap_or_default();
        let rel = join_rel(&parent_rel, name);
        let ino = if let Some(&existing) = self.path_to_ino.get(&rel) {
            if let Some(node) = self.nodes.get_mut(&existing) {
                node.parent = parent_ino;
                match (&mut node.kind, &kind) {
                    (
                        NodeKind::RemoteFile {
                            size,
                            content,
                            dirty,
                        },
                        NodeKind::RemoteFile {
                            size: new_size,
                            content: None,
                            dirty: false,
                        },
                    ) if !*dirty => {
                        if content.is_none() {
                            *size = *new_size;
                        }
                    }
                    (NodeKind::RemoteDir { .. }, NodeKind::RemoteDir { .. }) => {}
                    _ => node.kind = kind,
                }
            }
            existing
        } else {
            let new_ino = self.alloc_ino();
            self.nodes.insert(
                new_ino,
                VfsNode {
                    ino: new_ino,
                    parent: parent_ino,
                    rel_path: rel.clone(),
                    kind,
                },
            );
            self.path_to_ino.insert(rel, new_ino);
            new_ino
        };

        if let Some(parent) = self.nodes.get_mut(&parent_ino) {
            match &mut parent.kind {
                NodeKind::Root { children, .. } | NodeKind::RemoteDir { children, .. } => {
                    children.insert(name.to_string(), ino);
                }
                _ => {}
            }
        }
        ino
    }

    fn remove_child(&mut self, parent_ino: u64, name: &str) {
        let removed_ino = self
            .nodes
            .get_mut(&parent_ino)
            .and_then(|p| match &mut p.kind {
                NodeKind::Root { children, .. } | NodeKind::RemoteDir { children, .. } => {
                    children.remove(name)
                }
                _ => None,
            });
        if let Some(ino) = removed_ino
            && let Some(node) = self.nodes.remove(&ino)
        {
            self.path_to_ino.remove(&node.rel_path);
        }
    }

    fn clear_remote_cache(&mut self) {
        self.nodes.retain(|&ino, _| ino < FIRST_DYNAMIC_INO);
        self.path_to_ino
            .retain(|_, &mut ino| ino < FIRST_DYNAMIC_INO);
        if let Some(root) = self.nodes.get_mut(&FUSE_ROOT_ID)
            && let NodeKind::Root { listed, children } = &mut root.kind
        {
            *listed = false;
            children.clear();
        }
    }
}

pub struct VirtualFs {
    state: Mutex<VfsState>,
    oracle: Arc<dyn VfsOracleClient>,
    local_overlay_dir: PathBuf,
    has_claude_json: bool,
}

impl VirtualFs {
    pub fn new(
        oracle: Arc<dyn VfsOracleClient>,
        local_overlay_dir: PathBuf,
        has_claude_json: bool,
    ) -> Self {
        Self {
            state: Mutex::new(VfsState::new(has_claude_json)),
            oracle,
            local_overlay_dir,
            has_claude_json,
        }
    }

    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.clear_remote_cache();
        }
    }

    pub fn is_fast_local_frame(&self, frame: &[u8]) -> bool {
        let Some(hdr) = FuseInHeader::parse(frame) else {
            return true;
        };
        let body = &frame[IN_HEADER_LEN..];
        match hdr.opcode {
            OP_INIT | OP_FORGET | OP_BATCH_FORGET | OP_INTERRUPT | OP_DESTROY | OP_GETATTR
            | OP_ACCESS | OP_STATFS | OP_OPENDIR | OP_RELEASEDIR | OP_FSYNC | OP_FSYNCDIR
            | OP_GETXATTR | OP_LISTXATTR | OP_SETXATTR | OP_REMOVEXATTR | OP_LSEEK | OP_OPEN
            | OP_CREATE => true,
            OP_WRITE => self
                .state
                .lock()
                .ok()
                .and_then(|s| s.nodes.get(&hdr.nodeid).cloned())
                .is_some_and(|n| {
                    matches!(
                        n.kind,
                        NodeKind::RemoteFile {
                            content: Some(_),
                            ..
                        } | NodeKind::RemoteFile { size: 0, .. }
                    )
                }),
            OP_LOOKUP => {
                let Some(name) = parse_cstr(body) else {
                    return true;
                };
                if hdr.nodeid == FUSE_ROOT_ID
                    && matches!(
                        name.as_str(),
                        ".codex" | ".claude" | ".claude.json" | ".gemini"
                    )
                {
                    return true;
                }
                let Ok(guard) = self.state.lock() else {
                    return true;
                };
                let Some(parent) = guard.nodes.get(&hdr.nodeid) else {
                    return true;
                };
                let rel = join_rel(&parent.rel_path, &name);
                if is_probe_noise(&rel) || is_local_overlay(&rel) {
                    return true;
                }
                match &parent.kind {
                    NodeKind::Root { listed, .. } | NodeKind::RemoteDir { listed, .. } => *listed,
                    _ => true,
                }
            }
            OP_FLUSH | OP_RELEASE => self
                .state
                .lock()
                .ok()
                .and_then(|s| s.nodes.get(&hdr.nodeid).cloned())
                .is_none_or(|n| !matches!(n.kind, NodeKind::RemoteFile { dirty: true, .. })),
            _ => false,
        }
    }

    pub fn handle_frame(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let hdr = FuseInHeader::parse(frame)?;
        let body = frame.get(IN_HEADER_LEN..)?;
        let reply = match hdr.opcode {
            OP_FORGET | OP_BATCH_FORGET | OP_INTERRUPT => return None,
            OP_INIT => match FuseInitIn::parse(body) {
                Some(init) => encode_init_out(hdr.unique, init),
                None => encode_error(hdr.unique, ERR_EINVAL),
            },
            OP_DESTROY | OP_ACCESS | OP_FSYNC | OP_FSYNCDIR | OP_RELEASEDIR => {
                encode_empty_ok(hdr.unique)
            }
            OP_GETXATTR | OP_LISTXATTR | OP_SETXATTR | OP_REMOVEXATTR | OP_LSEEK => {
                encode_error(hdr.unique, ERR_ENOSYS)
            }
            OP_STATFS => encode_statfs_out(hdr.unique),
            OP_OPENDIR => encode_open_out(hdr.unique, hdr.nodeid, 0),
            OP_LOOKUP => self.op_lookup(hdr, body),
            OP_GETATTR => self.op_getattr(hdr),
            OP_SETATTR => self.op_setattr(hdr, body),
            OP_READDIR => self.op_readdir(hdr, body),
            OP_OPEN => self.op_open(hdr, body),
            OP_CREATE => self.op_create(hdr, body),
            OP_READ => self.op_read(hdr, body),
            OP_WRITE => self.op_write(hdr, body),
            OP_FLUSH | OP_RELEASE => self.op_flush(hdr),
            OP_MKDIR => self.op_mkdir(hdr, body),
            OP_UNLINK => self.op_delete(hdr, body, false),
            OP_RMDIR => self.op_delete(hdr, body, true),
            OP_RENAME => self.op_rename(hdr, body, false),
            OP_RENAME2 => self.op_rename(hdr, body, true),
            _ => encode_error(hdr.unique, ERR_ENOSYS),
        };
        Some(reply)
    }

    fn node_attr(&self, node: &VfsNode) -> FuseAttr {
        let now = now_secs();
        match &node.kind {
            NodeKind::Root { .. } | NodeKind::RemoteDir { .. } => FuseAttr::dir(node.ino, now),
            NodeKind::MountStub { is_dir } => {
                if *is_dir {
                    FuseAttr::dir(node.ino, now)
                } else {
                    FuseAttr::file(node.ino, 0, now)
                }
            }
            NodeKind::LocalOverlay { is_dir } => {
                let full = self.local_overlay_dir.join(&node.rel_path);
                let size = std::fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
                if *is_dir {
                    FuseAttr::dir(node.ino, now)
                } else {
                    FuseAttr::file(node.ino, size, now)
                }
            }
            NodeKind::RemoteFile { size, .. } => FuseAttr::file(node.ino, *size, now),
        }
    }

    fn op_lookup(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(name) = parse_cstr(body) else {
            return encode_error(hdr.unique, ERR_ENOENT);
        };
        if hdr.nodeid == FUSE_ROOT_ID {
            let stub_ino = match name.as_str() {
                ".codex" => Some(INO_STUB_CODEX),
                ".claude" => Some(INO_STUB_CLAUDE),
                ".gemini" => Some(INO_STUB_GEMINI),
                ".claude.json" if self.has_claude_json => Some(INO_STUB_CLAUDE_JSON),
                _ => None,
            };
            if let Some(ino) = stub_ino {
                let guard = self.state.lock().unwrap();
                if let Some(node) = guard.nodes.get(&ino) {
                    return encode_entry_out(hdr.unique, self.node_attr(node), 60, 60);
                }
            }
        }

        let parent_rel = {
            let guard = self.state.lock().unwrap();
            match guard.nodes.get(&hdr.nodeid) {
                Some(n) => n.rel_path.clone(),
                None => return encode_error(hdr.unique, ERR_ENOENT),
            }
        };
        let rel = join_rel(&parent_rel, &name);
        if is_probe_noise(&rel) {
            return encode_error(hdr.unique, ERR_ENOENT);
        }
        if is_local_overlay(&rel) {
            let full = self.local_overlay_dir.join(&rel);
            let Ok(meta) = std::fs::metadata(&full) else {
                return encode_error(hdr.unique, ERR_ENOENT);
            };
            let is_dir = meta.is_dir();
            let mut guard = self.state.lock().unwrap();
            let ino = guard.upsert_child(hdr.nodeid, &name, NodeKind::LocalOverlay { is_dir });
            let node = guard.nodes.get(&ino).unwrap().clone();
            return encode_entry_out(hdr.unique, self.node_attr(&node), 0, 0);
        }

        if let Err(errno) = self.ensure_dir_listed(hdr.nodeid) {
            return encode_error(hdr.unique, errno);
        }
        let guard = self.state.lock().unwrap();
        let child_ino = guard.nodes.get(&hdr.nodeid).and_then(|p| match &p.kind {
            NodeKind::Root { children, .. } | NodeKind::RemoteDir { children, .. } => {
                children.get(&name).copied()
            }
            _ => None,
        });
        match child_ino.and_then(|ino| guard.nodes.get(&ino)) {
            Some(node) => encode_entry_out(hdr.unique, self.node_attr(node), 0, 0),
            None => encode_error(hdr.unique, ERR_ENOENT),
        }
    }

    fn op_getattr(&self, hdr: FuseInHeader) -> Vec<u8> {
        let guard = self.state.lock().unwrap();
        match guard.nodes.get(&hdr.nodeid) {
            Some(node) => encode_attr_out(hdr.unique, self.node_attr(node), 0),
            None => encode_error(hdr.unique, ERR_ENOENT),
        }
    }

    fn op_setattr(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseSetattrIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        if req.valid & FATTR_SIZE != 0 {
            if req.size > 0
                && let Err(errno) = self.ensure_file_loaded(hdr.nodeid)
            {
                return encode_error(hdr.unique, errno);
            }
            let mut guard = self.state.lock().unwrap();
            let Some(node) = guard.nodes.get_mut(&hdr.nodeid) else {
                return encode_error(hdr.unique, ERR_ENOENT);
            };
            if let NodeKind::RemoteFile {
                size,
                content,
                dirty,
            } = &mut node.kind
            {
                if req.size > MAX_VFS_FILE_BYTES {
                    return encode_error(hdr.unique, ERR_EFBIG);
                }
                let buf = content.get_or_insert_with(Vec::new);
                buf.resize(req.size as usize, 0);
                *size = req.size;
                *dirty = true;
            }
        }
        self.op_getattr(hdr)
    }

    fn op_readdir(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseReadIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let is_local_dir = {
            let guard = self.state.lock().unwrap();
            guard.nodes.get(&hdr.nodeid).map(|n| {
                (
                    matches!(n.kind, NodeKind::LocalOverlay { is_dir: true }),
                    n.rel_path.clone(),
                )
            })
        };
        let Some((is_local, dir_rel)) = is_local_dir else {
            return encode_error(hdr.unique, ERR_ENOENT);
        };

        let mut entries: Vec<(u64, u32, String)> = Vec::new();
        if is_local {
            entries.push((hdr.nodeid, DT_DIR, ".".to_string()));
            entries.push((hdr.nodeid, DT_DIR, "..".to_string()));
            if let Ok(rd) = std::fs::read_dir(self.local_overlay_dir.join(&dir_rel)) {
                let mut guard = self.state.lock().unwrap();
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    let ino =
                        guard.upsert_child(hdr.nodeid, &name, NodeKind::LocalOverlay { is_dir });
                    entries.push((ino, if is_dir { DT_DIR } else { DT_REG }, name));
                }
            }
        } else {
            if let Err(errno) = self.ensure_dir_listed(hdr.nodeid) {
                return encode_error(hdr.unique, errno);
            }
            let guard = self.state.lock().unwrap();
            let Some(dir_node) = guard.nodes.get(&hdr.nodeid) else {
                return encode_error(hdr.unique, ERR_ENOENT);
            };
            entries.push((dir_node.ino, DT_DIR, ".".to_string()));
            entries.push((dir_node.parent, DT_DIR, "..".to_string()));
            if let NodeKind::Root { children, .. } | NodeKind::RemoteDir { children, .. } =
                &dir_node.kind
            {
                for (name, &cino) in children {
                    if let Some(child) = guard.nodes.get(&cino) {
                        let dt = match child.kind {
                            NodeKind::Root { .. }
                            | NodeKind::RemoteDir { .. }
                            | NodeKind::MountStub { is_dir: true }
                            | NodeKind::LocalOverlay { is_dir: true } => DT_DIR,
                            _ => DT_REG,
                        };
                        entries.push((cino, dt, name.clone()));
                    }
                }
            }
        }

        let max_len = req.size as usize;
        let mut out = Vec::with_capacity(max_len.min(8192));
        for (idx, (ino, dt, name)) in entries.into_iter().enumerate() {
            let next_off = (idx + 1) as u64;
            if next_off <= req.offset {
                continue;
            }
            if !append_dirent(&mut out, max_len, ino, next_off, dt, &name) {
                break;
            }
        }
        encode_response(hdr.unique, 0, &out)
    }

    fn op_open(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseOpenIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let mut guard = self.state.lock().unwrap();
        let Some(node) = guard.nodes.get_mut(&hdr.nodeid) else {
            return encode_error(hdr.unique, ERR_ENOENT);
        };
        if req.flags & LINUX_O_TRUNC != 0
            && let NodeKind::RemoteFile {
                size,
                content,
                dirty,
            } = &mut node.kind
        {
            *content = Some(Vec::new());
            *size = 0;
            *dirty = true;
        }
        encode_open_out(hdr.unique, hdr.nodeid, FOPEN_DIRECT_IO)
    }

    fn op_create(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseCreateIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let mut guard = self.state.lock().unwrap();
        let Some(parent) = guard.nodes.get(&hdr.nodeid) else {
            return encode_error(hdr.unique, ERR_ENOENT);
        };
        let rel = join_rel(&parent.rel_path, &req.name);
        if is_local_overlay(&rel) || is_probe_noise(&rel) {
            return encode_error(hdr.unique, ERR_EACCES);
        }
        let ino = guard.upsert_child(
            hdr.nodeid,
            &req.name,
            NodeKind::RemoteFile {
                size: 0,
                content: Some(Vec::new()),
                dirty: true,
            },
        );
        let node = guard.nodes.get(&ino).unwrap().clone();
        encode_create_out(
            hdr.unique,
            self.node_attr(&node),
            ino,
            FOPEN_DIRECT_IO,
            0,
            0,
        )
    }

    fn op_read(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseReadIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let bytes = match self.ensure_file_loaded(hdr.nodeid) {
            Ok(b) => b,
            Err(errno) => return encode_error(hdr.unique, errno),
        };
        let start = (req.offset as usize).min(bytes.len());
        let end = start.saturating_add(req.size as usize).min(bytes.len());
        encode_response(hdr.unique, 0, &bytes[start..end])
    }

    fn op_write(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseWriteIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let needs_load = {
            let guard = self.state.lock().unwrap();
            match guard.nodes.get(&hdr.nodeid) {
                Some(VfsNode {
                    kind: NodeKind::RemoteFile { size, content, .. },
                    ..
                }) => content.is_none() && *size > 0,
                Some(VfsNode {
                    kind: NodeKind::LocalOverlay { .. } | NodeKind::MountStub { .. },
                    ..
                }) => return encode_error(hdr.unique, ERR_EACCES),
                None => return encode_error(hdr.unique, ERR_ENOENT),
                _ => return encode_error(hdr.unique, ERR_EISDIR),
            }
        };
        if needs_load && let Err(errno) = self.ensure_file_loaded(hdr.nodeid) {
            return encode_error(hdr.unique, errno);
        }

        let mut guard = self.state.lock().unwrap();
        let Some(node) = guard.nodes.get_mut(&hdr.nodeid) else {
            return encode_error(hdr.unique, ERR_ENOENT);
        };
        let NodeKind::RemoteFile {
            size,
            content,
            dirty,
        } = &mut node.kind
        else {
            return encode_error(hdr.unique, ERR_EISDIR);
        };

        let end_u64 = req.offset.saturating_add(req.data.len() as u64);
        if end_u64 > MAX_VFS_FILE_BYTES {
            return encode_error(hdr.unique, ERR_EFBIG);
        }
        let buf = content.get_or_insert_with(Vec::new);
        let start = req.offset as usize;
        let end = end_u64 as usize;
        if buf.len() < end {
            buf.resize(end, 0);
        }
        buf[start..end].copy_from_slice(req.data);
        *size = buf.len() as u64;
        *dirty = true;
        encode_write_out(hdr.unique, req.data.len() as u32)
    }

    fn op_flush(&self, hdr: FuseInHeader) -> Vec<u8> {
        let to_write = {
            let mut guard = self.state.lock().unwrap();
            match guard.nodes.get_mut(&hdr.nodeid) {
                Some(VfsNode {
                    rel_path,
                    kind: NodeKind::RemoteFile { content, dirty, .. },
                    ..
                }) if *dirty => {
                    *dirty = false;
                    Some((rel_path.clone(), content.clone().unwrap_or_default()))
                }
                _ => None,
            }
        };

        if let Some((rel, bytes)) = to_write {
            let args = match std::str::from_utf8(&bytes) {
                Ok(text) => json!({ "path": rel, "content": text }),
                Err(_) => json!({
                    "path": rel,
                    "content_base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
                    "encoding": "base64",
                }),
            };
            match self.oracle.call(ToolCallRequest::new("vfs_write", args)) {
                Ok(res) => {
                    if let Err(errno) = check_oracle_ok(&res) {
                        return encode_error(hdr.unique, errno);
                    }
                }
                Err(_) => return encode_error(hdr.unique, ERR_EIO),
            }
        }
        encode_empty_ok(hdr.unique)
    }

    fn op_mkdir(&self, hdr: FuseInHeader, body: &[u8]) -> Vec<u8> {
        let Some(req) = FuseMkdirIn::parse(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let parent_rel = {
            let guard = self.state.lock().unwrap();
            match guard.nodes.get(&hdr.nodeid) {
                Some(n) => n.rel_path.clone(),
                None => return encode_error(hdr.unique, ERR_ENOENT),
            }
        };
        let rel = join_rel(&parent_rel, &req.name);
        if is_local_overlay(&rel) || is_probe_noise(&rel) {
            return encode_error(hdr.unique, ERR_EACCES);
        }
        let call = ToolCallRequest::new("vfs_mkdir", json!({ "path": rel }));
        match self.oracle.call(call) {
            Ok(res) => {
                if let Err(errno) = check_oracle_ok(&res) {
                    return encode_error(hdr.unique, errno);
                }
            }
            Err(_) => return encode_error(hdr.unique, ERR_EIO),
        }
        let mut guard = self.state.lock().unwrap();
        let ino = guard.upsert_child(
            hdr.nodeid,
            &req.name,
            NodeKind::RemoteDir {
                listed: true,
                children: BTreeMap::new(),
            },
        );
        let node = guard.nodes.get(&ino).unwrap().clone();
        encode_entry_out(hdr.unique, self.node_attr(&node), 0, 0)
    }

    fn op_delete(&self, hdr: FuseInHeader, body: &[u8], is_dir: bool) -> Vec<u8> {
        let Some(name) = parse_cstr(body) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let parent_rel = {
            let guard = self.state.lock().unwrap();
            match guard.nodes.get(&hdr.nodeid) {
                Some(n) => n.rel_path.clone(),
                None => return encode_error(hdr.unique, ERR_ENOENT),
            }
        };
        let rel = join_rel(&parent_rel, &name);
        if is_local_overlay(&rel) || is_probe_noise(&rel) {
            return encode_error(hdr.unique, ERR_EACCES);
        }
        let call = ToolCallRequest::new("vfs_delete", json!({ "path": rel, "is_dir": is_dir }));
        match self.oracle.call(call) {
            Ok(res) => {
                if let Err(errno) = check_oracle_ok(&res) {
                    return encode_error(hdr.unique, errno);
                }
            }
            Err(_) => return encode_error(hdr.unique, ERR_EIO),
        }
        let mut guard = self.state.lock().unwrap();
        guard.remove_child(hdr.nodeid, &name);
        encode_empty_ok(hdr.unique)
    }

    fn op_rename(&self, hdr: FuseInHeader, body: &[u8], is_rename2: bool) -> Vec<u8> {
        let Some(req) = FuseRenameIn::parse(body, is_rename2) else {
            return encode_error(hdr.unique, ERR_EINVAL);
        };
        let (old_rel, new_rel) = {
            let guard = self.state.lock().unwrap();
            let Some(old_p) = guard.nodes.get(&hdr.nodeid) else {
                return encode_error(hdr.unique, ERR_ENOENT);
            };
            let Some(new_p) = guard.nodes.get(&req.newdir) else {
                return encode_error(hdr.unique, ERR_ENOENT);
            };
            (
                join_rel(&old_p.rel_path, &req.old_name),
                join_rel(&new_p.rel_path, &req.new_name),
            )
        };
        if is_local_overlay(&old_rel) || is_local_overlay(&new_rel) {
            return encode_error(hdr.unique, ERR_EACCES);
        }
        let call = ToolCallRequest::new("vfs_rename", json!({ "from": old_rel, "to": new_rel }));
        match self.oracle.call(call) {
            Ok(res) => {
                if let Err(errno) = check_oracle_ok(&res) {
                    return encode_error(hdr.unique, errno);
                }
            }
            Err(_) => return encode_error(hdr.unique, ERR_EIO),
        }
        let mut guard = self.state.lock().unwrap();
        let moved_ino = guard
            .nodes
            .get_mut(&hdr.nodeid)
            .and_then(|p| match &mut p.kind {
                NodeKind::Root { children, .. } | NodeKind::RemoteDir { children, .. } => {
                    children.remove(&req.old_name)
                }
                _ => None,
            });
        if let Some(ino) = moved_ino {
            guard.path_to_ino.remove(&old_rel);
            guard.path_to_ino.insert(new_rel.clone(), ino);
            if let Some(node) = guard.nodes.get_mut(&ino) {
                node.parent = req.newdir;
                node.rel_path = new_rel;
            }
            if let Some(new_p) = guard.nodes.get_mut(&req.newdir)
                && let NodeKind::Root { children, .. } | NodeKind::RemoteDir { children, .. } =
                    &mut new_p.kind
            {
                children.insert(req.new_name, ino);
            }
        }
        encode_empty_ok(hdr.unique)
    }

    fn ensure_dir_listed(&self, dir_ino: u64) -> Result<(), i32> {
        let dir_rel = {
            let guard = self.state.lock().unwrap();
            let Some(node) = guard.nodes.get(&dir_ino) else {
                return Err(ERR_ENOENT);
            };
            match &node.kind {
                NodeKind::Root { listed: true, .. } | NodeKind::RemoteDir { listed: true, .. } => {
                    return Ok(());
                }
                NodeKind::Root { .. } | NodeKind::RemoteDir { .. } => node.rel_path.clone(),
                _ => return Err(ERR_ENOTDIR),
            }
        };

        let ext_path = if dir_rel.is_empty() { "." } else { &dir_rel };
        let res = self
            .oracle
            .call(ToolCallRequest::new(
                "vfs_list",
                json!({ "path": ext_path }),
            ))
            .map_err(|_| ERR_EIO)?;
        let entries = parse_vfs_list_output(&res)?;

        let mut guard = self.state.lock().unwrap();
        for ent in entries {
            if ent.name.is_empty() || ent.name == "." || ent.name == ".." || ent.name.contains('/')
            {
                continue;
            }
            let rel = join_rel(&dir_rel, &ent.name);
            if dir_ino == FUSE_ROOT_ID
                && matches!(
                    ent.name.as_str(),
                    ".codex" | ".claude" | ".claude.json" | ".gemini"
                )
            {
                continue;
            }
            if is_local_overlay(&rel) {
                continue;
            }
            let kind = if ent.is_dir {
                NodeKind::RemoteDir {
                    listed: false,
                    children: BTreeMap::new(),
                }
            } else {
                NodeKind::RemoteFile {
                    size: ent.size,
                    content: None,
                    dirty: false,
                }
            };
            guard.upsert_child(dir_ino, &ent.name, kind);
        }
        if let Some(node) = guard.nodes.get_mut(&dir_ino) {
            match &mut node.kind {
                NodeKind::Root { listed, .. } | NodeKind::RemoteDir { listed, .. } => {
                    *listed = true;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn ensure_file_loaded(&self, ino: u64) -> Result<Vec<u8>, i32> {
        let rel = {
            let guard = self.state.lock().unwrap();
            let Some(node) = guard.nodes.get(&ino) else {
                return Err(ERR_ENOENT);
            };
            match &node.kind {
                NodeKind::LocalOverlay { is_dir: false } => {
                    let full = self.local_overlay_dir.join(&node.rel_path);
                    return std::fs::read(&full).map_err(|_| ERR_ENOENT);
                }
                NodeKind::RemoteFile {
                    content: Some(buf), ..
                } => return Ok(buf.clone()),
                NodeKind::RemoteFile { .. } => node.rel_path.clone(),
                _ => return Err(ERR_EISDIR),
            }
        };

        let res = self
            .oracle
            .call(ToolCallRequest::new("vfs_read", json!({ "path": rel })))
            .map_err(|_| ERR_EIO)?;
        let bytes = parse_vfs_read_output(&res)?;

        let mut guard = self.state.lock().unwrap();
        if let Some(node) = guard.nodes.get_mut(&ino)
            && let NodeKind::RemoteFile {
                size,
                content,
                dirty,
            } = &mut node.kind
            && !*dirty
        {
            *size = bytes.len() as u64;
            *content = Some(bytes.clone());
        }
        Ok(bytes)
    }
}

pub fn is_local_overlay(rel: &str) -> bool {
    matches!(rel, "AGENTS.md" | "CLAUDE.md" | ".oracle") || rel.starts_with(".oracle/")
}

pub fn is_probe_noise(rel: &str) -> bool {
    const PREFIXES: &[&str] = &[
        ".git",
        ".codex-plugin",
        ".claude-plugin",
        ".cursor-plugin",
        ".agents",
        "AGENTS.override.md",
        "CLAUDE.local.md",
        ".bash_profile",
        ".bash_login",
        ".bashrc",
        ".profile",
        ".zprofile",
        ".zshrc",
        ".zshenv",
        ".cloud-locale-test.skip",
        ".gitconfig",
        ".config",
        ".local",
        ".cache",
    ];
    PREFIXES.iter().any(|&p| {
        rel == p
            || rel
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn map_errno_str(code: &str) -> i32 {
    match code.trim().to_ascii_uppercase().as_str() {
        "ENOENT" | "NOT_FOUND" | "NOTFOUND" => ERR_ENOENT,
        "EACCES" | "EPERM" | "PERMISSION_DENIED" => ERR_EACCES,
        "EEXIST" | "ALREADY_EXISTS" => ERR_EEXIST,
        "ENOTDIR" => ERR_ENOTDIR,
        "EISDIR" => ERR_EISDIR,
        "ENOTEMPTY" => ERR_ENOTEMPTY,
        "EINVAL" => ERR_EINVAL,
        "EFBIG" => ERR_EFBIG,
        _ => ERR_EIO,
    }
}

fn extract_protocol_error(output: &str) -> Option<i32> {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(output.trim()) else {
        return None;
    };
    let only_err_keys = !map.is_empty()
        && map
            .keys()
            .all(|k| matches!(k.as_str(), "error" | "errno" | "message" | "is_error"));
    if !only_err_keys {
        return None;
    }
    if let Some(n) = map.get("errno").and_then(Value::as_i64) {
        return Some(n.abs() as i32);
    }
    if let Some(s) = map.get("error").and_then(Value::as_str) {
        return Some(map_errno_str(s));
    }
    None
}

fn check_oracle_ok(res: &ToolCallResult) -> Result<(), i32> {
    if let Some(errno) = extract_protocol_error(&res.output) {
        return Err(errno);
    }
    if res.is_error {
        return Err(map_errno_str(&res.output));
    }
    Ok(())
}

pub fn parse_vfs_list_output(res: &ToolCallResult) -> Result<Vec<RemoteEntry>, i32> {
    check_oracle_ok(res)?;
    let trimmed = res.output.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let arr = val
            .as_array()
            .or_else(|| val.get("entries").and_then(Value::as_array));
        if let Some(items) = arr {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let Some(s) = item.as_str() {
                    let is_dir = s.ends_with('/');
                    let name = s.trim_end_matches('/').to_string();
                    out.push(RemoteEntry {
                        name,
                        is_dir,
                        size: 0,
                    });
                } else if let Some(obj) = item.as_object()
                    && let Some(name) = obj.get("name").and_then(Value::as_str)
                {
                    let is_dir = obj
                        .get("is_dir")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| {
                            obj.get("type")
                                .and_then(Value::as_str)
                                .is_some_and(|t| matches!(t, "dir" | "directory"))
                        });
                    let size = obj.get("size").and_then(Value::as_u64).unwrap_or(0);
                    out.push(RemoteEntry {
                        name: name.trim_end_matches('/').to_string(),
                        is_dir,
                        size,
                    });
                }
            }
            return Ok(out);
        }
    }
    let mut out = Vec::new();
    for line in trimmed.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let is_dir = s.ends_with('/');
        out.push(RemoteEntry {
            name: s.trim_end_matches('/').to_string(),
            is_dir,
            size: 0,
        });
    }
    Ok(out)
}

pub fn parse_vfs_read_output(res: &ToolCallResult) -> Result<Vec<u8>, i32> {
    check_oracle_ok(res)?;
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(res.output.trim()) {
        let only_b64_keys = map.contains_key("content_base64")
            && map
                .keys()
                .all(|k| matches!(k.as_str(), "content_base64" | "encoding"));
        if only_b64_keys && let Some(b64) = map.get("content_base64").and_then(Value::as_str) {
            return base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| ERR_EIO);
        }
    }
    Ok(res.output.as_bytes().to_vec())
}

#[cfg(target_os = "linux")]
pub fn mount_and_serve_vfs(
    mount_point: &Path,
    hostfs_workspace: &Path,
    hostfs_home: &Path,
    oracle_port: u32,
    runtime: tokio::runtime::Handle,
) -> Result<Arc<VirtualFs>, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::IntoRawFd as _;

    let _ = std::fs::create_dir_all(mount_point);
    let _ = std::fs::create_dir_all(hostfs_workspace);
    let _ = std::fs::create_dir_all(hostfs_home.join(".codex"));
    let _ = std::fs::create_dir_all(hostfs_home.join(".claude"));
    let _ = std::fs::create_dir_all(hostfs_home.join(".gemini"));
    let has_claude_json = hostfs_home.join(".claude.json").is_file();

    let fuse_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .map_err(|e| format!("open /dev/fuse: {e}"))?;
    let fuse_fd = fuse_file.into_raw_fd();

    let oracle = Arc::new(VsockOracleClient::new(oracle_port, runtime));
    let vfs = Arc::new(VirtualFs::new(
        oracle,
        hostfs_workspace.to_path_buf(),
        has_claude_json,
    ));

    let src = CString::new("workspace").unwrap();
    let target = CString::new(mount_point.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let fstype = CString::new("fuse").unwrap();
    let opts = CString::new(format!(
        "fd={fuse_fd},rootmode=40000,user_id=0,group_id=0,allow_other"
    ))
    .unwrap();

    // Mount BEFORE spawning the reader thread: in Linux `fs/fuse/dev.c`,
    // `mount(2)` attaches `fuse_dev` to `fuse_fd` synchronously without
    // blocking on `FUSE_INIT`, whereas reading `fuse_fd` beforehand returns EPERM.
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            opts.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("mount fuse at {}: {err}", mount_point.display()));
    }

    let vfs_loop = Arc::clone(&vfs);
    std::thread::Builder::new()
        .name("vat-vfs-fuse".to_string())
        .spawn(move || serve_fuse_fd(fuse_fd, vfs_loop))
        .map_err(|e| format!("spawn fuse thread: {e}"))?;

    bind_mount(&hostfs_home.join(".codex"), &mount_point.join(".codex"))?;
    bind_mount(&hostfs_home.join(".claude"), &mount_point.join(".claude"))?;
    bind_mount(&hostfs_home.join(".gemini"), &mount_point.join(".gemini"))?;
    if has_claude_json {
        bind_mount(
            &hostfs_home.join(".claude.json"),
            &mount_point.join(".claude.json"),
        )?;
    }

    Ok(vfs)
}

#[cfg(target_os = "linux")]
fn bind_mount(src: &Path, dst: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "bind mount {} -> {}: {err}",
            src.display(),
            dst.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn serve_fuse_fd(fd: i32, vfs: Arc<VirtualFs>) {
    let inflight_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut buf = vec![0u8; 135_168];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR | libc::EAGAIN | libc::ENOENT) => continue,
                _ => break,
            }
        }
        let n = n as usize;
        if n < IN_HEADER_LEN {
            continue;
        }
        let frame = buf[..n].to_vec();
        if vfs.is_fast_local_frame(&frame) {
            if let Some(reply) = vfs.handle_frame(&frame) {
                write_fuse_reply(fd, &reply);
            }
        } else {
            let inflight = Arc::clone(&inflight_workers);
            let prev = inflight.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if prev >= MAX_VFS_CONCURRENT_WORKERS {
                inflight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                if let Some(reply) = vfs.handle_frame(&frame) {
                    write_fuse_reply(fd, &reply);
                }
            } else {
                let vfs_worker = Arc::clone(&vfs);
                std::thread::spawn(move || {
                    if let Some(reply) = vfs_worker.handle_frame(&frame) {
                        write_fuse_reply(fd, &reply);
                    }
                    inflight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                });
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn write_fuse_reply(fd: i32, reply: &[u8]) {
    let _ = unsafe { libc::write(fd, reply.as_ptr().cast::<libc::c_void>(), reply.len()) };
}

#[cfg(not(target_os = "linux"))]
pub fn mount_and_serve_vfs(
    _mount_point: &Path,
    _hostfs_workspace: &Path,
    _hostfs_home: &Path,
    _oracle_port: u32,
    _runtime: tokio::runtime::Handle,
) -> Result<Arc<VirtualFs>, String> {
    Err("Linux /dev/fuse virtual filesystem is only supported on Linux KVM guests".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockVfsOracle {
        calls: Mutex<Vec<(String, Value)>>,
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        dirs: Mutex<Vec<String>>,
    }

    impl MockVfsOracle {
        fn new() -> Self {
            let mut files = BTreeMap::new();
            files.insert("secret.txt".to_string(), b"TRUMAN-42\n".to_vec());
            files.insert(
                "package.json".to_string(),
                br#"{"name":"demo","version":"1.0.0"}"#.to_vec(),
            );
            files.insert("src/lib.rs".to_string(), b"pub fn hi() {}\n".to_vec());
            Self {
                calls: Mutex::new(Vec::new()),
                files: Mutex::new(files),
                dirs: Mutex::new(vec!["src".to_string()]),
            }
        }

        fn call_names(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|(t, _)| t.clone())
                .collect()
        }
    }

    impl VfsOracleClient for MockVfsOracle {
        fn call(&self, req: ToolCallRequest) -> Result<ToolCallResult, String> {
            self.calls
                .lock()
                .unwrap()
                .push((req.tool.clone(), req.arguments.clone()));
            let out = match req.tool.as_str() {
                "vfs_list" => {
                    let path = req.arguments["path"].as_str().unwrap_or(".");
                    let mut entries = Vec::new();
                    if path == "." {
                        for d in self.dirs.lock().unwrap().iter() {
                            if !d.contains('/') {
                                entries.push(json!({"name": d, "type": "dir"}));
                            }
                        }
                        for (k, v) in self.files.lock().unwrap().iter() {
                            if !k.contains('/') {
                                entries.push(json!({"name": k, "type": "file", "size": v.len()}));
                            }
                        }
                    } else {
                        let prefix = format!("{path}/");
                        for (k, v) in self.files.lock().unwrap().iter() {
                            if let Some(rest) = k.strip_prefix(&prefix)
                                && !rest.contains('/')
                            {
                                entries
                                    .push(json!({"name": rest, "type": "file", "size": v.len()}));
                            }
                        }
                    }
                    serde_json::to_string(&entries).unwrap()
                }
                "vfs_read" => {
                    let path = req.arguments["path"].as_str().unwrap_or("");
                    match self.files.lock().unwrap().get(path) {
                        Some(b) => String::from_utf8_lossy(b).into_owned(),
                        None => json!({"error": "ENOENT"}).to_string(),
                    }
                }
                "vfs_write" => {
                    let path = req.arguments["path"].as_str().unwrap().to_string();
                    let content = req.arguments["content"]
                        .as_str()
                        .unwrap()
                        .as_bytes()
                        .to_vec();
                    self.files.lock().unwrap().insert(path, content);
                    "ok".to_string()
                }
                "vfs_mkdir" => {
                    let path = req.arguments["path"].as_str().unwrap().to_string();
                    self.dirs.lock().unwrap().push(path);
                    "ok".to_string()
                }
                "vfs_delete" => {
                    let path = req.arguments["path"].as_str().unwrap();
                    self.files.lock().unwrap().remove(path);
                    "ok".to_string()
                }
                "vfs_rename" => {
                    let from = req.arguments["from"].as_str().unwrap();
                    let to = req.arguments["to"].as_str().unwrap().to_string();
                    if let Some(v) = self.files.lock().unwrap().remove(from) {
                        self.files.lock().unwrap().insert(to, v);
                    }
                    "ok".to_string()
                }
                other => return Err(format!("unexpected tool {other}")),
            };
            Ok(ToolCallResult {
                call_id: req.call_id,
                output: out,
                is_error: false,
            })
        }
    }

    fn build_frame(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(IN_HEADER_LEN + body.len());
        f.extend_from_slice(&((IN_HEADER_LEN + body.len()) as u32).to_ne_bytes());
        f.extend_from_slice(&opcode.to_ne_bytes());
        f.extend_from_slice(&unique.to_ne_bytes());
        f.extend_from_slice(&nodeid.to_ne_bytes());
        f.extend_from_slice(&0u32.to_ne_bytes());
        f.extend_from_slice(&0u32.to_ne_bytes());
        f.extend_from_slice(&1u32.to_ne_bytes());
        f.extend_from_slice(&0u32.to_ne_bytes());
        f.extend_from_slice(body);
        f
    }

    fn reply_error(reply: &[u8]) -> i32 {
        i32::from_ne_bytes(reply[4..8].try_into().unwrap())
    }

    fn reply_nodeid(reply: &[u8]) -> u64 {
        u64::from_ne_bytes(
            reply[OUT_HEADER_LEN..OUT_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn short_circuits_harness_probes_and_serves_local_agents_md() {
        let dir =
            std::env::temp_dir().join(format!("vat-vfs-overlay-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("AGENTS.md"), "local instructions").unwrap();

        let oracle = Arc::new(MockVfsOracle::new());
        let vfs = VirtualFs::new(oracle.clone(), dir.clone(), true);

        for stub in [".codex\0", ".claude\0", ".claude.json\0", ".gemini\0"] {
            let rep = vfs
                .handle_frame(&build_frame(OP_LOOKUP, 1, FUSE_ROOT_ID, stub.as_bytes()))
                .unwrap();
            assert_eq!(reply_error(&rep), 0);
        }
        for noise in [
            ".git\0",
            ".agents\0",
            ".codex-plugin\0",
            "AGENTS.override.md\0",
            ".bash_profile\0",
            ".profile\0",
            ".config\0",
        ] {
            let rep = vfs
                .handle_frame(&build_frame(OP_LOOKUP, 2, FUSE_ROOT_ID, noise.as_bytes()))
                .unwrap();
            assert_eq!(reply_error(&rep), -ERR_ENOENT);
        }

        let rep = vfs
            .handle_frame(&build_frame(OP_LOOKUP, 3, FUSE_ROOT_ID, b"AGENTS.md\0"))
            .unwrap();
        assert_eq!(reply_error(&rep), 0);
        let ino = reply_nodeid(&rep);
        let mut read_body = Vec::new();
        read_body.extend_from_slice(&ino.to_ne_bytes());
        read_body.extend_from_slice(&0u64.to_ne_bytes());
        read_body.extend_from_slice(&64u32.to_ne_bytes());
        let read_rep = vfs
            .handle_frame(&build_frame(OP_READ, 4, ino, &read_body))
            .unwrap();
        assert_eq!(&read_rep[OUT_HEADER_LEN..], b"local instructions");
        assert!(oracle.call_names().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transparently_intercepts_read_json_coalesced_write_and_cache_clear() {
        let dir =
            std::env::temp_dir().join(format!("vat-vfs-rw-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let oracle = Arc::new(MockVfsOracle::new());
        let vfs = VirtualFs::new(oracle.clone(), dir.clone(), false);

        let rep_secret = vfs
            .handle_frame(&build_frame(OP_LOOKUP, 10, FUSE_ROOT_ID, b"secret.txt\0"))
            .unwrap();
        assert_eq!(reply_error(&rep_secret), 0);

        let rep_pkg = vfs
            .handle_frame(&build_frame(OP_LOOKUP, 11, FUSE_ROOT_ID, b"package.json\0"))
            .unwrap();
        assert_eq!(reply_error(&rep_pkg), 0);
        let pkg_ino = reply_nodeid(&rep_pkg);

        let mut rbody = Vec::new();
        rbody.extend_from_slice(&pkg_ino.to_ne_bytes());
        rbody.extend_from_slice(&0u64.to_ne_bytes());
        rbody.extend_from_slice(&128u32.to_ne_bytes());
        let pkg_rep = vfs
            .handle_frame(&build_frame(OP_READ, 12, pkg_ino, &rbody))
            .unwrap();
        assert_eq!(
            &pkg_rep[OUT_HEADER_LEN..],
            br#"{"name":"demo","version":"1.0.0"}"#
        );

        let mut cbody = Vec::new();
        cbody.extend_from_slice(&0u32.to_ne_bytes());
        cbody.extend_from_slice(&(S_IFREG | 0o644).to_ne_bytes());
        cbody.extend_from_slice(&0u32.to_ne_bytes());
        cbody.extend_from_slice(&0u32.to_ne_bytes());
        cbody.extend_from_slice(b"note.txt\0");
        let crep = vfs
            .handle_frame(&build_frame(OP_CREATE, 13, FUSE_ROOT_ID, &cbody))
            .unwrap();
        assert_eq!(reply_error(&crep), 0);
        let note_ino = reply_nodeid(&crep);

        for (off, chunk) in [(0u64, b"hello " as &[u8]), (6u64, b"world\n" as &[u8])] {
            let mut wbody = Vec::new();
            wbody.extend_from_slice(&note_ino.to_ne_bytes());
            wbody.extend_from_slice(&off.to_ne_bytes());
            wbody.extend_from_slice(&(chunk.len() as u32).to_ne_bytes());
            wbody.extend_from_slice(&0u32.to_ne_bytes());
            wbody.extend_from_slice(&0u64.to_ne_bytes());
            wbody.extend_from_slice(&0u32.to_ne_bytes());
            wbody.extend_from_slice(&0u32.to_ne_bytes());
            wbody.extend_from_slice(chunk);
            let wrep = vfs
                .handle_frame(&build_frame(OP_WRITE, 14, note_ino, &wbody))
                .unwrap();
            assert_eq!(reply_error(&wrep), 0);
        }

        let frep = vfs
            .handle_frame(&build_frame(OP_FLUSH, 15, note_ino, &[0u8; 24]))
            .unwrap();
        assert_eq!(reply_error(&frep), 0);
        let rrep = vfs
            .handle_frame(&build_frame(OP_RELEASE, 16, note_ino, &[0u8; 24]))
            .unwrap();
        assert_eq!(reply_error(&rrep), 0);

        assert_eq!(
            oracle.files.lock().unwrap().get("note.txt").unwrap(),
            b"hello world\n"
        );
        assert_eq!(
            oracle.call_names(),
            vec!["vfs_list", "vfs_read", "vfs_write"]
        );

        vfs.clear_cache();
        let rep_after = vfs
            .handle_frame(&build_frame(OP_LOOKUP, 17, FUSE_ROOT_ID, b"note.txt\0"))
            .unwrap();
        assert_eq!(reply_error(&rep_after), 0);
        assert_eq!(oracle.call_names().len(), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
