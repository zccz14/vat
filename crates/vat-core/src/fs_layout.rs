use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::safe_fs;

/// Supported unmodified guest Agent CLI families orchestrated by Vat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestKind {
    /// Auto-detects the guest family from the basename of `guest_program`
    /// (`codex` -> `Codex`, `agy` / `antigravity` -> `Antigravity`, otherwise `Claude`).
    #[default]
    Auto,
    /// Anthropic Claude Code CLI (`claude`, `CLAUDE.md`, `.claude/projects/.../*.jsonl`).
    Claude,
    /// OpenAI Codex CLI (`codex`, `AGENTS.md`, `.codex/sessions/.../rollout-*.jsonl`).
    Codex,
    /// Google Antigravity CLI (`agy` / `antigravity`, `AGENTS.md`, `.gemini/antigravity-cli/...`).
    Antigravity,
}

impl GuestKind {
    /// Resolves `Auto` against the configured guest binary name.
    pub fn resolve(self, program: &str) -> Self {
        match self {
            Self::Auto => {
                if is_codex_program(program) {
                    Self::Codex
                } else if is_antigravity_program(program) {
                    Self::Antigravity
                } else {
                    Self::Claude
                }
            }
            other => other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn is_claude(self) -> bool {
        self == Self::Claude
    }

    pub fn is_codex(self) -> bool {
        self == Self::Codex
    }

    pub fn is_antigravity(self) -> bool {
        self == Self::Antigravity
    }

    /// Workspace instruction file natively discovered by this guest CLI.
    pub fn instruction_filename(self) -> &'static str {
        match self {
            Self::Codex | Self::Antigravity => "AGENTS.md",
            Self::Auto | Self::Claude => "CLAUDE.md",
        }
    }
}

fn is_codex_program(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "codex")
}

fn is_antigravity_program(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| matches!(name, "agy" | "antigravity"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

/// Materializes downstream system instructions and tool definitions into the
/// virtual workspace exposed to a Claude guest (`CLAUDE.md` + `.oracle/schemas/*.json`).
pub fn materialize_workspace(
    system_prompt: &str,
    tools: &[ToolSpec],
    oracle_bin: &str,
) -> BTreeMap<String, String> {
    materialize_workspace_for_guest(GuestKind::Claude, system_prompt, tools, oracle_bin)
}

/// Materializes downstream system instructions and tool definitions into the
/// virtual workspace exposed to the selected guest family (`CLAUDE.md` for
/// Claude Code, `AGENTS.md` for Codex CLI) plus `.oracle/schemas/*.json`.
///
/// The guest discovers instructions natively and invokes external tools through
/// the local `vat-oracle` binary rather than foreign MCP tool schemas.
pub fn materialize_workspace_for_guest(
    guest_kind: GuestKind,
    system_prompt: &str,
    tools: &[ToolSpec],
    oracle_bin: &str,
) -> BTreeMap<String, String> {
    materialize_workspace_with_options(guest_kind, system_prompt, tools, oracle_bin, false)
}

/// Materializes workspace instructions and `.oracle/schemas/*.json`.
/// When `virtual_fs` is enabled, built-in `vfs_*` tools are intercepted
/// transparently by the guest kernel `/dev/fuse` layer and omitted from
/// `AGENTS.md`/`CLAUDE.md`; if no custom tools remain and `system_prompt` is
/// empty, no instruction file is materialized at all.
pub fn materialize_workspace_with_options(
    guest_kind: GuestKind,
    system_prompt: &str,
    tools: &[ToolSpec],
    oracle_bin: &str,
    virtual_fs: bool,
) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let custom_tools: Vec<&ToolSpec> = if virtual_fs {
        tools
            .iter()
            .filter(|t| !t.name.starts_with("vfs_"))
            .collect()
    } else {
        tools.iter().collect()
    };

    let mut instructions_md = String::new();
    let trimmed = system_prompt.trim();
    if !trimmed.is_empty() {
        instructions_md.push_str(trimmed);
        instructions_md.push_str("\n\n");
    }

    if !virtual_fs || !custom_tools.is_empty() {
        instructions_md.push_str("## Environment Oracle\n\n");
        instructions_md.push_str(
            "External capabilities in this workspace are provided through the local Oracle CLI.\n",
        );
        instructions_md.push_str(&format!(
            "Invoke a tool by running `{oracle_bin} --tool <name> --args '<json>'`.\n"
        ));
        instructions_md
            .push_str("Full JSON schemas are stored in `.oracle/schemas/<name>.json`.\n");

        if !custom_tools.is_empty() {
            instructions_md.push_str("\n### Available Oracle Tools\n\n");
            for tool in custom_tools {
                instructions_md.push_str(&format!(
                    "- `{}`: {}\n",
                    tool.name,
                    tool.description.trim()
                ));
                let schema_path = format!(".oracle/schemas/{}.json", sanitize_filename(&tool.name));
                let schema_json = serde_json::to_string_pretty(&tool.input_schema)
                    .unwrap_or_else(|_| "{}".to_string());
                files.insert(schema_path, schema_json);
            }
        }
    }

    if !instructions_md.is_empty() {
        files.insert(
            guest_kind.instruction_filename().to_string(),
            instructions_md,
        );
    }
    files
}

/// Writes materialized workspace files (`CLAUDE.md`/`AGENTS.md` and
/// `.oracle/schemas/*.json`) into `workspace_dir`, creating parent directories.
pub fn write_workspace_files(
    workspace_dir: &Path,
    files: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    std::fs::create_dir_all(workspace_dir)?;
    for (rel_path, content) in files {
        let full_path = workspace_dir.join(rel_path);
        safe_fs::atomic_write_file(Some(workspace_dir), &full_path, content.as_bytes(), 0o644)?;
    }
    Ok(())
}

/// Encodes a workspace path into Claude Code's native `.claude/projects/<dir>`
/// directory slug (replacing path separators and non-alphanumeric chars with `-`).
pub fn encode_claude_project_dir(workspace_dir: &Path) -> String {
    let raw = workspace_dir.to_string_lossy();
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Resolves the native Claude Code session transcript `.jsonl` path inside an
/// isolated vat home directory.
pub fn session_jsonl_path(home_dir: &Path, workspace_dir: &Path, session_id: &str) -> PathBuf {
    home_dir
        .join(".claude")
        .join("projects")
        .join(encode_claude_project_dir(workspace_dir))
        .join(format!("{session_id}.jsonl"))
}

/// Root directory where Codex CLI persists session rollout JSONL logs inside an
/// isolated vat home directory (`$CODEX_HOME/sessions`).
pub fn codex_sessions_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".codex").join("sessions")
}

/// Deterministic native Codex rollout JSONL path used for cold-replay
/// materialization or mock guests inside an isolated vat home directory.
pub fn codex_rollout_path(home_dir: &Path, session_id: &str) -> PathBuf {
    codex_sessions_dir(home_dir)
        .join("2026")
        .join("01")
        .join("01")
        .join(format!("rollout-2026-01-01T00-00-00-{session_id}.jsonl"))
}

/// Scans `<home>/.codex/sessions` recursively for a Codex rollout JSONL file.
/// Prefers an exact `*-<session_id>.jsonl` match; if real `codex exec` created
/// a fresh thread ID inside this isolated Vat, returns the newest rollout file.
pub fn find_codex_rollout_file(home_dir: &Path, session_id: &str) -> Option<PathBuf> {
    let root = codex_sessions_dir(home_dir);
    if !root.exists() {
        return None;
    }
    let mut candidates = Vec::new();
    collect_rollout_files(&root, &mut candidates);
    if candidates.is_empty() {
        return None;
    }

    let suffix = format!("-{session_id}.jsonl");
    if let Some(exact) = candidates.iter().find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.ends_with(&suffix))
    }) {
        return Some(exact.clone());
    }

    // Fall back to the lexicographically newest rollout file (timestamps sort chronologically).
    candidates.sort();
    candidates.pop()
}

fn collect_rollout_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut visited = 0usize;
    collect_rollout_files_bounded(dir, 0, &mut visited, out);
}

fn collect_rollout_files_bounded(
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > safe_fs::MAX_WALK_DEPTH || *visited >= safe_fs::MAX_WALK_ENTRIES {
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *visited >= safe_fs::MAX_WALK_ENTRIES {
            break;
        }
        *visited += 1;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_dir() {
            collect_rollout_files_bounded(&path, depth + 1, visited, out);
        } else if ft.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("rollout-") && name.ends_with(".jsonl"))
        {
            out.push(path);
        }
    }
}

/// Root directory where Antigravity CLI stores settings, tokens, and session
/// artifacts inside an isolated vat home directory (`~/.gemini/antigravity-cli`).
pub fn antigravity_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".gemini").join("antigravity-cli")
}

/// Deterministic local stream-json transcript path captured for an Antigravity
/// CLI session inside its isolated vat home directory.
pub fn antigravity_transcript_path(home_dir: &Path, session_id: &str) -> PathBuf {
    antigravity_dir(home_dir)
        .join("transcripts")
        .join(format!("{session_id}.jsonl"))
}

/// Resolves the canonical session transcript path for the given guest kind.
pub fn session_file_path_for_guest(
    guest_kind: GuestKind,
    home_dir: &Path,
    workspace_dir: &Path,
    session_id: &str,
) -> PathBuf {
    match guest_kind {
        GuestKind::Codex => find_codex_rollout_file(home_dir, session_id)
            .unwrap_or_else(|| codex_rollout_path(home_dir, session_id)),
        GuestKind::Antigravity => antigravity_transcript_path(home_dir, session_id),
        GuestKind::Auto | GuestKind::Claude => {
            session_jsonl_path(home_dir, workspace_dir, session_id)
        }
    }
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn materializes_claude_md_and_schema_files() {
        let tools = vec![ToolSpec {
            name: "fs/read".to_string(),
            description: "Read a file from downstream host".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        }];

        let files = materialize_workspace("Follow strict Rust style.", &tools, "vat-oracle");
        let md = files.get("CLAUDE.md").expect("CLAUDE.md present");
        assert!(md.contains("Follow strict Rust style."));
        assert!(md.contains("`fs/read`"));
        assert!(md.contains("vat-oracle --tool <name>"));

        let schema = files
            .get(".oracle/schemas/fs_read.json")
            .expect("sanitized schema file present");
        assert!(schema.contains("\"required\""));
    }

    #[test]
    fn materializes_agents_md_and_discovers_codex_rollout() {
        assert_eq!(GuestKind::Auto.resolve("codex"), GuestKind::Codex);
        assert_eq!(
            GuestKind::Auto.resolve("/mnt/rootfs/usr/local/bin/codex"),
            GuestKind::Codex
        );
        assert_eq!(GuestKind::Auto.resolve("claude"), GuestKind::Claude);
        assert_eq!(GuestKind::Codex.instruction_filename(), "AGENTS.md");

        let tools = vec![ToolSpec {
            name: "db.query".to_string(),
            description: "Run SQL query".to_string(),
            input_schema: json!({"type": "object"}),
        }];
        let files = materialize_workspace_for_guest(
            GuestKind::Codex,
            "Use concise replies.",
            &tools,
            "vat-oracle",
        );
        assert!(files.contains_key("AGENTS.md"));
        assert!(!files.contains_key("CLAUDE.md"));
        assert!(files.contains_key(".oracle/schemas/db_query.json"));

        let home = std::env::temp_dir().join(format!("vat-codex-home-{}", Uuid::new_v4().simple()));
        let rollout_dir = codex_sessions_dir(&home).join("2026").join("12").join("16");
        std::fs::create_dir_all(&rollout_dir).unwrap();
        let file = rollout_dir.join("rollout-2026-12-16T22-00-00-thread-abc.jsonl");
        std::fs::write(&file, "{}\n").unwrap();

        assert_eq!(
            find_codex_rollout_file(&home, "thread-abc"),
            Some(file.clone())
        );
        assert_eq!(find_codex_rollout_file(&home, "other-id"), Some(file));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn resolves_antigravity_and_materializes_agents_md() {
        assert_eq!(GuestKind::Auto.resolve("agy"), GuestKind::Antigravity);
        assert_eq!(
            GuestKind::Auto.resolve("/usr/local/bin/antigravity"),
            GuestKind::Antigravity
        );
        assert!(GuestKind::Antigravity.is_antigravity());
        assert_eq!(GuestKind::Antigravity.as_str(), "antigravity");
        assert_eq!(GuestKind::Antigravity.instruction_filename(), "AGENTS.md");

        let files = materialize_workspace_for_guest(
            GuestKind::Antigravity,
            "Answer concisely.",
            &[],
            "vat-oracle",
        );
        assert!(files.contains_key("AGENTS.md"));
        assert!(!files.contains_key("CLAUDE.md"));

        let home = Path::new("/tmp/vat/home");
        let ws = Path::new("/tmp/vat/workspace");
        assert_eq!(
            session_file_path_for_guest(GuestKind::Antigravity, home, ws, "conv-123"),
            PathBuf::from("/tmp/vat/home/.gemini/antigravity-cli/transcripts/conv-123.jsonl")
        );
    }

    #[test]
    fn encodes_claude_project_dir_and_session_path() {
        let home = Path::new("/tmp/vat/home");
        let ws = Path::new("/tmp/vat/workspace");
        assert_eq!(encode_claude_project_dir(ws), "-tmp-vat-workspace");
        assert_eq!(
            session_jsonl_path(home, ws, "sess-123"),
            PathBuf::from("/tmp/vat/home/.claude/projects/-tmp-vat-workspace/sess-123.jsonl")
        );
    }
}
