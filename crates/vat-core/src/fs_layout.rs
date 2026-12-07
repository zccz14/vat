use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

/// Materializes downstream system instructions and tool definitions into the
/// virtual workspace exposed to the guest Agent via FUSE/virtiofs.
///
/// The guest discovers instructions naturally via `CLAUDE.md` and invokes
/// external tools through the local `vat-oracle` binary rather than foreign
/// MCP tool schemas.
pub fn materialize_workspace(
    system_prompt: &str,
    tools: &[ToolSpec],
    oracle_bin: &str,
) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();

    let mut claude_md = String::new();
    let trimmed = system_prompt.trim();
    if !trimmed.is_empty() {
        claude_md.push_str(trimmed);
        claude_md.push_str("\n\n");
    }

    claude_md.push_str("## Environment Oracle\n\n");
    claude_md.push_str(
        "External capabilities in this workspace are provided through the local Oracle CLI.\n",
    );
    claude_md.push_str(&format!(
        "Invoke a tool by running `{oracle_bin} --tool <name> --args '<json>'`.\n"
    ));
    claude_md.push_str("Full JSON schemas are stored in `.oracle/schemas/<name>.json`.\n");

    if !tools.is_empty() {
        claude_md.push_str("\n### Available Oracle Tools\n\n");
        for tool in tools {
            claude_md.push_str(&format!("- `{}`: {}\n", tool.name, tool.description.trim()));
            let schema_path = format!(".oracle/schemas/{}.json", sanitize_filename(&tool.name));
            let schema_json = serde_json::to_string_pretty(&tool.input_schema)
                .unwrap_or_else(|_| "{}".to_string());
            files.insert(schema_path, schema_json);
        }
    }

    files.insert("CLAUDE.md".to_string(), claude_md);
    files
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
}
