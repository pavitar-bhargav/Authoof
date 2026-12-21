//! Ready-to-paste MCP registration and edit-hook snippets for coding agents.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::CliError;

const SERVER_NAME: &str = "authoof";
const CLAUDE_MCP_FILE: &str = ".mcp.json";
const CURSOR_MCP_FILE: &str = ".cursor/mcp.json";
const CLAUDE_SETTINGS_FILE: &str = ".claude/settings.json";

#[derive(Serialize)]
struct AgentSetup {
    claude_code: Snippet<McpConfig>,
    cursor: Snippet<McpConfig>,
    claude_code_post_tool_use_hook: Snippet<HookConfig>,
}

#[derive(Serialize)]
struct Snippet<T> {
    file: &'static str,
    config: T,
}

#[derive(Serialize)]
struct McpConfig {
    #[serde(rename = "mcpServers")]
    mcp_servers: BTreeMap<String, McpServer>,
}

#[derive(Serialize)]
struct McpServer {
    command: String,
    args: Vec<String>,
}

#[derive(Serialize)]
struct HookConfig {
    hooks: HookMatchers,
}

#[derive(Serialize)]
struct HookMatchers {
    #[serde(rename = "PostToolUse")]
    post_tool_use: Vec<HookMatcher>,
}

#[derive(Serialize)]
struct HookMatcher {
    matcher: &'static str,
    hooks: Vec<HookCommand>,
}

#[derive(Serialize)]
struct HookCommand {
    #[serde(rename = "type")]
    kind: &'static str,
    command: String,
}

/// Render the agent setup snippets as pretty-printed JSON.
pub fn render(root: &Path) -> Result<String, CliError> {
    crate::config::validate_root(root)?;
    let absolute = fs::canonicalize(root).map_err(|source| CliError::PathIo {
        path: root.to_path_buf(),
        source,
    })?;
    let root_text = absolute.to_string_lossy().into_owned();

    let mcp_config = || McpConfig {
        mcp_servers: BTreeMap::from([(
            SERVER_NAME.to_owned(),
            McpServer {
                command: "authoof".to_owned(),
                args: vec!["mcp".to_owned(), "--root".to_owned(), root_text.clone()],
            },
        )]),
    };
    let hook = HookConfig {
        hooks: HookMatchers {
            post_tool_use: vec![HookMatcher {
                matcher: "Edit|Write|MultiEdit",
                hooks: vec![HookCommand {
                    kind: "command",
                    command: format!("authoof check {} --cache", shell_quote(&root_text)),
                }],
            }],
        },
    };
    let document = AgentSetup {
        claude_code: Snippet {
            file: CLAUDE_MCP_FILE,
            config: mcp_config(),
        },
        cursor: Snippet {
            file: CURSOR_MCP_FILE,
            config: mcp_config(),
        },
        claude_code_post_tool_use_hook: Snippet {
            file: CLAUDE_SETTINGS_FILE,
            config: hook,
        },
    };
    serde_json::to_string_pretty(&document).map_err(|error| CliError::Serialization {
        message: error.to_string(),
    })
}

fn shell_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\\''"))
}
