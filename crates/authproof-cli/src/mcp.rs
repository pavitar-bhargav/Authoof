//! Minimal stdio MCP server speaking newline-delimited JSON-RPC 2.0.
//!
//! Responses are written only to `stdout`; diagnostics go strictly to `stderr`
//! so MCP clients always receive clean JSON-RPC frames.

mod tools;

use std::io::{self, BufRead, Write};
use std::path::Path;

use authproof_smt::IrCache;
use serde_json::{Value, json};

use crate::output::stderr_line;
use tools::{ServerState, ToolError};

const LATEST_PROTOCOL_VERSION: &str = "2025-06-18";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// Serve MCP JSON-RPC 2.0 requests over stdin/stdout until stdin closes.
///
/// Returns the process exit code: `0` on clean EOF, `1` on transport failure.
pub fn serve(root: &Path, config_path: &Path, timeout_ms: u64) -> u8 {
    let state = ServerState::new(
        root.to_path_buf(),
        config_path.to_path_buf(),
        timeout_ms,
        IrCache::new(),
    );
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = stdout.lock();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                stderr_line(&format!("authoof mcp: failed to read stdin: {error}"));
                return 1;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let Some(response) = handle_line(&line, &state) else {
            continue;
        };
        let serialized = match serde_json::to_string(&response) {
            Ok(serialized) => serialized,
            Err(error) => {
                stderr_line(&format!(
                    "authoof mcp: failed to serialize response: {error}"
                ));
                continue;
            }
        };
        if let Err(error) = writeln!(writer, "{serialized}").and_then(|()| writer.flush()) {
            stderr_line(&format!("authoof mcp: failed to write stdout: {error}"));
            return 1;
        }
    }
    0
}

fn handle_line(line: &str, state: &ServerState) -> Option<Value> {
    let message: Value = match serde_json::from_str(line) {
        Ok(message) => message,
        Err(error) => {
            return Some(error_response(
                &Value::Null,
                -32700,
                &format!("Parse error: {error}"),
            ));
        }
    };
    let Some(object) = message.as_object() else {
        return Some(error_response(
            &Value::Null,
            -32600,
            "Invalid Request: expected a JSON object",
        ));
    };
    let id = object.get("id").cloned();
    let is_notification = id.is_none();
    let response_id = id.unwrap_or(Value::Null);

    let Some(method) = object.get("method").and_then(Value::as_str) else {
        if is_notification {
            return None;
        }
        return Some(error_response(
            &response_id,
            -32600,
            "Invalid Request: `method` must be a string",
        ));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        if is_notification {
            return None;
        }
        return Some(error_response(
            &response_id,
            -32600,
            "Invalid Request: `jsonrpc` must be \"2.0\"",
        ));
    }
    if is_notification {
        if method != "notifications/initialized" {
            stderr_line(&format!("authoof mcp: ignoring notification `{method}`"));
        }
        return None;
    }

    let params = object.get("params");
    match method {
        "initialize" => Some(result_response(&response_id, &initialize_result(params))),
        "ping" => Some(result_response(&response_id, &json!({}))),
        "tools/list" => Some(result_response(
            &response_id,
            &json!({ "tools": tools::descriptions() }),
        )),
        "tools/call" => Some(call_tool(&response_id, params, state)),
        other => Some(error_response(
            &response_id,
            -32601,
            &format!("Method not found: {other}"),
        )),
    }
}

fn initialize_result(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|params| params.get("protocolVersion"))
        .and_then(Value::as_str);
    let protocol_version = requested
        .filter(|version| SUPPORTED_PROTOCOL_VERSIONS.contains(version))
        .unwrap_or(LATEST_PROTOCOL_VERSION);
    json!({
        "protocolVersion": protocol_version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": "authoof", "version": env!("CARGO_PKG_VERSION") }
    })
}

fn call_tool(id: &Value, params: Option<&Value>, state: &ServerState) -> Value {
    let Some(params) = params.and_then(Value::as_object) else {
        return error_response(id, -32602, "Invalid params: expected an object");
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, -32602, "Invalid params: missing tool `name`");
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => {
            return error_response(id, -32602, "Invalid params: `arguments` must be an object");
        }
    };
    match tools::call(state, name, &arguments) {
        Ok(payload) => {
            let text = match serde_json::to_string_pretty(&payload) {
                Ok(text) => text,
                Err(error) => {
                    stderr_line(&format!(
                        "authoof mcp: failed to serialize tool result: {error}"
                    ));
                    "{}".to_owned()
                }
            };
            result_response(
                id,
                &json!({
                    "content": [ { "type": "text", "text": text } ],
                    "isError": false
                }),
            )
        }
        Err(ToolError::InvalidArguments(message)) => {
            error_response(id, -32602, &format!("Invalid params: {message}"))
        }
        Err(ToolError::Failed(message)) => result_response(
            id,
            &json!({
                "content": [ { "type": "text", "text": message } ],
                "isError": true
            }),
        ),
    }
}

fn result_response(id: &Value, result: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}
