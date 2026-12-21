//! Source locations for IR nodes and diagnostics.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// A half-open byte range in a source file paired with its 1-based line and column.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Path to the source file, relative to the analyzed project root when available.
    pub file: PathBuf,
    /// 1-based line number of the span start.
    pub line: usize,
    /// 1-based column number of the span start.
    pub column: usize,
    /// Inclusive byte offset where the span starts.
    pub byte_start: usize,
    /// Exclusive byte offset where the span ends.
    pub byte_end: usize,
}
