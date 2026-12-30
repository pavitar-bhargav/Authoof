//! PostgreSQL schema and row-level security extraction.

mod functions;
mod predicate;
mod split;
mod statements;

pub(crate) use functions::{FunctionChange, FunctionIdentity, args_may_overlap};
pub(crate) use statements::{PolicyChange, SqlExtraction, TableDelta, TableEvent, extract_file};
