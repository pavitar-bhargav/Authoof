//! PostgreSQL schema and row-level security extraction.

mod predicate;
mod split;
mod statements;

pub(crate) use statements::{
    FunctionChange, PolicyChange, SqlExtraction, TableDelta, extract_file,
};
