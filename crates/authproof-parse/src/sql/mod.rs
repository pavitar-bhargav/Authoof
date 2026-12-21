//! PostgreSQL schema and row-level security extraction.

mod predicate;
mod split;
mod statements;

pub(crate) use statements::{SqlExtraction, TableDelta, extract_file};
