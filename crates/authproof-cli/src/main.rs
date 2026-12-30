//! Command-line entry point for `authoof`.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod baseline;
mod bundle;
mod cli;
mod commands;
mod config;
mod diff;
mod error;
mod fs_safety;
mod git;
mod init;
mod keys;
mod mcp;
mod output;
mod pipeline;
mod regen_plan;
mod regen_tests;
mod render;
mod rules;
mod setup_agent;

use std::process::ExitCode;

use clap::Parser;
use cli::Cli;
use output::stderr_line;
use render::human::render_error;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match commands::run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            stderr_line(render_error(&error).trim_end());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use crate::cli::Cli;

    #[test]
    fn version_identifies_the_binary() {
        let version = Cli::command().render_version();

        assert!(version.starts_with("authoof "));
        assert!(version.contains(env!("CARGO_PKG_VERSION")));
    }
}
