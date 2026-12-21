//! Command-line entry point for `authproof`.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use clap::Parser;

/// Deterministic authorization and tenant-isolation verifier.
#[derive(Debug, Parser)]
#[command(name = "authproof", version, arg_required_else_help = true)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::CommandFactory;

    #[test]
    fn version_identifies_the_binary() {
        let version = Cli::command().render_version();

        assert!(version.starts_with("authproof "));
        assert!(version.contains(env!("CARGO_PKG_VERSION")));
    }
}
