#![forbid(unsafe_code)]
//! Binary entrypoint for the System-1 Decision CLI (`decide`).

mod cli;
mod cli_io;
mod cli_v2;
mod cli_v21;

use std::process::ExitCode;

use clap::Parser as _;
use serde_json::json;

fn main() -> ExitCode {
    let parsed = cli::Cli::parse();
    let fail_closed_stderr_only = matches!(
        parsed.command,
        cli::Commands::RerankEngram { .. } | cli::Commands::Extract(_)
    );
    match cli::execute_cli(&parsed, None) {
        Ok((payload, code)) => {
            println!("{}", cli_io::format_json(&payload, parsed.compact));
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            let payload = json!({ "ok": false, "error": err });
            let formatted = cli_io::format_json(&payload, parsed.compact);
            if fail_closed_stderr_only {
                eprintln!("{formatted}");
            } else {
                println!("{formatted}");
            }
            ExitCode::FAILURE
        }
    }
}
