#![forbid(unsafe_code)]
//! Binary entrypoint for the System-1 Decision CLI (`decide`).

mod cli;
mod cli_io;

use std::process::ExitCode;

use clap::Parser as _;
use serde_json::json;

fn main() -> ExitCode {
    let parsed = cli::Cli::parse();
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
            eprintln!("{}", cli_io::format_json(&payload, parsed.compact));
            ExitCode::FAILURE
        }
    }
}
