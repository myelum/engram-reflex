#![forbid(unsafe_code)]
//! Binary entrypoint for the System-1 Decision CLI (`decide`).

mod cli;
mod cli_io;

use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    let parsed = cli::Cli::parse();
    let (payload, code) = cli::execute_cli(&parsed, None);
    println!("{}", cli_io::format_json(&payload, parsed.compact));
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
