//! The Rust reference for the signature checker's tests. It runs Solana's own
//! code over the shared test vectors and fails if an expected result in a
//! vector file is not what Solana answers.
//!
//! ```text
//! sig-oracle ed25519 <folder>     the files of vectors/ed25519/
//! ```
//!
//! One mode per kind of check, each in its own module with one entry point,
//! `run(&[String]) -> Result<Report, String>`. To add a mode, for example the
//! transaction parser against `agave-transaction-view`, add a module with
//! that function and one line to `MODES`.

mod ed25519;
mod vectors;

use std::{env, process::ExitCode};

/// What a mode found.
pub struct Report {
    /// Expected results compared with Solana's answer.
    pub checked: usize,
    /// How many of them differ.
    pub mismatches: usize,
}

type Mode = fn(&[String]) -> Result<Report, String>;

/// Name, arguments, what it does, and the function that runs it.
const MODES: &[(&str, &str, &str, Mode)] = &[(
    "ed25519",
    "<folder>",
    "check the files of vectors/ed25519/ against solana-signature 3.6.0",
    ed25519::run,
)];

fn usage() -> String {
    let mut text = String::from("usage:\n");
    for (name, arguments, what, _) in MODES {
        text.push_str(&format!("  sig-oracle {name} {arguments}\n      {what}\n"));
    }
    text
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let Some((name, rest)) = arguments.split_first() else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };
    let Some((_, _, _, run)) = MODES.iter().find(|(mode, ..)| mode == name) else {
        eprint!("unknown mode: {name}\n{}", usage());
        return ExitCode::from(2);
    };
    match run(rest) {
        Ok(report) if report.mismatches == 0 => {
            println!("{} results checked, 0 mismatches", report.checked);
            ExitCode::SUCCESS
        }
        Ok(report) => {
            println!(
                "{} results checked, {} mismatches",
                report.checked, report.mismatches
            );
            ExitCode::FAILURE
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}
