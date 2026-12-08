//! Mode `tx`: the vectors of `vectors/signed-tx.json` against Solana's own
//! code and against the checker's rules written a second time.
//!
//! For each vector the file states three things, and this mode checks each:
//!
//! - `solana`: what Solana's parser and signature check say about the bytes.
//!   Compared with `solana::ask`, which runs `agave-transaction-view` 10.1.0
//!   and `solana-signature` 3.6.0.
//! - `expected`, with `memoHash` and `txHash`: what the signature checker
//!   must return. Compared with `reference::check`.
//! - `stricterThanSolana`: for a vector the checker rejects and Solana
//!   accepts, the rule of the note that explains it. Compared with
//!   `reference::stricter_rule`.
//!
//! And the one thing that must never happen: a vector the checker accepts
//! and Solana rejects.

use crate::{
    reference::{self, Accepted, Error},
    solana::{self, Answer},
    vectors, Report,
};
use serde_json::Value;
use std::path::Path;

/// The checker's result as the files write it.
pub fn expected_word(result: &Result<Accepted, Error>) -> &'static str {
    match result {
        Ok(_) => "accept",
        Err(error) => error.name(),
    }
}

pub fn hex0x(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{digits}")
}

fn key32(case: &Value, field: &str) -> Result<[u8; 32], String> {
    vectors::hex(case, field)?
        .try_into()
        .map_err(|_| format!("`{field}` is not 32 bytes"))
}

/// One row of the list this mode prints: a vector the checker rejects and
/// Solana accepts.
struct Stricter {
    name: String,
    error: &'static str,
    rule: String,
}

/// Checks one vector. Returns the number of mismatches, the row for the list
/// if the checker is stricter than Solana here, Solana's answer, whether the
/// checker accepts, and whether Solana accepts the owner's signature while
/// another signature of the transaction does not verify.
fn check_case(case: &Value) -> Result<(usize, Option<Stricter>, Answer, bool, bool), String> {
    let name = vectors::string(case, "name")?;
    let at = |e: String| format!("{name}: {e}");
    let owner = key32(case, "owner").map_err(at)?;
    let signed_tx = vectors::hex(case, "signedTx").map_err(at)?;
    let expected = vectors::string(case, "expected").map_err(at)?;
    let stated_solana = vectors::string(case, "solana").map_err(at)?;
    let stated_accepts = vectors::boolean(case, "solanaAccepts").map_err(at)?;
    let stated_rule = case["stricterThanSolana"].as_str();

    let view = solana::ask(&owner, &signed_tx);
    let result = reference::check(&owner, &signed_tx);
    let accepted = result.is_ok();
    let solana_accepts = view.answer == Answer::Accepts;
    let mut problems: Vec<String> = Vec::new();
    let mut wrong = |message: String| problems.push(format!("MISMATCH {name}: {message}"));

    if stated_solana != view.answer.word() {
        wrong(format!(
            "the file says solana = {stated_solana}, Solana's code says {}",
            view.answer.word()
        ));
    }
    if stated_accepts != solana_accepts {
        wrong(format!(
            "the file says solanaAccepts = {stated_accepts}, Solana's code says {solana_accepts}"
        ));
    }
    if expected != expected_word(&result) {
        wrong(format!(
            "the file expects {expected}, the rules written in Rust give {}",
            expected_word(&result)
        ));
    }
    if let Ok(hashes) = &result {
        for (field, hash) in [("memoHash", hashes.memo_hash), ("txHash", hashes.tx_hash)] {
            if case[field].as_str() != Some(hex0x(&hash).as_str()) {
                wrong(format!("the file's {field} is not {}", hex0x(&hash)));
            }
        }
    }
    // The requirement: whenever the checker accepts, Solana accepts.
    if (accepted || expected == "accept") && !solana_accepts {
        wrong(format!(
            "UNSAFE: the checker accepts what Solana rejects ({})",
            view.answer.word()
        ));
    }

    // The other direction must be explained by a rule of the note.
    let mut stricter = None;
    match &result {
        Err(error) if solana_accepts => {
            match reference::stricter_rule(*error, &owner, &signed_tx, view.has_lookups, view.is_v1) {
                Some(rule) => {
                    if stated_rule != Some(rule) {
                        wrong(format!(
                            "the file says stricterThanSolana = {stated_rule:?}, the rule is {rule:?}"
                        ));
                    }
                    stricter = Some(Stricter {
                        name: name.to_string(),
                        error: error.name(),
                        rule: rule.to_string(),
                    });
                }
                None => wrong(format!(
                    "the checker rejects with {} and Solana accepts, and no rule of the note explains it",
                    error.name()
                )),
            }
        }
        _ => {
            if let Some(rule) = stated_rule {
                wrong(format!(
                    "the file says stricterThanSolana = {rule:?}, but this is not a vector the checker rejects and Solana accepts"
                ));
            }
        }
    }
    for problem in &problems {
        eprintln!("{problem}");
    }
    let dropped = solana_accepts && !view.all_signatures_verify;
    Ok((problems.len(), stricter, view.answer, accepted, dropped))
}

/// Checks every vector of the file.
pub fn check_file(path: &Path) -> Result<Report, String> {
    let json = vectors::read(path)?;
    let file = path.display().to_string();
    let cases = vectors::array(&json, &file, "cases")?;
    if json["count"].as_u64() != Some(cases.len() as u64) {
        return Err(format!("{file}: `count` is not the number of cases"));
    }

    let mut report = Report {
        checked: 0,
        mismatches: 0,
    };
    let mut stricter = Vec::new();
    let mut accepted = 0;
    let mut by_answer = [0usize; 4];
    let mut dropped = 0;
    for case in cases {
        let (mismatches, row, answer, checker_accepts, other_signature_bad) = check_case(case)?;
        dropped += usize::from(other_signature_bad);
        report.checked += 1;
        report.mismatches += mismatches;
        accepted += usize::from(checker_accepts);
        by_answer[answer as usize] += 1;
        stricter.extend(row);
    }

    println!("{} vectors", cases.len());
    println!("  the checker accepts {accepted}, and Solana accepts every one of them");
    println!(
        "  Solana: accepts {}, parser rejects {}, owner's signature fails {}, owner is not a signer {}",
        by_answer[Answer::Accepts as usize],
        by_answer[Answer::ParserRejects as usize],
        by_answer[Answer::OwnerSignatureFails as usize],
        by_answer[Answer::OwnerNotASigner as usize],
    );
    println!(
        "  of those Solana accepts, {dropped} carry another signature that does not verify: a validator drops them"
    );
    println!(
        "  the checker rejects and Solana accepts: {}. Each with the rule that explains it:",
        stricter.len()
    );
    for row in &stricter {
        println!("    {:<40} {:<24} rule {}", row.name, row.error, row.rule);
    }
    Ok(report)
}

/// Entry point of the mode. `arguments` is what follows `tx`.
pub fn run(arguments: &[String]) -> Result<Report, String> {
    match arguments {
        [file] => check_file(Path::new(file)),
        _ => Err(String::from(
            "tx takes one argument: the file vectors/signed-tx.json",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The committed vector file, read from the repository.
    #[test]
    fn the_committed_vectors_match_solana_and_the_rules() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/signed-tx.json");
        let report = check_file(&path).unwrap();
        assert_eq!(report.mismatches, 0);
        assert_eq!(report.checked, 143);
    }

    /// A file that expects the checker to accept what Solana rejects is
    /// refused, whatever else it says.
    #[test]
    fn an_unsafe_expectation_is_a_mismatch() {
        let case = json!({"name": "t", "owner": format!("0x{}", "00".repeat(32)), "signedTx": "0x",
            "expected": "accept", "solana": "parser-rejects", "solanaAccepts": false});
        let (mismatches, _, answer, accepted, _) = check_case(&case).unwrap();
        assert!(
            mismatches >= 2,
            "the expected result is wrong, and it is unsafe"
        );
        assert_eq!(answer, Answer::ParserRejects);
        assert!(!accepted);
    }

    #[test]
    fn a_wrong_solana_answer_is_a_mismatch() {
        let case = json!({"name": "t", "owner": format!("0x{}", "00".repeat(32)), "signedTx": "0x",
            "expected": "TxTruncated", "solana": "accepts", "solanaAccepts": true});
        let (mismatches, ..) = check_case(&case).unwrap();
        assert_eq!(mismatches, 2);
    }
}
