//! What Solana's own code says about the bytes of a signed transaction.
//!
//! Two crates, the two a validator runs on an incoming transaction:
//!
//! - `agave-transaction-view` 10.1.0:
//!   `SanitizedTransactionView::try_new_sanitized` parses the bytes and
//!   applies the sanitize rules.
//! - `solana-signature` 3.6.0: `Signature::verify`, for one signature.
//!
//! The signature checker verifies one signature, the owner's. So this module
//! asks Solana about that one signature only: section 7 of
//! spec/signature-checker.md, "compare like with like".

use agave_transaction_view::{
    transaction_version::TransactionVersion, transaction_view::SanitizedTransactionView,
};

/// Solana's answer for one transaction and one owner key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The parser accepts the bytes, the owner is one of the signer keys and
    /// its signature verifies. This is "Solana accepts" in the note.
    Accepts,
    /// The parser rejects the bytes.
    ParserRejects,
    /// The parser accepts the bytes and the owner is a signer key. Its
    /// signature does not verify.
    OwnerSignatureFails,
    /// The parser accepts the bytes. The owner is not one of the signer
    /// keys, so there is no signature of the owner to verify.
    OwnerNotASigner,
}

impl Answer {
    /// The word the vector files use.
    pub fn word(self) -> &'static str {
        match self {
            Answer::Accepts => "accepts",
            Answer::ParserRejects => "parser-rejects",
            Answer::OwnerSignatureFails => "owner-signature-fails",
            Answer::OwnerNotASigner => "owner-not-a-signer",
        }
    }
}

/// The answer, and what else of the parsed transaction the explanations
/// need.
#[derive(Clone, Copy, Debug)]
pub struct View {
    pub answer: Answer,
    /// True if every signature of the transaction verifies against its key.
    /// A validator drops a transaction where this is false.
    pub all_signatures_verify: bool,
    /// True if the parser read a version 0 transaction with at least one
    /// address table lookup.
    pub has_lookups: bool,
    /// True if the parser read the bytes as a Transaction V1.
    pub is_v1: bool,
}

/// Asks Solana about `signed_tx` and `owner`.
///
/// If the owner's key is at several signer positions, the first counts, as
/// in section 4 of the note.
pub fn ask(owner: &[u8; 32], signed_tx: &[u8]) -> View {
    let view = match SanitizedTransactionView::try_new_sanitized(signed_tx) {
        Ok(view) => view,
        Err(_) => {
            return View {
                answer: Answer::ParserRejects,
                all_signatures_verify: false,
                has_lookups: false,
                is_v1: false,
            }
        }
    };
    let message = view.message_data();
    let signer_count = usize::from(view.num_required_signatures());
    let keys = view.static_account_keys();
    let signatures = view.signatures();
    let owner_index = keys
        .iter()
        .take(signer_count)
        .position(|key| key.as_ref() == &owner[..]);
    let answer = match owner_index {
        None => Answer::OwnerNotASigner,
        Some(index) if signatures[index].verify(owner, message) => Answer::Accepts,
        Some(_) => Answer::OwnerSignatureFails,
    };
    View {
        answer,
        all_signatures_verify: signatures
            .iter()
            .zip(keys)
            .all(|(signature, key)| signature.verify(key.as_ref(), message)),
        has_lookups: view.num_address_table_lookups() > 0,
        is_v1: matches!(view.version(), TransactionVersion::V1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_garbage_do_not_parse() {
        assert_eq!(ask(&[0u8; 32], &[]).answer, Answer::ParserRejects);
        assert_eq!(ask(&[0u8; 32], &[1, 2, 3]).answer, Answer::ParserRejects);
        assert_eq!(ask(&[0u8; 32], &[0x81; 965]).answer, Answer::ParserRejects);
    }
}
