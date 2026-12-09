// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ISignatureChecker
/// @notice The call of the signature checker, as spec/signature-checker.md
/// defines it: did this Solana key sign this Solana transaction, and what is
/// the hash of the memo in it?
///
/// This file is an interface only. Both sides of the build may import it: the
/// checker under src/sig/, which is compiled without the IR pipeline, and the
/// contracts that call the checker, which are compiled with it.
///
/// The errors are part of the call. Each has no arguments. The number in
/// front of each is its rule in section 6 of the note. The first rule that
/// fails decides the error, in the order the note fixes.
interface ISignatureChecker {
    /// Rule 1. The signed transaction is longer than 964 bytes.
    error TxTooLarge();
    /// Rule 2. A field would run past the end of the bytes. Covers empty
    /// input.
    error TxTruncated();
    /// Rules 3 and 5. The first byte has its top bit set, or the first byte
    /// of the message has its top bit set and is not 0x80. Only legacy and
    /// version 0 transactions are accepted.
    error UnsupportedVersion();
    /// Rule 4. The signature count is zero.
    error NoSignatures();
    /// Rule 6. `num_required_signatures` differs from the signature count.
    error SignatureCountMismatch();
    /// Rules 7, 9 and 10. The three header counts do not fit each other or
    /// the key count.
    error BadHeader();
    /// Rule 8. The key count is zero, or its top bit is set.
    error BadKeyCount();
    /// Rule 11. A length is not written in the one form the note allows.
    error BadCompactU16();
    /// Rule 12. An instruction's `program_id_index` is 0, or is the key
    /// count or more.
    error BadProgramIndex();
    /// Rule 13. An account index of an instruction is the key count or more.
    error BadAccountIndex();
    /// Rule 14a. An instruction is for a program that is neither the Memo
    /// program nor the ComputeBudget program.
    error InstructionNotAllowed();
    /// Rule 14b. A ComputeBudget instruction is not exactly one of its four
    /// forms.
    error BadComputeBudget();
    /// Rule 14c. A second ComputeBudget instruction of one kind.
    error DuplicateComputeBudget();
    /// Rule 15. A second Memo instruction.
    error MultipleMemos();
    /// Rule 16. No Memo instruction.
    error NoMemo();
    /// Rule 17. A version 0 transaction with an address table lookup.
    error LookupsNotAllowed();
    /// Rule 18. Bytes remain after the message.
    error TrailingBytes();
    /// Rule 19. `owner` is not one of the signer keys.
    error OwnerNotSigner();
    /// Rule 20. The owner's signature fails Solana's ed25519 rule, or the
    /// owner key is one the checker refuses.
    error BadSignature();

    /// @notice Reverts unless `signedTx` is a Solana transaction the note
    /// accepts and `owner` signed it.
    /// @param owner The owner's 32-byte Solana public key.
    /// @param signedTx The signed transaction, exactly as the wallet
    /// returned it.
    /// @return memoHash keccak256 of the data of the one Memo instruction.
    /// @return txHash keccak256 of all of `signedTx`.
    function check(bytes32 owner, bytes calldata signedTx) external view returns (bytes32 memoHash, bytes32 txHash);
}
