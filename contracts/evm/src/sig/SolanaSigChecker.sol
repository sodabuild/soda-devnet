// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISignatureChecker} from "../interfaces/ISignatureChecker.sol";
import {Ed25519} from "./Ed25519.sol";
import {SolanaMessage} from "./SolanaMessage.sol";

/// @title SolanaSigChecker
/// @notice The signature checker of spec/signature-checker.md. It answers
/// one question: did this Solana key sign this Solana transaction, and what
/// is the hash of the memo in it?
///
/// It has no storage, no constructor arguments, no owner and no settings. It
/// emits nothing. The only call it makes is to the modexp precompile
/// (address 5), from the ed25519 code. The same input always gives the same
/// result.
///
/// Its address is part of every account address, and it cannot be changed
/// after deployment. A change to this file, to `SolanaMessage.sol`, to
/// `Ed25519.sol`, to the two library commits they import or to the compiler
/// settings moves every account address.
///
/// Not audited. Every transaction it has been tested on is synthetic: no
/// transaction signed by a real wallet has been recorded yet.
///
/// WHAT IT CHECKS
///
///   Rules 1 to 18   `SolanaMessage.parse`: the bytes are a legacy or version
///                   0 transaction of at most 964 bytes, with exactly one
///                   Memo instruction and, beside it, at most one
///                   ComputeBudget instruction of each of the four kinds.
///   Rule 19         `SolanaMessage.signerIndex`: `owner` is one of the
///                   signer keys.
///   Rule 20         `Ed25519.verify`: the owner's signature over the
///                   message is valid under the rule Solana applies to
///                   transaction signatures, and the owner key is not one
///                   the ed25519 code refuses.
///
/// The first rule that fails decides the error. The order is fixed by the
/// note and listed in `SolanaMessage.sol`.
///
/// WHAT IT DOES NOT CHECK
///
/// That the transaction was sent, included or finalized. The other
/// signatures. The recent blockhash. What the memo says. Section 8 of the
/// note has the full list.
///
/// MEMORY
///
/// `Ed25519.verify` works in the memory above the free memory pointer and
/// promises this: on return the pointer is where it was, and every byte
/// below it is unchanged. Memory at the pointer and above is unspecified.
///
/// `check` is written so that it does not lean on more than that:
///
///   - Before the call, the only memory this contract has allocated is the
///     `Parsed` struct, five words below the pointer.
///   - The two hashes are computed before the call and are on the stack. So
///     are the two halves of the signature.
///   - After the call nothing is read from memory. The answer of the call
///     and the two hashes on the stack are all that is used.
///
/// So no result of `check` depends on what the signature check leaves in
/// memory. test/sig/SolanaSigCheckerMemory.t.sol runs the same steps from
/// frames whose memory is in many states and checks that the results and
/// the parsed offsets are the same.
contract SolanaSigChecker is ISignatureChecker {
    /// @inheritdoc ISignatureChecker
    function check(bytes32 owner, bytes calldata signedTx) external view returns (bytes32 memoHash, bytes32 txHash) {
        return _check(owner, signedTx);
    }

    /// The whole check. Internal so that a test contract can run it from a
    /// frame whose memory it has prepared.
    function _check(bytes32 owner, bytes calldata signedTx) internal view returns (bytes32 memoHash, bytes32 txHash) {
        // Rules 1 to 18.
        SolanaMessage.Parsed memory parsed = SolanaMessage.parse(signedTx);
        // Rule 19. Signature i belongs to signer key i.
        uint256 signatureAt = 1 + 64 * SolanaMessage.signerIndex(signedTx, parsed, owner);

        // The two results, taken before the signature check. See "Memory".
        memoHash = keccak256(signedTx[parsed.memoStart:parsed.memoStart + parsed.memoLength]);
        txHash = keccak256(signedTx);

        // Rule 20. The signature is R, 32 bytes, then S, 32 bytes. The
        // signed bytes are the message: everything after the signatures.
        bytes32 r = bytes32(signedTx[signatureAt:signatureAt + 32]);
        bytes32 s = bytes32(signedTx[signatureAt + 32:signatureAt + 64]);
        if (!Ed25519.verify(owner, r, s, signedTx[parsed.messageStart:])) revert BadSignature();
    }
}
