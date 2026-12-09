// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISignatureChecker} from "../interfaces/ISignatureChecker.sol";

/// @title SolanaMessage
/// @notice Reads one signed Solana transaction, legacy or version 0, and
/// applies rules 1 to 19 of spec/signature-checker.md, section 6. Internal
/// library: its code becomes part of the contract that calls it. It makes no
/// call, reads no storage and emits nothing.
///
/// Not audited.
///
/// WHAT IT READS
///
/// The bytes as the note lays them out in section 1:
///
///   signature count, 1 byte             n, from 1 to 127
///   n signatures, 64 bytes each
///   the message, which the signers sign:
///     0x80                              version 0 only
///     num_required_signatures           1 byte
///     num_readonly_signed_accounts      1 byte
///     num_readonly_unsigned_accounts    1 byte
///     key count, 1 byte                 k
///     k account keys, 32 bytes each
///     recent blockhash, 32 bytes
///     instruction count                 compact-u16
///     the instructions
///     address table lookup count        version 0 only, 1 byte, must be 0
///
/// One instruction is: `program_id_index`, 1 byte; the number of account
/// indexes, compact-u16; that many one-byte indexes; the data length,
/// compact-u16; the data.
///
/// A compact-u16 is one byte below 0x80, or two bytes: the first with its
/// top bit set and the second from 0x01 to 0x7f, for the value
/// `(first & 0x7f) | (second << 7)`. No other form is accepted. This is the
/// rule of the validator's own parser.
///
/// THE ORDER OF CHECKS
///
/// The bytes are read once, from left to right. The first rule that fails
/// decides the error. The order is the one section 6 of the note fixes:
///
///    1. Rule 1, on the length alone.
///    2. Byte 0, the signature count: rule 2, then rules 3 and 4.
///    3. The signatures: rule 2 for the whole list.
///    4. Message byte 0: rule 2, then rule 5.
///    5. The three header bytes: rule 2 for all three, then rule 6, then
///       rule 7.
///    6. The key count: rule 2, then rules 8, 9 and 10.
///    7. The keys: rule 2 for the whole list.
///    8. The recent blockhash: rule 2.
///    9. The instruction count: rule 2, then rule 11.
///   10. Each instruction in turn:
///       a. `program_id_index`: rule 2, then rule 12.
///       b. The number of account indexes: rule 2, then rule 11.
///       c. The account indexes: rule 2 for the whole list, then rule 13
///          for each index.
///       d. The data length: rule 2, then rule 11.
///       e. The data: rule 2.
///       f. Rule 14a, then 14b, then 14c, then rule 15.
///   11. Rule 16.
///   12. Version 0 only, the lookup count: rule 2, then rule 17.
///   13. Rule 18.
///   14. Rule 19 (`signerIndex`).
///
/// Rule 20, the signature itself, is the caller's: `SolanaSigChecker`.
///
/// HOW THE BYTES ARE READ
///
/// Straight from calldata. Nothing is copied, and there is no assembly.
/// Every read of a byte, of a 32-byte key or of a piece of an index list
/// goes through Solidity's own checked calldata access, after this library's
/// own length check. So a mistake in a length check here could give a revert
/// without a named error. It could not give a read past the end of the
/// transaction that returns zero bytes.
///
/// The Memo program and the ComputeBudget program are recognised by the 32
/// bytes of the key an instruction names, for every instruction. Never by
/// the index. A key may sit at two positions of the key list.
///
/// MEMORY
///
/// `parse` returns one `Parsed` struct in memory, five words, allocated the
/// ordinary way. It holds offsets into the calldata and one count. Nothing
/// else is written to memory.
///
/// COMPILER SETTINGS
///
/// This file is under src/sig/ and is compiled with via_ir = false, like
/// the ed25519 code. See contracts/evm/foundry.toml.
library SolanaMessage {
    // A parser reverts at the first bad field, also inside its loops. The
    // lint below is about batches whose items should fail one by one.
    // forge-lint: disable-start(require-revert-in-loop)

    /// Rule 1: the longest signed transaction accepted, in bytes.
    uint256 internal constant MAX_TX_LENGTH = 964;

    /// The Memo program, MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr
    /// (spl-memo-interface 2.1.0, src/lib.rs, lines 15 to 17).
    bytes32 internal constant MEMO_PROGRAM = 0x054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d;

    /// The ComputeBudget program, ComputeBudget111111111111111111111111111111
    /// (solana-sdk-ids 3.1.0, src/lib.rs, lines 20 to 22).
    bytes32 internal constant COMPUTE_BUDGET_PROGRAM =
        0x0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000;

    /// The first data byte of the four kinds of ComputeBudget instruction
    /// (solana-compute-budget-interface 3.1.0, src/lib.rs, lines 24 to 38
    /// and 55 to 79). Kind 0 is a value Solana reserves and rejects.
    uint256 internal constant BUDGET_REQUEST_HEAP_FRAME = 1;
    uint256 internal constant BUDGET_SET_COMPUTE_UNIT_LIMIT = 2;
    uint256 internal constant BUDGET_SET_COMPUTE_UNIT_PRICE = 3;
    uint256 internal constant BUDGET_SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT = 4;
    /// The data length of a ComputeBudget instruction: the kind byte and a
    /// u32, or a u64 for `SetComputeUnitPrice`.
    uint256 internal constant BUDGET_DATA_LENGTH_U32 = 5;
    uint256 internal constant BUDGET_DATA_LENGTH_U64 = 9;

    /// For `_anyByteAtLeast`: 0x01, 0x7f and 0x80 in every byte of a word.
    uint256 private constant ONE_IN_EVERY_BYTE = 0x0101010101010101010101010101010101010101010101010101010101010101;
    uint256 private constant LOW_SEVEN_BITS_OF_EVERY_BYTE =
        0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f;
    uint256 private constant TOP_BIT_OF_EVERY_BYTE = 0x8080808080808080808080808080808080808080808080808080808080808080;

    /// In the `seen` bit set of `_instructions`: bit 0 is the Memo
    /// instruction. Bit 1 to bit 4 are the ComputeBudget kinds 1 to 4.
    uint256 private constant SEEN_MEMO = 1;

    /// What `parse` found. Every offset counts from the first byte of the
    /// signed transaction.
    struct Parsed {
        /// Where the message starts: 1 + 64 * signature count. The signers
        /// sign the bytes from here to the end.
        uint256 messageStart;
        /// `num_required_signatures`, equal to the signature count (rule 6).
        /// The first this-many account keys are the signers, and signature i
        /// belongs to key i.
        uint256 signerCount;
        /// Where account key 0 starts. Key j is at keysStart + 32 * j.
        uint256 keysStart;
        /// Where the data of the one Memo instruction starts.
        uint256 memoStart;
        /// The length of that data. It may be zero.
        uint256 memoLength;
    }

    /// @notice Reads `signedTx` to its end under rules 1 to 18 and reverts
    /// with the error of the first rule that fails.
    /// @param signedTx The signed transaction.
    /// @return parsed Where the message, the signer keys and the memo are.
    function parse(bytes calldata signedTx) internal pure returns (Parsed memory parsed) {
        // Rule 1.
        if (signedTx.length > MAX_TX_LENGTH) revert ISignatureChecker.TxTooLarge();

        // Byte 0, the signature count: rule 2, then rules 3 and 4.
        uint256 signatureCount = _byte(signedTx, 0);
        if (signatureCount & 0x80 != 0) revert ISignatureChecker.UnsupportedVersion();
        if (signatureCount == 0) revert ISignatureChecker.NoSignatures();
        // The signatures: rule 2 for the whole list.
        uint256 at = _skip(signedTx, 1, 64 * signatureCount);
        parsed.messageStart = at;

        // Message byte 0: rule 2, then rule 5. In a legacy message this
        // byte is the first byte of the header and is read again below.
        bool versionZero = false;
        uint256 first = _byte(signedTx, at);
        if (first & 0x80 != 0) {
            if (first != 0x80) revert ISignatureChecker.UnsupportedVersion();
            versionZero = true;
            at += 1;
        }

        // The header, the key count, the keys and the recent blockhash.
        uint256 keyCount;
        (at, keyCount) = _header(signedTx, at, signatureCount, parsed);

        // The instructions: rules 11 to 16.
        at = _instructions(signedTx, at, keyCount, parsed);

        // Version 0 only, the lookup count: rule 2, then rule 17. Any value
        // but zero is rejected, so the lookups themselves are never read.
        if (versionZero) {
            if (_byte(signedTx, at) != 0) revert ISignatureChecker.LookupsNotAllowed();
            at += 1;
        }

        // Rule 18.
        if (at != signedTx.length) revert ISignatureChecker.TrailingBytes();
    }

    /// @notice Rule 19: the place of `owner` among the signer keys.
    /// @param signedTx The signed transaction `parsed` was read from.
    /// @param parsed The result of `parse(signedTx)`.
    /// @param owner The 32-byte key to look for.
    /// @return index The first i below `parsed.signerCount` with key i equal
    /// to `owner`. The owner's signature is the 64 bytes at 1 + 64 * i.
    /// @dev Keys are compared as 32 raw bytes, in order. A key that appears
    /// only among the later keys, which do not sign, is not found. The key
    /// list may hold one key twice: the first position counts.
    function signerIndex(bytes calldata signedTx, Parsed memory parsed, bytes32 owner)
        internal
        pure
        returns (uint256 index)
    {
        uint256 signerCount = parsed.signerCount;
        uint256 keysStart = parsed.keysStart;
        for (index = 0; index < signerCount; ++index) {
            if (_word(signedTx, keysStart + 32 * index) == owner) return index;
        }
        revert ISignatureChecker.OwnerNotSigner();
    }

    // ----------------------------------------------------------- header

    /// The three header bytes at `at`, the key count, the keys and the
    /// recent blockhash: rules 6 to 10, and rule 2 for each field.
    /// Returns where the instruction count starts, and the key count.
    function _header(bytes calldata signedTx, uint256 at, uint256 signatureCount, Parsed memory parsed)
        private
        pure
        returns (uint256 next, uint256 keyCount)
    {
        // The header is one field of three bytes: rule 2 for all three,
        // then rule 6, then rule 7.
        next = _skip(signedTx, at, 3);
        uint256 signerCount = _byte(signedTx, at);
        uint256 readonlySigned = _byte(signedTx, at + 1);
        uint256 readonlyUnsigned = _byte(signedTx, at + 2);
        if (signerCount != signatureCount) revert ISignatureChecker.SignatureCountMismatch();
        if (readonlySigned >= signerCount) revert ISignatureChecker.BadHeader();
        parsed.signerCount = signerCount;

        // The key count: rule 2, then rules 8, 9 and 10.
        keyCount = _byte(signedTx, next);
        next += 1;
        if (keyCount == 0 || keyCount & 0x80 != 0) revert ISignatureChecker.BadKeyCount();
        if (keyCount < signerCount) revert ISignatureChecker.BadHeader();
        if (readonlyUnsigned > keyCount - signerCount) revert ISignatureChecker.BadHeader();

        // The keys, then the recent blockhash: rule 2 for each. Any 32
        // bytes pass as a key or as a blockhash.
        parsed.keysStart = next;
        next = _skip(signedTx, next, 32 * keyCount);
        next = _skip(signedTx, next, 32);
    }

    // ----------------------------------------------------- instructions

    /// The instruction count at `at` and every instruction: rules 11 to 16.
    /// Sets `parsed.memoStart` and `parsed.memoLength`. Returns where the
    /// instructions end.
    function _instructions(bytes calldata signedTx, uint256 at, uint256 keyCount, Parsed memory parsed)
        private
        pure
        returns (uint256 next)
    {
        uint256 count;
        (count, next) = _compactU16(signedTx, at);
        // Which instructions have been read so far. See SEEN_MEMO.
        uint256 seen = 0;
        for (uint256 i = 0; i < count; ++i) {
            (next, seen) = _instruction(signedTx, next, keyCount, seen, parsed);
        }
        // Rule 16.
        if (seen & SEEN_MEMO == 0) revert ISignatureChecker.NoMemo();
    }

    /// One instruction at `at`. It is read to its end first, under rules 2,
    /// 11, 12 and 13. Only then is it asked which program it is for: rules
    /// 14a, 14b, 14c and 15. So an instruction that is malformed and also
    /// not allowed gets the error for its form.
    /// Returns where the instruction ends, and `seen` with this one added.
    function _instruction(bytes calldata signedTx, uint256 at, uint256 keyCount, uint256 seen, Parsed memory parsed)
        private
        pure
        returns (uint256 next, uint256 seenAfter)
    {
        // a. `program_id_index`: rule 2, then rule 12. Key 0 pays the fee
        // and cannot be a program.
        uint256 programIndex = _byte(signedTx, at);
        if (programIndex == 0 || programIndex >= keyCount) revert ISignatureChecker.BadProgramIndex();

        // b. The number of account indexes: rule 2, then rule 11.
        uint256 accountCount;
        (accountCount, next) = _compactU16(signedTx, at + 1);

        // c. The account indexes: rule 2 for the whole list, then rule 13
        // for each index. Every failure of rule 13 is the same error, so
        // the indexes are looked at 32 at a time.
        uint256 dataLengthAt = _skip(signedTx, next, accountCount);
        if (_anyByteAtLeast(signedTx, next, dataLengthAt, keyCount)) revert ISignatureChecker.BadAccountIndex();

        // d. The data length: rule 2, then rule 11.
        uint256 dataLength;
        uint256 dataStart;
        (dataLength, dataStart) = _compactU16(signedTx, dataLengthAt);

        // e. The data: rule 2.
        next = _skip(signedTx, dataStart, dataLength);

        // f. Rule 14a, then 14b, then 14c, then rule 15. The program is the
        // key the instruction names, compared as 32 bytes.
        bytes32 program = _word(signedTx, parsed.keysStart + 32 * programIndex);
        if (program == MEMO_PROGRAM) {
            // Rule 15.
            if (seen & SEEN_MEMO != 0) revert ISignatureChecker.MultipleMemos();
            parsed.memoStart = dataStart;
            parsed.memoLength = dataLength;
            seenAfter = seen | SEEN_MEMO;
        } else if (program == COMPUTE_BUDGET_PROGRAM) {
            // Rule 14b, then rule 14c.
            uint256 kindBit = 1 << _budgetKind(signedTx, accountCount, dataStart, dataLength);
            if (seen & kindBit != 0) revert ISignatureChecker.DuplicateComputeBudget();
            seenAfter = seen | kindBit;
        } else {
            // Rule 14a.
            revert ISignatureChecker.InstructionNotAllowed();
        }
    }

    /// Rule 14b: the kind, 1 to 4, of a ComputeBudget instruction that is
    /// exactly one of the four forms. Reverts for any other form: an account
    /// index, no data, another first data byte, or a data length that is not
    /// the length of its kind. The number after the kind byte is not read.
    function _budgetKind(bytes calldata signedTx, uint256 accountCount, uint256 dataStart, uint256 dataLength)
        private
        pure
        returns (uint256 kind)
    {
        if (accountCount != 0 || dataLength == 0) revert ISignatureChecker.BadComputeBudget();
        kind = _byte(signedTx, dataStart);
        if (kind < BUDGET_REQUEST_HEAP_FRAME || kind > BUDGET_SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT) {
            revert ISignatureChecker.BadComputeBudget();
        }
        uint256 expected = kind == BUDGET_SET_COMPUTE_UNIT_PRICE ? BUDGET_DATA_LENGTH_U64 : BUDGET_DATA_LENGTH_U32;
        if (dataLength != expected) revert ISignatureChecker.BadComputeBudget();
    }

    /// True if a byte of `signedTx[start:end]` is `bound` or more. Rule 13
    /// for a whole list of account indexes, with the key count as `bound`.
    ///
    /// `bound` must be from 1 to 0x80, and `start <= end <= signedTx.length`.
    /// Rules 8 and 2 ensure both before this is called.
    ///
    /// The bytes are read 32 at a time. For one byte b, "b is `bound` or
    /// more" is the same as: the top bit of b is set, or adding
    /// `0x80 - bound` to the low seven bits of b carries into the top bit.
    /// That sum is at most 0x7f + 0x7f, so it never carries into the next
    /// byte, and the 32 bytes of a word can be tested with one addition. A
    /// list of 794 indexes, the most that fits, costs 25 such steps in place
    /// of 794.
    ///
    /// A last piece shorter than 32 bytes is filled up with zero bytes by
    /// the conversion to `bytes32`. Zero is below every `bound`.
    function _anyByteAtLeast(bytes calldata signedTx, uint256 start, uint256 end, uint256 bound)
        internal
        pure
        returns (bool)
    {
        uint256 addend = (0x80 - bound) * ONE_IN_EVERY_BYTE;
        for (uint256 at = start; at < end; at += 32) {
            uint256 pieceEnd = end - at > 32 ? at + 32 : end;
            uint256 word = uint256(bytes32(signedTx[at:pieceEnd]));
            if ((((word & LOW_SEVEN_BITS_OF_EVERY_BYTE) + addend) | word) & TOP_BIT_OF_EVERY_BYTE != 0) return true;
        }
        return false;
    }

    // ------------------------------------------------------------ reads

    /// The byte at `at`. Rule 2 if there is none.
    function _byte(bytes calldata signedTx, uint256 at) private pure returns (uint256) {
        if (at >= signedTx.length) revert ISignatureChecker.TxTruncated();
        return uint8(signedTx[at]);
    }

    /// The 32 bytes at `at`. Rule 2 if they are not all there.
    function _word(bytes calldata signedTx, uint256 at) private pure returns (bytes32) {
        return bytes32(signedTx[at:_skip(signedTx, at, 32)]);
    }

    /// The offset after a field of `size` bytes at `at`. Rule 2 if the field
    /// would run past the end. `at` is never past the end.
    function _skip(bytes calldata signedTx, uint256 at, uint256 size) private pure returns (uint256) {
        if (size > signedTx.length - at) revert ISignatureChecker.TxTruncated();
        return at + size;
    }

    /// A length at `at`, written as a compact-u16 in the one form the note
    /// allows: rule 2, then rule 11. Returns the value and where the next
    /// field starts.
    ///
    /// One byte below 0x80 is the value. Otherwise a second byte follows. It
    /// must be from 0x01 to 0x7f. Zero would be a longer way to write a
    /// value below 128, and a set top bit would announce a third byte, which
    /// no length in a 964-byte transaction needs.
    function _compactU16(bytes calldata signedTx, uint256 at) private pure returns (uint256 value, uint256 next) {
        value = _byte(signedTx, at);
        next = at + 1;
        if (value & 0x80 != 0) {
            uint256 second = _byte(signedTx, next);
            if (second == 0 || second & 0x80 != 0) revert ISignatureChecker.BadCompactU16();
            value = (value & 0x7f) | (second << 7);
            next = at + 2;
        }
    }

    // forge-lint: disable-end(require-revert-in-loop)
}
