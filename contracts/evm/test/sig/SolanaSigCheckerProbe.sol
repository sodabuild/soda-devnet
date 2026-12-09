// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ed25519} from "../../src/sig/Ed25519.sol";
import {SolanaMessage} from "../../src/sig/SolanaMessage.sol";
import {SolanaSigChecker} from "../../src/sig/SolanaSigChecker.sol";

/// Test code. It is the signature checker with more ways in: the parser
/// alone, the check without its last rule, and the whole check run from a
/// frame whose memory was put in a chosen state first.
contract SolanaSigCheckerProbe is SolanaSigChecker {
    // ------------------------------------------------------------- parts

    /// Rules 1 to 18: what the parser found.
    function parse(bytes calldata signedTx) external pure returns (SolanaMessage.Parsed memory) {
        return SolanaMessage.parse(signedTx);
    }

    /// Rules 1 to 19: the place of the owner among the signer keys.
    function signerIndex(bytes32 owner, bytes calldata signedTx) external pure returns (uint256) {
        return SolanaMessage.signerIndex(signedTx, SolanaMessage.parse(signedTx), owner);
    }

    /// Rule 13 for a list of account indexes, as the parser applies it: true
    /// if a byte of `data[start:end]` is `bound` or more.
    function anyByteAtLeast(bytes calldata data, uint256 start, uint256 end, uint256 bound)
        external
        pure
        returns (bool)
    {
        return SolanaMessage._anyByteAtLeast(data, start, end, bound);
    }

    /// Everything `check` does except rule 20, the signature: rules 1 to 19
    /// and the two hashes. The gas test measures this frame to split the
    /// cost of a check into reading the transaction and verifying the
    /// signature.
    function checkWithoutSignature(bytes32 owner, bytes calldata signedTx)
        external
        pure
        returns (bytes32 memoHash, bytes32 txHash)
    {
        SolanaMessage.Parsed memory parsed = SolanaMessage.parse(signedTx);
        SolanaMessage.signerIndex(signedTx, parsed, owner);
        memoHash = keccak256(signedTx[parsed.memoStart:parsed.memoStart + parsed.memoLength]);
        txHash = keccak256(signedTx);
    }

    // ------------------------------------------------------ memory states

    /// A state to put this call's memory in before the check runs.
    /// `allocated` bytes of pattern are allocated, the free memory pointer is
    /// moved `misalign` bytes further, and `dirty` bytes of another pattern
    /// are written above it without being allocated.
    struct MemoryState {
        uint256 allocated;
        uint256 misalign;
        uint256 dirty;
        bytes32 seed;
    }

    /// Where a call's allocated memory starts.
    uint256 private constant FRAME_START = 0x80;
    /// The size of the `Parsed` struct in memory: five words.
    uint256 private constant PARSED_SIZE = 0xa0;

    /// Makes that state. Returns the free memory pointer.
    function _prepareMemory(MemoryState calldata state) private pure returns (uint256 freePointer) {
        (uint256 allocated, uint256 misalign, uint256 dirty, bytes32 seed) =
            (state.allocated, state.misalign, state.dirty, state.seed);
        assembly {
            let start := mload(0x40)
            for { let i := 0 } lt(i, allocated) { i := add(i, 0x20) } {
                mstore(0x00, seed)
                mstore(0x20, i)
                mstore(add(start, i), keccak256(0x00, 0x40))
            }
            freePointer := add(add(start, allocated), misalign)
            mstore(0x40, freePointer)
            for { let i := 0 } lt(i, dirty) { i := add(i, 0x20) } {
                mstore(0x00, not(seed))
                mstore(0x20, i)
                mstore(add(freePointer, i), keccak256(0x00, 0x40))
            }
        }
    }

    /// keccak256 of the allocated memory below `end`. The scratch space and
    /// the free memory pointer itself are left out: the checker's own code
    /// uses the first and moves the second when it allocates.
    function _hashAllocated(uint256 end) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            digest := keccak256(FRAME_START, sub(end, FRAME_START))
        }
    }

    /// keccak256 of the memory from `start` up to `end`.
    function _hashRange(uint256 start, uint256 end) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            digest := keccak256(start, sub(end, start))
        }
    }

    function _freePointer() private pure returns (uint256 freePointer) {
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
    }

    /// The whole check, `_check`, run with memory in the given state. A
    /// rejected transaction reverts with its error, as in `check`.
    /// @return memoHash The first result of the check.
    /// @return txHash The second.
    /// @return intact True if every byte the caller had allocated is the
    ///         same after the check as before it.
    /// @return freeBefore The free memory pointer before the check.
    /// @return freeAfter The free memory pointer after it.
    function checkInMemoryState(bytes32 owner, bytes calldata signedTx, MemoryState calldata state)
        external
        view
        returns (bytes32 memoHash, bytes32 txHash, bool intact, uint256 freeBefore, uint256 freeAfter)
    {
        freeBefore = _prepareMemory(state);
        bytes32 before = _hashAllocated(freeBefore);
        (memoHash, txHash) = _check(owner, signedTx);
        freeAfter = _freePointer();
        intact = _hashAllocated(freeBefore) == before;
    }

    /// The parser's data across the signature check.
    ///
    /// The steps of `check`, with two things kept in memory while
    /// `Ed25519.verify` runs: the `Parsed` struct the parser returned, and a
    /// copy of the memo. Both are allocated, so both lie below the free
    /// memory pointer when the signature check starts. `state` decides where
    /// they lie. The signature check must leave both as they were.
    /// @return ok The answer of the signature check.
    /// @return intact Three bits, each set if that part is unchanged. Bit 0:
    ///         the five words of the struct. Bit 1: the copy of the memo,
    ///         which must also still be the memo the struct points at. Bit
    ///         2: every byte allocated from the pattern on.
    /// @return parsedAt Where the struct is in memory.
    /// @return freeBefore The free memory pointer before the signature check.
    /// @return freeAfter The free memory pointer after it.
    function parsedAcrossVerify(bytes32 owner, bytes calldata signedTx, MemoryState calldata state)
        external
        view
        returns (bool ok, uint256 intact, uint256 parsedAt, uint256 freeBefore, uint256 freeAfter)
    {
        // The three digests taken before the signature check. Allocated
        // first, so that they are not part of what is compared.
        bytes32[3] memory before;
        uint256 patternStart = _freePointer();
        _prepareMemory(state);
        SolanaMessage.Parsed memory parsed = SolanaMessage.parse(signedTx);
        bytes memory memo = signedTx[parsed.memoStart:parsed.memoStart + parsed.memoLength];
        assembly ("memory-safe") {
            parsedAt := parsed
        }
        freeBefore = _freePointer();
        before[0] = _hashRange(parsedAt, parsedAt + PARSED_SIZE);
        before[1] = keccak256(memo);
        before[2] = _hashRange(patternStart, freeBefore);

        ok = _verifyOwner(owner, signedTx, parsed);

        freeAfter = _freePointer();
        if (_hashRange(parsedAt, parsedAt + PARSED_SIZE) == before[0]) intact |= 1;
        // Read through the struct again, as code after the signature check
        // would: the memo it points at is the memo that was copied.
        if (
            keccak256(memo) == before[1]
                && before[1] == keccak256(signedTx[parsed.memoStart:parsed.memoStart + parsed.memoLength])
        ) intact |= 2;
        if (_hashRange(patternStart, freeBefore) == before[2]) intact |= 4;
    }

    /// Rule 20 as `check` applies it: the owner's signature over the message.
    function _verifyOwner(bytes32 owner, bytes calldata signedTx, SolanaMessage.Parsed memory parsed)
        private
        view
        returns (bool)
    {
        uint256 signatureAt = 1 + 64 * SolanaMessage.signerIndex(signedTx, parsed, owner);
        bytes32 r = bytes32(signedTx[signatureAt:signatureAt + 32]);
        bytes32 s = bytes32(signedTx[signatureAt + 32:signatureAt + 64]);
        return Ed25519.verify(owner, r, s, signedTx[parsed.messageStart:]);
    }
}
