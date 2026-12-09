// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SCL_sha512} from "scl-sha512/SCL_sha512.sol";
import {SCL_EIP6565} from "scl-curve/lib/libSCL_EIP6565.sol";
import {ecGenMulmuladdB4W} from "scl-curve/elliptic/SCL_mulmuladdX_fullgenW.sol";
import {p, a, gx, gy, n, _2pow256modn} from "scl-curve/fields/SCL_wei25519.sol";
import {Ed25519} from "../../src/sig/Ed25519.sol";

/// Test code. It opens the inside of `Ed25519` to the tests: its parts one by
/// one, the curve engine without the library's guards, and calls made with
/// the caller's memory in a chosen state.
contract Ed25519Probe {
    // ------------------------------------------------------------- parts

    function verifyMemory(bytes32 publicKey, bytes32 r, bytes32 s, bytes memory message) external view returns (bool) {
        return Ed25519.verifyMemory(publicKey, r, s, message);
    }

    function refusesKey(bytes32 publicKey) external pure returns (bool) {
        return Ed25519.refusesKey(publicKey);
    }

    function reverse(uint256 v) external pure returns (uint256) {
        return Ed25519._reverse(v);
    }

    function decodePoint(bytes32 encoding) external pure returns (bool ok, uint256 y, uint256 sign) {
        return Ed25519._decodePoint(encoding);
    }

    function decodeScalar(bytes32 encoding) external pure returns (bool ok, uint256 s) {
        return Ed25519._decodeScalar(encoding);
    }

    function recoverX(uint256 y, uint256 sign) external view returns (bool ok, uint256 x) {
        return Ed25519._recoverX(y, sign);
    }

    function hashToScalar(bytes memory packed) external pure returns (uint256) {
        return Ed25519._hashToScalar(packed);
    }

    /// The library's constants next to the curve library's own.
    function constants()
        external
        pure
        returns (uint256 fieldPrime, uint256 libraryPrime, uint256 order, uint256 libraryOrder, uint256 twoPow256ModL)
    {
        return (Ed25519.P, p, Ed25519.L, n, Ed25519.TWO_POW_256_MOD_L);
    }

    function libraryTwoPow256ModL() external pure returns (uint256) {
        return _2pow256modn;
    }

    // ----------------------------------------------------------- SHA-512

    /// The two halves of SHA-512 of `data`, as the library returns them.
    function sha512(bytes memory data) external pure returns (bytes32 first, bytes32 second) {
        return SCL_sha512.sha512(data);
    }

    /// The same for the first `length` bytes of `data`, in a memory state
    /// the function has to cope with: the bytes right after the message are
    /// not zero, and the memory the function works in is full of other
    /// bytes. `data` must be at least 32 bytes longer than `length`.
    function sha512InDirtyMemory(bytes memory data, uint256 length) external pure returns (bytes32, bytes32) {
        require(data.length >= length + 32, "not enough bytes after the message");
        assembly ("memory-safe") {
            // Shorten the array. What follows its end stays as it is.
            mstore(data, length)
            let free := mload(0x40)
            for { let i := 0 } lt(i, 0x4000) { i := add(i, 0x20) } { mstore(add(free, i), not(i)) }
        }
        return SCL_sha512.sha512(data);
    }

    /// Gas of the SHA-512 alone over `data`. A fresh call each time, so
    /// memory starts empty.
    function sha512Gas(bytes calldata data) external view returns (uint256) {
        bytes memory copy = data;
        uint256 before = gasleft();
        SCL_sha512.sha512(copy);
        return before - gasleft();
    }

    // --------------------------------------------- the engine, unguarded

    /// The point the library gives the engine for this key: -A on the short
    /// Weierstrass form. No small-order check and no refused-key check.
    function minusKeyOnWeierstrass(bytes32 publicKey) public view returns (bool ok, uint256 qx, uint256 qy) {
        uint256 y;
        uint256 sign;
        (ok, y, sign) = Ed25519._decodePoint(publicKey);
        if (!ok) return (false, 0, 0);
        uint256 x;
        (ok, x) = Ed25519._recoverX(y, sign);
        if (!ok) return (false, 0, 0);
        (qx, qy) = SCL_EIP6565.Edwards2WeierStrass(x, y);
        qy = p - qy;
    }

    /// What the library would compare with R if it had neither the
    /// refused-key check nor the check for (0, 0): the 32 bytes its curve
    /// code computes for [S]B - [h]A, and the engine's raw answer.
    function encodedResultWithoutKeyAndIdentityChecks(bytes32 publicKey, bytes32 r, bytes32 s, bytes calldata message)
        external
        view
        returns (bytes32 encoded, uint256 wx, uint256 wy)
    {
        (bool ok, uint256 qx, uint256 qy) = minusKeyOnWeierstrass(publicKey);
        require(ok, "the key does not decode");
        uint256 h = Ed25519._hashToScalar(abi.encodePacked(r, publicKey, message));
        (wx, wy) = Ed25519._doubleMul(qx, qy, Ed25519._reverse(uint256(s)), h);
        (uint256 ex, uint256 ey) = SCL_EIP6565.WeierStrass2Edwards(wx, wy);
        encoded = bytes32(Ed25519._reverse(ey | ((ex & 1) << 255)));
    }

    // ------------------------------------------------------ memory states

    /// A state to put this call's memory in before the library is called.
    /// `allocated` bytes of pattern are allocated, the free memory pointer is
    /// moved `misalign` bytes further, and `dirty` bytes of another pattern
    /// are written above it without being allocated.
    struct MemoryState {
        uint256 allocated;
        uint256 misalign;
        uint256 dirty;
        bytes32 seed;
    }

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

    /// keccak256 of all memory below `end`: the scratch space, the free
    /// memory pointer, the zero word and everything allocated.
    function _hashMemory(uint256 end) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            digest := keccak256(0x00, end)
        }
    }

    function _freePointer() private pure returns (uint256 freePointer) {
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
    }

    /// `Ed25519.verify` called with memory in the given state.
    /// @return ok The library's answer.
    /// @return intact True if every byte below the free memory pointer is the
    ///         same after the call as before it. That range holds the
    ///         scratch space and the pointer itself.
    /// @return freeBefore The free memory pointer before the call.
    /// @return freeAfter The free memory pointer after it.
    function verifyInMemoryState(
        bytes32 publicKey,
        bytes32 r,
        bytes32 s,
        bytes calldata message,
        MemoryState calldata state
    ) external view returns (bool ok, bool intact, uint256 freeBefore, uint256 freeAfter) {
        freeBefore = _prepareMemory(state);
        bytes32 before = _hashMemory(freeBefore);
        ok = Ed25519.verify(publicKey, r, s, message);
        freeAfter = _freePointer();
        intact = _hashMemory(freeBefore) == before;
    }

    /// The same for `Ed25519.verifyMemory`. The message is copied to memory
    /// first, so it lies below the pattern and is part of what must stay
    /// intact.
    function verifyMemoryInMemoryState(
        bytes32 publicKey,
        bytes32 r,
        bytes32 s,
        bytes memory message,
        MemoryState calldata state
    ) external view returns (bool ok, bool intact, uint256 freeBefore, uint256 freeAfter) {
        freeBefore = _prepareMemory(state);
        bytes32 before = _hashMemory(freeBefore);
        ok = Ed25519.verifyMemory(publicKey, r, s, message);
        freeAfter = _freePointer();
        intact = _hashMemory(freeBefore) == before;
    }

    /// The engine called the way `Ed25519._doubleMul` calls it, or directly
    /// if `guarded` is false, with memory in the given state. The direct call
    /// shows what the guard is for.
    function doubleMulInMemoryState(uint256[4] calldata input, bool guarded, MemoryState calldata state)
        external
        view
        returns (uint256 wx, uint256 wy, bool intact, uint256 freeBefore, uint256 freeAfter)
    {
        // The engine's input, allocated like any other memory of the caller:
        // Q = (input[0], input[1]), then the curve.
        uint256[6] memory q = [input[0], input[1], p, a, gx, gy];
        freeBefore = _prepareMemory(state);
        bytes32 before = _hashMemory(freeBefore);
        if (guarded) (wx, wy) = Ed25519._doubleMul(input[0], input[1], input[2], input[3]);
        else (wx, wy) = ecGenMulmuladdB4W(q, input[2], input[3]);
        freeAfter = _freePointer();
        intact = _hashMemory(freeBefore) == before;
        // The engine may have left the pointer inside allocated memory. Put
        // it back before the results are encoded.
        assembly {
            mstore(0x40, freeBefore)
        }
    }
}
