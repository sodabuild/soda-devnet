// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ed25519Probe} from "./Ed25519Probe.sol";
import {Ed25519Vectors} from "./Ed25519Vectors.sol";

/// The memory guarantee of `Ed25519.verify` and `Ed25519.verifyMemory`,
/// stated under "Memory" in src/sig/Ed25519.sol: on return the free memory
/// pointer is where it was, every byte from 0x40 up to it is unchanged, and
/// the answer does not depend on what lay above it.
///
/// The curve engine the library calls writes six words at the fixed address
/// 0x880 and leaves the pointer at 0x880. The first tests show that on the
/// engine alone. The rest show that a caller of the library never sees it,
/// with the caller's memory ending below, inside and above that range.
contract Ed25519MemoryTest is Ed25519Vectors {
    /// Where the engine writes whatever the caller has there.
    uint256 private constant FIXED_START = 0x880;
    uint256 private constant FIXED_END = 0x940;
    /// The free memory pointer of the probe's frame before it allocates.
    uint256 private constant FRAME_START = 0x80;

    function _state(uint256 allocated, uint256 misalign, uint256 dirty)
        private
        pure
        returns (Ed25519Probe.MemoryState memory)
    {
        return Ed25519Probe.MemoryState({
            allocated: allocated,
            misalign: misalign,
            dirty: dirty,
            seed: keccak256(abi.encode(allocated, misalign, dirty))
        });
    }

    /// Engine inputs taken from a valid signature: Q = -A, u = S, v = h.
    function _engineInput(Sig memory c) private view returns (uint256[4] memory input) {
        bool ok;
        (ok, input[0], input[1]) = probe.minusKeyOnWeierstrass(c.publicKey);
        assertTrue(ok);
        input[2] = probe.reverse(uint256(c.s));
        input[3] = probe.hashToScalar(abi.encodePacked(c.r, c.publicKey, c.message));
    }

    // ------------------------------------------------- the engine alone

    /// Called directly, the engine leaves the free memory pointer at 0x880
    /// although the caller had allocated memory far beyond it, and the
    /// caller's bytes at 0x880 are gone.
    function test_engineAloneOverwritesAllocatedMemory() public view {
        Sig memory c = _load(_read("rfc8032.json"), "cases", 2);
        (,, bool intact, uint256 freeBefore, uint256 freeAfter) =
            probe.doubleMulInMemoryState(_engineInput(c), false, _state(0x2000, 0, 0));
        assertGt(freeBefore, FIXED_END, "the caller's memory reaches past the fixed range");
        assertEq(freeAfter, FIXED_START, "the engine leaves the pointer at 0x880");
        assertFalse(intact, "allocated memory was overwritten");
    }

    /// The same with nothing allocated: the pointer ends at 0x880 wherever
    /// it was.
    function test_engineAloneMovesThePointerToAConstant() public view {
        Sig memory c = _load(_read("rfc8032.json"), "cases", 2);
        (,,, uint256 freeBefore, uint256 freeAfter) =
            probe.doubleMulInMemoryState(_engineInput(c), false, _state(0, 0, 0));
        assertLt(freeBefore, FIXED_START);
        assertEq(freeAfter, FIXED_START);
    }

    /// Through the library's guard the same call returns the same point,
    /// leaves the pointer where it was and changes no allocated byte, for a
    /// pointer below, inside and above the fixed range.
    function test_guardedEngineLeavesMemoryIntact() public view {
        Sig memory c = _load(_read("rfc8032.json"), "cases", 2);
        uint256[4] memory input = _engineInput(c);
        (uint256 wx, uint256 wy,,,) = probe.doubleMulInMemoryState(input, false, _state(0, 0, 0));
        assertTrue(wx != 0 && wy != 0);

        uint256[8] memory sizes = [uint256(0), 0x700, 0x7e0, 0x800, 0x840, 0x8c0, 0x900, 0x2000];
        for (uint256 i = 0; i < sizes.length; i++) {
            (uint256 gx, uint256 gy, bool intact, uint256 freeBefore, uint256 freeAfter) =
                probe.doubleMulInMemoryState(input, true, _state(sizes[i], 0, 0));
            assertEq(gx, wx, "same x as the direct call");
            assertEq(gy, wy, "same y as the direct call");
            assertEq(freeAfter, freeBefore, "the pointer is where it was");
            assertTrue(intact, "allocated memory is unchanged");
        }
    }

    // ---------------------------------------------------- the library

    /// One case in one memory state, through both entry functions.
    function _check(Sig memory c, Ed25519Probe.MemoryState memory state) private view {
        (bool ok, bool intact, uint256 freeBefore, uint256 freeAfter) =
            probe.verifyInMemoryState(c.publicKey, c.r, c.s, c.message, state);
        assertEq(ok, c.verifierAccepts, c.name);
        assertTrue(intact, string.concat(c.name, ": memory below the pointer is unchanged"));
        assertEq(freeAfter, freeBefore, string.concat(c.name, ": the pointer is where it was"));
        assertGe(freeBefore, FRAME_START + state.allocated + state.misalign);

        (ok, intact, freeBefore, freeAfter) = probe.verifyMemoryInMemoryState(c.publicKey, c.r, c.s, c.message, state);
        assertEq(ok, c.verifierAccepts, c.name);
        assertTrue(intact, string.concat(c.name, ": memory below the pointer is unchanged (verifyMemory)"));
        assertEq(freeAfter, freeBefore, string.concat(c.name, ": the pointer is where it was (verifyMemory)"));
    }

    /// The states: the caller's memory ends at the default 0x80, just below
    /// the fixed range, on its first byte, inside it, on its end, above it
    /// and far above it. Each with a pointer that is a multiple of 32 and
    /// one that is not, and with clean and dirty memory above the pointer.
    function _checkInEveryState(Sig memory c) private view {
        uint256[10] memory sizes = [uint256(0), 0x20, 0x7e0, 0x800, 0x820, 0x8a0, 0x8c0, 0x8e0, 0x1000, 0x4000];
        uint256[3] memory misalign = [uint256(0), 1, 31];
        for (uint256 i = 0; i < sizes.length; i++) {
            for (uint256 j = 0; j < misalign.length; j++) {
                _check(c, _state(sizes[i], misalign[j], 0));
                _check(c, _state(sizes[i], misalign[j], 0x3000));
            }
        }
    }

    /// The states do reach where they are meant to: with 0x800 bytes
    /// allocated the pointer is exactly 0x880.
    function test_theStatesCoverTheFixedRange() public view {
        Sig memory c = _load(_read("rfc8032.json"), "cases", 0);
        (,, uint256 freeBefore,) = probe.verifyInMemoryState(c.publicKey, c.r, c.s, c.message, _state(0x800, 0, 0));
        assertEq(freeBefore, FIXED_START);
        (,, freeBefore,) = probe.verifyInMemoryState(c.publicKey, c.r, c.s, c.message, _state(0x8c0, 0, 0));
        assertEq(freeBefore, FIXED_END);
        (,, freeBefore,) = probe.verifyInMemoryState(c.publicKey, c.r, c.s, c.message, _state(0, 0, 0));
        assertEq(freeBefore, FRAME_START);
    }

    /// A valid signature, in every state.
    function test_memoryIsIntactForAValidSignature() public view {
        _checkInEveryState(_load(_read("rfc8032.json"), "cases", 2));
    }

    /// A valid signature over the largest message the signature checker
    /// accepts: 8 SHA-512 blocks.
    function test_memoryIsIntactForTheLargestMessage() public view {
        _checkInEveryState(_named("sweep.json", "cases", "count", "blocks-8-sample-0"));
    }

    /// A message long enough that the hash input, and the caller's own copy
    /// of the message in `verifyMemory`, lie across the fixed range. The
    /// engine overwrites part of them after the hash is computed. The answer
    /// must not change and the caller's copy must come back intact.
    function test_memoryIsIntactWhenTheMessageCoversTheFixedRange() public view {
        Sig memory c;
        (bytes32 publicKey, bytes32 privateKey) =
            vm.createEd25519Key(keccak256("soda-devnet long message / never fund"));
        c.message = new bytes(3000);
        for (uint256 i = 0; i < c.message.length; i++) {
            c.message[i] = bytes1(uint8(i * 151 + 3));
        }
        bytes memory signature = vm.signEd25519("", c.message, privateKey);
        (c.name, c.publicKey, c.r, c.s) = ("long message", publicKey, _word(signature, 0), _word(signature, 32));
        c.verifierAccepts = true;
        // The probe's copy of the message starts at 0x80 and ends past 0x940.
        assertGt(FRAME_START + c.message.length, FIXED_END);
        _check(c, _state(0, 0, 0));
        _check(c, _state(0, 5, 0x3000));
        _check(c, _state(0x1000, 0, 0x3000));
        c.message[2999] ^= 0x01;
        c.verifierAccepts = false;
        _check(c, _state(0, 0, 0));
    }

    /// One case for each place the library can return false: a refused key,
    /// a small-order key, a small-order R, S out of range, a key off the
    /// curve, an equation that does not hold, and a result that is the
    /// identity.
    function test_memoryIsIntactForEveryKindOfRejection() public view {
        _checkInEveryState(_named("edge-cases.json", "cases", "count", "recorded-refused-key-rejected"));
        _checkInEveryState(_named("strict-rules.json", "cases", "count", "small-order-key-forgery"));
        _checkInEveryState(_named("strict-rules.json", "cases", "count", "small-order-r-equation-holds"));
        _checkInEveryState(_named("strict-rules.json", "cases", "count", "s-plus-l"));
        _checkInEveryState(_named("strict-rules.json", "cases", "count", "key-not-on-curve"));
        _checkInEveryState(_named("strict-rules.json", "cases", "count", "message-first-bit-flipped"));
        _checkInEveryState(_named("strict-rules.json", "cases", "count", "result-is-identity-r-fixed-value"));
    }

    /// Every edge case, in a state where the caller's memory covers the
    /// fixed range and the memory above the pointer is dirty.
    function test_memoryIsIntactForEveryEdgeCase() public view {
        string memory json = _read("edge-cases.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            _check(_load(json, "cases", i), _state(0x1000, 7, 0x3000));
        }
    }

    /// A fresh signature, or the same with one bit changed, in a random
    /// memory state.
    function testFuzz_memoryIsIntact(
        bytes32 salt,
        bytes memory message,
        uint256 allocated,
        uint256 misalign,
        uint256 dirty,
        uint256 flip
    ) public view {
        vm.assume(message.length <= 899);
        Sig memory c;
        (bytes32 publicKey, bytes32 privateKey) = vm.createEd25519Key(salt);
        bytes memory signature = vm.signEd25519("", message, privateKey);
        (c.name, c.publicKey, c.r, c.s, c.message) =
        ("fuzz", publicKey, _word(signature, 0), _word(signature, 32), message);
        c.verifierAccepts = true;
        if (flip % 2 == 1) {
            c.s = c.s ^ bytes32(uint256(1) << ((flip >> 1) % 256));
            c.verifierAccepts = false;
        }
        _check(c, _state(bound(allocated, 0, 0x3000), bound(misalign, 0, 31), bound(dirty, 0, 0x3000)));
    }
}
