// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ed25519Probe} from "./Ed25519Probe.sol";

/// The SHA-512 the signature check uses, `SCL_sha512.sha512` of
/// SmoothCryptoLib 0.2.1, against two references. That function is new
/// assembly code that no audit covers. SHA-512 has one right answer for
/// every input, so it is compared here with:
///
///   - the JavaScript library noble-hashes, for every message length from 0
///     to 1,152 bytes and for messages of one repeated byte
///     (vectors/sha512/generated.json, written by
///     scripts/vectors/gen-sha512.mjs);
///   - NIST, for the three example messages of FIPS 180-2 and for 149
///     messages of its validation program (vectors/sha512/nist-cavp.json).
///
/// The signature check hashes 64 bytes and the message: 963 bytes at most,
/// eight blocks.
contract Sha512Test is Test {
    string private constant DIR = "../../vectors/sha512/";

    Ed25519Probe internal probe;

    function setUp() public {
        probe = new Ed25519Probe();
    }

    function _digest(bytes memory message) private view returns (bytes memory) {
        (bytes32 first, bytes32 second) = probe.sha512(message);
        return abi.encodePacked(first, second);
    }

    /// The message of length `n` of generated.json: the first n bytes of
    /// keccak256(label || be32(n) || be32(0)) || keccak256(label || be32(n)
    /// || be32(1)) || ... The array is allocated `extra` bytes longer, and
    /// those bytes are filled too.
    function _message(string memory label, uint256 n, uint256 extra) private pure returns (bytes memory message) {
        message = new bytes(n + extra);
        for (uint256 i = 0; i * 32 < n + extra; i++) {
            bytes32 chunk = keccak256(abi.encodePacked(label, uint32(n), uint32(i)));
            for (uint256 j = 0; j < 32 && i * 32 + j < n + extra; j++) {
                message[i * 32 + j] = chunk[j];
            }
        }
    }

    function _repeated(uint8 fill, uint256 length) private pure returns (bytes memory message) {
        message = new bytes(length);
        assembly ("memory-safe") {
            let word := mul(fill, 0x0101010101010101010101010101010101010101010101010101010101010101)
            // The array's memory is a whole number of words.
            for { let i := 0 } lt(i, length) { i := add(i, 0x20) } { mstore(add(add(message, 0x20), i), word) }
            // Zero what was written past the end, as Solidity keeps it.
            if and(length, 0x1f) {
                let last := add(add(message, 0x20), and(length, not(0x1f)))
                mstore(last, and(mload(last), not(shr(shl(3, and(length, 0x1f)), not(0)))))
            }
        }
    }

    /// Checks the lengths `from` to `to` of generated.json.
    function _checkLengths(uint256 from, uint256 to) private view {
        string memory json = vm.readFile(string.concat(DIR, "generated.json"));
        string memory label = vm.parseJsonString(json, ".label");
        bytes[] memory digests = vm.parseJsonBytesArray(json, ".digests");
        assertEq(digests.length, 1153, "lengths in the file");
        assertEq(vm.parseJsonUint(json, ".maxLength"), 1152);
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        for (uint256 n = from; n <= to; n++) {
            assertEq(digests[n].length, 64);
            assertEq(_digest(_message(label, n, 0)), digests[n], string.concat("length ", vm.toString(n)));
            // The loop keeps nothing: give the memory back.
            assembly {
                mstore(0x40, freePointer)
            }
        }
    }

    /// Every message length from 0 to 1,152 bytes: one to ten blocks, with
    /// the padding at every position in a block. In four tests, so that
    /// they run side by side.
    function test_everyLengthFrom0To287() public view {
        _checkLengths(0, 287);
    }

    function test_everyLengthFrom288To575() public view {
        _checkLengths(288, 575);
    }

    function test_everyLengthFrom576To863() public view {
        _checkLengths(576, 863);
    }

    function test_everyLengthFrom864To1152() public view {
        _checkLengths(864, 1152);
    }

    /// The same digests when the bytes right after the message are not zero
    /// and the memory the function works in is dirty, for every length from
    /// 0 to 300 and around each later block boundary. An array that Solidity
    /// made has zeros after its end. The function must not rely on that.
    function test_lengthsInDirtyMemory() public view {
        string memory json = vm.readFile(string.concat(DIR, "generated.json"));
        string memory label = vm.parseJsonString(json, ".label");
        bytes[] memory digests = vm.parseJsonBytesArray(json, ".digests");
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        for (uint256 n = 0; n <= 1152; n++) {
            // Up to 300, then the six lengths around each multiple of 128.
            if (n > 300 && (n + 3) % 128 > 5) continue;
            (bytes32 first, bytes32 second) = probe.sha512InDirtyMemory(_message(label, n, 32), n);
            assertEq(abi.encodePacked(first, second), digests[n], string.concat("length ", vm.toString(n)));
            assembly {
                mstore(0x40, freePointer)
            }
        }
    }

    /// Messages of one repeated byte, 0x00, 0xff, 0x80 and 0x7f, at the
    /// lengths around each boundary.
    function test_repeatedByteMessages() public view {
        string memory json = vm.readFile(string.concat(DIR, "generated.json"));
        uint256 count = vm.parseJsonUint(json, ".repeatedCount");
        assertEq(count, 156, "cases in the file");
        for (uint256 i = 0; i < count; i++) {
            string memory at = string.concat(".repeated[", vm.toString(i), "]");
            uint256 fill = vm.parseJsonUint(json, string.concat(at, ".fill"));
            uint256 length = vm.parseJsonUint(json, string.concat(at, ".length"));
            bytes memory expected = vm.parseJsonBytes(json, string.concat(at, ".digest"));
            assertEq(
                _digest(_repeated(uint8(fill), length)),
                expected,
                string.concat("fill ", vm.toString(fill), " length ", vm.toString(length))
            );
        }
    }

    /// The one-block and two-block examples of FIPS 180-2, appendix C.
    function test_fips180Examples() public view {
        string memory json = vm.readFile(string.concat(DIR, "generated.json"));
        uint256 count = vm.parseJsonUint(json, ".fips180Count");
        assertEq(count, 2);
        for (uint256 i = 0; i < count; i++) {
            string memory at = string.concat(".fips180[", vm.toString(i), "]");
            bytes memory message = vm.parseJsonBytes(json, string.concat(at, ".message"));
            assertEq(_digest(message), vm.parseJsonBytes(json, string.concat(at, ".digest")));
        }
        assertEq(vm.parseJsonBytes(json, ".fips180[0].message"), bytes("abc"));
    }

    /// The long example of FIPS 180-2: one million times the letter a,
    /// 7,813 blocks.
    function test_fips180LongExample() public view {
        string memory json = vm.readFile(string.concat(DIR, "generated.json"));
        uint256 length = vm.parseJsonUint(json, ".fips180Long.length");
        uint256 fill = vm.parseJsonUint(json, ".fips180Long.repeatedByte");
        assertEq(length, 1_000_000);
        assertEq(fill, 0x61);
        assertEq(_digest(_repeated(uint8(fill), length)), vm.parseJsonBytes(json, ".fips180Long.digest"));
    }

    /// NIST's validation vectors: all 129 short messages (0 to 128 bytes),
    /// the 19 long messages of up to 2,048 bytes, and the longest, 12,800
    /// bytes.
    function test_nistCavpVectors() public view {
        string memory json = vm.readFile(string.concat(DIR, "nist-cavp.json"));
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 149, "cases in the file");
        uint256 longest;
        for (uint256 i = 0; i < count; i++) {
            string memory at = string.concat(".cases[", vm.toString(i), "]");
            bytes memory message = vm.parseJsonBytes(json, string.concat(at, ".message"));
            assertEq(message.length, vm.parseJsonUint(json, string.concat(at, ".length")));
            assertEq(
                _digest(message),
                vm.parseJsonBytes(json, string.concat(at, ".digest")),
                vm.parseJsonString(json, string.concat(at, ".name"))
            );
            if (message.length > longest) longest = message.length;
        }
        assertEq(longest, 12_800);
    }

    /// The hash of the signature check, h = SHA-512 mod L, for a known
    /// input: the empty string. Its digest is in the standard, and the
    /// number is reduced here with other arithmetic than the library's.
    function test_hashToScalarOfTheEmptyString() public view {
        bytes memory digest = _digest("");
        uint256 low;
        uint256 high;
        assembly ("memory-safe") {
            low := mload(add(digest, 0x20))
            high := mload(add(digest, 0x40))
        }
        (,, uint256 l,,) = probe.constants();
        // The digest is a 64-byte little-endian number: byte 0 is the lowest.
        uint256 expected;
        for (uint256 i = 64; i > 0; i--) {
            uint256 b = i > 32 ? uint8(bytes32(high)[i - 33]) : uint8(bytes32(low)[i - 1]);
            expected = addmod(mulmod(expected, 256, l), b, l);
        }
        assertEq(probe.hashToScalar(""), expected);
    }
}
