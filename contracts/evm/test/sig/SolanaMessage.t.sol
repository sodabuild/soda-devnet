// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SignedTxVectors} from "./SignedTxVectors.sol";
import {SolanaSigCheckerProbe} from "./SolanaSigCheckerProbe.sol";

/// Parts of the parser tried on every value they can meet, where that is
/// few enough to try them all: the two bytes of a length, each one-byte field
/// of the worked example, and the test of a list of account indexes.
///
/// "A" below is the worked example of spec/signature-checker.md, section 2,
/// the vector `a-legacy`. Its offsets are the ones the note gives.
contract SolanaMessageTest is SignedTxVectors {
    SolanaSigCheckerProbe private probe;

    function setUp() public override {
        super.setUp();
        probe = new SolanaSigCheckerProbe();
    }

    /// The outcome of `check`: "accept", or the name of the error.
    function _outcome(bytes32 owner, bytes memory signedTx) private view returns (string memory) {
        (bool accepted,,, bytes memory revertData) = _call(owner, signedTx);
        if (accepted) return "accept";
        string[19] memory names = _errorNames();
        for (uint256 i = 0; i < names.length; i++) {
            if (revertData.length == 4 && bytes4(revertData) == _selector(names[i])) return names[i];
        }
        return "not a named error";
    }

    function _assertOutcome(bytes memory signedTx, string memory expected, string memory what) private view {
        assertEq(_outcome(exampleLegacy.owner, signedTx), expected, what);
    }

    /// `a` with the bytes from `start` up to `end` replaced by `middle`.
    function _spliced(bytes memory a, uint256 start, uint256 end, bytes memory middle)
        private
        pure
        returns (bytes memory out)
    {
        out = new bytes(start + middle.length + a.length - end);
        for (uint256 i = 0; i < start; i++) {
            out[i] = a[i];
        }
        for (uint256 i = 0; i < middle.length; i++) {
            out[start + i] = middle[i];
        }
        for (uint256 i = end; i < a.length; i++) {
            out[start + middle.length + i - end] = a[i];
        }
    }

    // ------------------------------------------------ lengths, rule 11

    /// Every way to write a length in two bytes, in place of the data length
    /// of A, which is `89 03` for 393. The second byte must be from 0x01 to
    /// 0x7f. Then the value decides: 393 is A itself, more runs past the
    /// end, less leaves bytes over.
    function test_everyTwoByteLength() public view {
        uint256 accepted;
        // One call for each first byte, so that each starts with empty
        // memory: 32,768 calls of `check` in all.
        for (uint256 first = 0x80; first < 0x100; first++) {
            accepted += this.everySecondByteAfter(first);
        }
        assertEq(accepted, 1, "one way to write 393");
    }

    function everySecondByteAfter(uint256 first) external view returns (uint256 accepted) {
        bytes memory a = exampleLegacy.signedTx;
        assertEq(uint8(a[169]), 0x89);
        assertEq(uint8(a[170]), 0x03);
        a[169] = bytes1(uint8(first));
        for (uint256 second = 0; second < 0x100; second++) {
            a[170] = bytes1(uint8(second));
            uint256 value = (first & 0x7f) | (second << 7);
            bytes4 expected;
            if (second == 0 || second >= 0x80) expected = _selector("BadCompactU16");
            else if (value > 393) expected = _selector("TxTruncated");
            else if (value < 393) expected = _selector("TrailingBytes");
            (bool success, bytes memory result) =
                address(checker).staticcall(abi.encodeCall(checker.check, (exampleLegacy.owner, a)));
            if (expected == bytes4(0)) {
                assertTrue(success, "393 written the one right way is A itself");
                accepted++;
            } else {
                assertFalse(success);
                assertEq(result.length, 4);
                assertEq(bytes4(result), expected);
            }
            // Give back the memory of this call.
            assembly {
                mstore(0x40, add(add(a, 0x20), mload(a)))
            }
        }
    }

    /// Every length of one byte in the same place: the value is the byte,
    /// always less than what follows, so bytes are left over.
    function test_everyOneByteLength() public view {
        for (uint256 value = 0; value < 0x80; value++) {
            bytes memory shorter = _spliced(exampleLegacy.signedTx, 169, 171, abi.encodePacked(uint8(value)));
            _assertOutcome(shorter, "TrailingBytes", vm.toString(value));
        }
    }

    /// The same rule at the two other lengths of an instruction and at the
    /// instruction count: a second byte of zero, or one with its top bit
    /// set, is rule 11 wherever the length stands.
    function test_aBadSecondByteIsRuleElevenAtEveryLength() public view {
        // Byte 165 is the instruction count, 167 the number of account
        // indexes, 169 the data length.
        uint256[3] memory places = [uint256(165), 167, 169];
        for (uint256 p = 0; p < places.length; p++) {
            for (uint256 second = 0; second < 0x100; second++) {
                if (second != 0 && second < 0x80) continue;
                bytes memory changed = _spliced(
                    exampleLegacy.signedTx, places[p], places[p] + 1, abi.encodePacked(uint8(0x81), uint8(second))
                );
                _assertOutcome(
                    changed, "BadCompactU16", string.concat(vm.toString(places[p]), " ", vm.toString(second))
                );
            }
        }
    }

    // --------------------------------------------- the one-byte fields

    /// Every value of each one-byte field of A.
    function test_everyValueOfTheOneByteFields() public view {
        for (uint256 value = 0; value < 0x100; value++) {
            bytes memory a = exampleLegacy.signedTx;
            string memory v = vm.toString(value);

            // Byte 0, the signature count.
            a[0] = bytes1(uint8(value));
            string memory outcome = _outcome(exampleLegacy.owner, a);
            if (value == 0) assertEq(outcome, "NoSignatures", v);
            else if (value >= 0x80) assertEq(outcome, "UnsupportedVersion", v);
            else if (value == 1) assertEq(outcome, "accept", v);
            else if (value > 8) assertEq(outcome, "TxTruncated", v);
            else assertTrue(!_same(outcome, "accept") && !_same(outcome, "not a named error"), v);
            a[0] = 0x01;

            // Byte 65, num_required_signatures, and the first byte of the
            // message.
            a[65] = bytes1(uint8(value));
            outcome = _outcome(exampleLegacy.owner, a);
            if (value == 1) assertEq(outcome, "accept", v);
            else if (value > 0x80) assertEq(outcome, "UnsupportedVersion", v);
            else if (value < 0x80) assertEq(outcome, "SignatureCountMismatch", v);
            // 0x80 makes the rest a version 0 message whose header is
            // `00 01 02`: zero required signatures.
            else assertEq(outcome, "SignatureCountMismatch", v);
            a[65] = 0x01;

            // Byte 66, num_readonly_signed_accounts.
            a[66] = bytes1(uint8(value));
            assertEq(_outcome(exampleLegacy.owner, a), value == 0 ? "accept" : "BadHeader", v);
            a[66] = 0x00;

            // Byte 67, num_readonly_unsigned_accounts. A has one key that
            // does not sign. Zero is allowed, but it is not what was signed.
            a[67] = bytes1(uint8(value));
            assertEq(
                _outcome(exampleLegacy.owner, a), value == 1 ? "accept" : value == 0 ? "BadSignature" : "BadHeader", v
            );
            a[67] = 0x01;

            // Byte 68, the key count. With one key, the one read-only key
            // of the header has no place.
            a[68] = bytes1(uint8(value));
            outcome = _outcome(exampleLegacy.owner, a);
            if (value == 0 || value >= 0x80) assertEq(outcome, "BadKeyCount", v);
            else if (value == 1) assertEq(outcome, "BadHeader", v);
            else if (value == 2) assertEq(outcome, "accept", v);
            else assertTrue(!_same(outcome, "accept") && !_same(outcome, "not a named error"), v);
            a[68] = 0x02;

            // Byte 166, the program index of the one instruction.
            a[166] = bytes1(uint8(value));
            assertEq(_outcome(exampleLegacy.owner, a), value == 1 ? "accept" : "BadProgramIndex", v);
            a[166] = 0x01;

            // Byte 168, the one account index. Index 1 is allowed, but it is
            // not what was signed.
            a[168] = bytes1(uint8(value));
            assertEq(
                _outcome(exampleLegacy.owner, a),
                value == 0 ? "accept" : value == 1 ? "BadSignature" : "BadAccountIndex",
                v
            );
        }
    }

    function _same(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    /// The first byte of a version 0 message: only 0x80 is version 0. The
    /// lookup count, the last byte: only zero is accepted.
    function test_everyVersionByteAndLookupCount() public view {
        for (uint256 value = 0; value < 0x100; value++) {
            bytes memory a = exampleVersionZero.signedTx;
            a[65] = bytes1(uint8(value));
            string memory outcome = _outcome(exampleVersionZero.owner, a);
            if (value == 0x80) assertEq(outcome, "accept");
            else if (value > 0x80) assertEq(outcome, "UnsupportedVersion");
            else assertTrue(!_same(outcome, "accept") && !_same(outcome, "not a named error"));
            a[65] = 0x80;

            a[a.length - 1] = bytes1(uint8(value));
            assertEq(_outcome(exampleVersionZero.owner, a), value == 0 ? "accept" : "LookupsNotAllowed");
        }
    }

    // ------------------------------------- account indexes, rule 13

    /// The parser tests a list of account indexes 32 at a time. For every
    /// key count from 1 to 127, for lists that end before, on and after a
    /// 32-byte boundary, and for every place in the list: a list of the
    /// largest allowed index passes, and one index that is the key count or
    /// more fails, wherever it stands. The bytes before and after the list
    /// are 0xff and must not count.
    function test_ruleThirteenForEveryKeyCountAndPlace() public view {
        uint256[6] memory lengths = [uint256(1), 31, 32, 33, 64, 70];
        for (uint256 bound = 1; bound < 0x80; bound++) {
            for (uint256 n = 0; n < lengths.length; n++) {
                uint256 length = lengths[n];
                bytes memory data = new bytes(5 + length + 40);
                for (uint256 i = 0; i < data.length; i++) {
                    data[i] = i >= 5 && i < 5 + length ? bytes1(uint8(bound - 1)) : bytes1(0xff);
                }
                assertFalse(probe.anyByteAtLeast(data, 5, 5 + length, bound), "the largest allowed index");
                // Three places are enough for the long lists: the first, the
                // last, and one that moves with the key count.
                uint256[3] memory places = [uint256(0), length - 1, bound % length];
                for (uint256 p = 0; p < places.length; p++) {
                    uint256 at = 5 + places[p];
                    data[at] = bytes1(uint8(bound));
                    assertTrue(probe.anyByteAtLeast(data, 5, 5 + length, bound), "an index equal to the key count");
                    data[at] = 0xff;
                    assertTrue(probe.anyByteAtLeast(data, 5, 5 + length, bound), "the index 255");
                    data[at] = 0x80;
                    assertTrue(probe.anyByteAtLeast(data, 5, 5 + length, bound), "the index 128");
                    data[at] = bytes1(uint8(bound - 1));
                }
            }
            assertFalse(probe.anyByteAtLeast(hex"ffff", 1, 1, bound), "an empty list");
        }
    }

    /// Every place in a list of 70, for three key counts.
    function test_ruleThirteenAtEveryPlace() public view {
        uint256[3] memory bounds = [uint256(1), 26, 127];
        for (uint256 b = 0; b < bounds.length; b++) {
            bytes memory data = new bytes(70);
            for (uint256 at = 0; at < 70; at++) {
                assertFalse(probe.anyByteAtLeast(data, 0, 70, bounds[b]));
                data[at] = bytes1(uint8(bounds[b]));
                assertTrue(probe.anyByteAtLeast(data, 0, 70, bounds[b]), vm.toString(at));
                // Outside the list it does not count.
                if (at > 0) assertFalse(probe.anyByteAtLeast(data, 0, at, bounds[b]), vm.toString(at));
                if (at < 69) assertFalse(probe.anyByteAtLeast(data, at + 1, 70, bounds[b]), vm.toString(at));
                data[at] = 0x00;
            }
        }
    }

    /// Against the plain loop, on random lists.
    function testFuzz_ruleThirteenIsThePlainLoop(bytes memory data, uint256 start, uint256 end, uint256 bound)
        public
        view
    {
        end = bound_(end, 0, data.length);
        start = bound_(start, 0, end);
        bound = bound_(bound, 1, 0x7f);
        // Mostly small values, so that both answers happen.
        for (uint256 i = 0; i < data.length; i++) {
            if (uint8(data[i]) % 5 != 0) data[i] = bytes1(uint8(data[i]) % uint8(bound + 1));
        }
        bool plain = false;
        for (uint256 i = start; i < end; i++) {
            if (uint8(data[i]) >= bound) plain = true;
        }
        assertEq(probe.anyByteAtLeast(data, start, end, bound), plain);
    }

    function bound_(uint256 value, uint256 low, uint256 high) private pure returns (uint256) {
        return bound(value, low, high);
    }
}
