// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SolanaMessage} from "../../src/sig/SolanaMessage.sol";
import {SignedTxVectors} from "./SignedTxVectors.sol";
import {SolanaSigCheckerProbe} from "./SolanaSigCheckerProbe.sol";

/// The signature checker and memory.
///
/// The ed25519 code underneath works in the memory above the free memory
/// pointer, and its curve engine writes six words at the fixed address 0x880
/// whatever is there. `Ed25519.verify` promises to hide that: on return the
/// pointer is where it was and every byte below it is unchanged.
///
/// The parser's data is in that protected memory: the `Parsed` struct. These
/// tests fail if the signature check changes it, or anything else the
/// caller had allocated, or the results of `check`. They run the check from
/// frames whose memory is in many states, so that the struct lies below, on,
/// across and above the range the engine writes to.
contract SolanaSigCheckerMemoryTest is SignedTxVectors {
    /// Where the curve engine writes whatever the caller has there.
    uint256 private constant FIXED_START = 0x880;
    uint256 private constant FIXED_END = 0x940;
    /// Where a call's allocated memory starts.
    uint256 private constant FRAME_START = 0x80;
    /// The size of the `Parsed` struct in memory: five words.
    uint256 private constant PARSED_SIZE = 0xa0;

    SolanaSigCheckerProbe private probe;

    function setUp() public override {
        super.setUp();
        probe = new SolanaSigCheckerProbe();
    }

    function _state(uint256 allocated, uint256 misalign, uint256 dirty)
        private
        pure
        returns (SolanaSigCheckerProbe.MemoryState memory)
    {
        return SolanaSigCheckerProbe.MemoryState({
            allocated: allocated,
            misalign: misalign,
            dirty: dirty,
            seed: keccak256(abi.encode(allocated, misalign, dirty))
        });
    }

    /// How much the caller allocates before the check, in the states the
    /// tests of the whole check use. The `Parsed` struct is allocated next:
    /// below the fixed range, across its start, on it, inside it, across its
    /// end and far above it.
    function _sizes() private pure returns (uint256[10] memory) {
        return [uint256(0), 0x20, 0x760, 0x7c0, 0x800, 0x840, 0x880, 0x8c0, 0x1000, 0x4000];
    }

    /// Where `parsedAcrossVerify` puts the struct when nothing is allocated
    /// in front of it.
    function _lowestParsedAt() private view returns (uint256 parsedAt) {
        (,, parsedAt,,) = probe.parsedAcrossVerify(exampleLegacy.owner, exampleLegacy.signedTx, _state(0, 0, 0));
        assertLt(parsedAt, FIXED_START - 0x200, "the struct starts well below the fixed range");
    }

    /// The same states for `parsedAcrossVerify`, given as where the struct
    /// is to start.
    function _parsedPositions() private pure returns (uint256[10] memory) {
        return [
            uint256(0), // as low as it goes
            FIXED_START - 0x200,
            FIXED_START - PARSED_SIZE, // ends where the fixed range starts
            FIXED_START - 0x40, // across the start
            FIXED_START, // on it
            FIXED_START + 0x20, // inside: the range is one word longer than the struct
            FIXED_END - 0x20, // across the end
            FIXED_END, // just above
            0x1000,
            0x4000
        ];
    }

    // ------------------------------------------------- the parser's data

    /// What the parser returns for the worked example of the note: the
    /// offsets section 2 of the note gives.
    function test_theParserFindsTheOffsetsOfTheNote() public view {
        SolanaMessage.Parsed memory parsed = probe.parse(exampleLegacy.signedTx);
        assertEq(parsed.messageStart, 65, "the message starts at byte 65");
        assertEq(parsed.signerCount, 1);
        assertEq(parsed.keysStart, 69, "key 0 is at byte 69");
        assertEq(parsed.memoStart, 171, "the memo is at bytes 171 to 563");
        assertEq(parsed.memoLength, 393);
        assertEq(probe.signerIndex(exampleLegacy.owner, exampleLegacy.signedTx), 0);

        parsed = probe.parse(exampleVersionZero.signedTx);
        assertEq(parsed.messageStart, 65);
        assertEq(parsed.keysStart, 70, "one byte later: the version byte");
        assertEq(parsed.memoStart, 172);
        assertEq(parsed.memoLength, 393);

        parsed = probe.parse(exampleSeparatePayer.signedTx);
        assertEq(parsed.messageStart, 129, "two signatures");
        assertEq(parsed.signerCount, 2);
        assertEq(probe.signerIndex(exampleSeparatePayer.owner, exampleSeparatePayer.signedTx), 1);
    }

    /// The states do put the struct where they are meant to.
    function test_theStatesPutTheParsedStructAcrossTheFixedRange() public view {
        Case memory c = exampleLegacy;
        uint256 lowest = _lowestParsedAt();
        uint256[10] memory positions = _parsedPositions();
        for (uint256 i = 1; i < positions.length; i++) {
            (,, uint256 parsedAt,,) = probe.parsedAcrossVerify(c.owner, c.signedTx, _state(positions[i] - lowest, 0, 0));
            assertEq(parsedAt, positions[i], "the struct is where the state puts it");
        }
        assertLt(positions[3], FIXED_START);
        assertGt(positions[3] + PARSED_SIZE, FIXED_START, "one state puts it across the start of the range");
        assertLt(positions[6], FIXED_END);
        assertGt(positions[6] + PARSED_SIZE, FIXED_END, "one state puts it across the end of the range");
    }

    /// One transaction in one state: the struct, the copy of the memo and
    /// everything else allocated must come through the signature check
    /// unchanged.
    function _checkParsedSurvives(Case memory c, bool valid, SolanaSigCheckerProbe.MemoryState memory state)
        private
        view
    {
        (bool ok, uint256 intact,, uint256 freeBefore, uint256 freeAfter) =
            probe.parsedAcrossVerify(c.owner, c.signedTx, state);
        assertEq(ok, valid, string.concat(c.name, ": the answer of the signature check"));
        assertEq(intact & 1, 1, string.concat(c.name, ": the signature check changed the parser's data"));
        assertEq(intact & 2, 2, string.concat(c.name, ": the signature check changed the copy of the memo"));
        assertEq(intact & 4, 4, string.concat(c.name, ": the signature check changed allocated memory"));
        assertEq(freeAfter, freeBefore, string.concat(c.name, ": the free memory pointer moved"));
    }

    function _checkParsedSurvivesInEveryState(Case memory c, bool valid) private view {
        uint256 lowest = _lowestParsedAt();
        uint256[10] memory positions = _parsedPositions();
        uint256[3] memory misalign = [uint256(0), 1, 31];
        for (uint256 i = 0; i < positions.length; i++) {
            uint256 allocated = i == 0 ? 0 : positions[i] - lowest;
            for (uint256 j = 0; j < misalign.length; j++) {
                _checkParsedSurvives(c, valid, _state(allocated, misalign[j], 0));
                _checkParsedSurvives(c, valid, _state(allocated, misalign[j], 0x3000));
            }
        }
    }

    /// The parser's data survives the signature check of an accepted
    /// transaction, in every state.
    function test_theParsedDataSurvivesTheSignatureCheck() public view {
        string memory json = _readVectors();
        _checkParsedSurvivesInEveryState(_named(json, "a-legacy"), true);
        _checkParsedSurvivesInEveryState(_named(json, "e-largest-shape"), true);
        _checkParsedSurvivesInEveryState(_named(json, "size-964"), true);
    }

    /// And of one the signature check rejects, at each place it can stop: a
    /// refused key, a small-order key, a small-order R, S out of range, and
    /// an equation that does not hold.
    function test_theParsedDataSurvivesARejectedSignature() public view {
        string memory json = _readVectors();
        _checkParsedSurvivesInEveryState(_named(json, "refused-key-1"), false);
        _checkParsedSurvivesInEveryState(_named(json, "small-order-key-5"), false);
        _checkParsedSurvivesInEveryState(_named(json, "small-order-r-identity"), false);
        _checkParsedSurvivesInEveryState(_named(json, "s-plus-l"), false);
        _checkParsedSurvivesInEveryState(_named(json, "memo-bit-flipped"), false);
    }

    // ------------------------------------------------- the whole check

    /// `check` from a frame in one state: the same two hashes, the caller's
    /// memory unchanged, and exactly one struct allocated.
    function _checkWholeCheck(Case memory c, SolanaSigCheckerProbe.MemoryState memory state) private view {
        (bytes32 memoHash, bytes32 txHash, bool intact, uint256 freeBefore, uint256 freeAfter) =
            probe.checkInMemoryState(c.owner, c.signedTx, state);
        assertEq(memoHash, c.memoHash, string.concat(c.name, ": memoHash"));
        assertEq(txHash, c.txHash, string.concat(c.name, ": txHash"));
        assertTrue(intact, string.concat(c.name, ": the check changed memory the caller had allocated"));
        assertEq(freeAfter, freeBefore + PARSED_SIZE, string.concat(c.name, ": the check allocates the struct only"));
    }

    /// Every accepted vector gives its two hashes in every state.
    function test_theCheckGivesTheSameResultInEveryMemoryState() public view {
        string memory json = _readVectors();
        uint256 count = _count(json);
        uint256[10] memory sizes = _sizes();
        uint256 accepted;
        for (uint256 i = 0; i < count; i++) {
            Case memory c = _load(json, i);
            if (!c.accept) continue;
            accepted++;
            for (uint256 j = 0; j < sizes.length; j++) {
                _checkWholeCheck(c, _state(sizes[j], 0, 0));
                _checkWholeCheck(c, _state(sizes[j], 7, 0x3000));
            }
        }
        assertEq(accepted, 18);
    }

    /// Every rejected vector gives its error in a state where the caller's
    /// memory covers the fixed range and the memory above the pointer is
    /// dirty.
    function test_theCheckGivesTheSameErrorInADirtyMemoryState() public {
        string memory json = _readVectors();
        uint256 count = _count(json);
        SolanaSigCheckerProbe.MemoryState memory state = _state(0x840, 7, 0x3000);
        uint256 rejected;
        for (uint256 i = 0; i < count; i++) {
            Case memory c = _load(json, i);
            if (c.accept) continue;
            rejected++;
            try probe.checkInMemoryState(c.owner, c.signedTx, state) {
                fail(string.concat(c.name, ": accepted"));
            } catch (bytes memory revertData) {
                assertEq(revertData, abi.encodePacked(_selector(c.expected)), c.name);
            }
        }
        assertEq(rejected, 125);
    }

    /// A fresh transaction, or the same with one bit of its message changed,
    /// from a frame in a random memory state.
    function testFuzz_theCheckDoesNotDependOnMemory(
        uint256 allocated,
        uint256 misalign,
        uint256 dirty,
        uint256 position,
        bool change,
        bool versionZero
    ) public {
        Case memory c = versionZero ? exampleVersionZero : exampleLegacy;
        SolanaSigCheckerProbe.MemoryState memory state =
            _state(bound(allocated, 0, 0x3000), bound(misalign, 0, 31), bound(dirty, 0, 0x3000));
        if (!change) {
            _checkWholeCheck(c, state);
            _checkParsedSurvives(c, true, state);
            return;
        }
        // A changed bit in the memo: the transaction still parses, and the
        // signature no longer holds.
        position = bound(position, 180, 560);
        c.signedTx[position] ^= 0x01;
        _checkParsedSurvives(c, false, state);
        try probe.checkInMemoryState(c.owner, c.signedTx, state) {
            fail("a changed transaction is accepted");
        } catch (bytes memory revertData) {
            assertEq(revertData, abi.encodePacked(_selector("BadSignature")));
        }
    }
}
