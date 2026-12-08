// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISignatureChecker} from "../../src/interfaces/ISignatureChecker.sol";
import {SignedTxVectors} from "./SignedTxVectors.sol";

/// The signature checker against spec/signature-checker.md: every vector of
/// vectors/signed-tx.json with its exact result, the worked example of the
/// note with the values the note prints, and what must hold for any bytes.
///
/// Every transaction here is synthetic. None was signed by a wallet.
contract SolanaSigCheckerTest is SignedTxVectors {
    // ------------------------------------------------------- the vectors

    /// Every vector: the two hashes, or the four bytes of the one error.
    ///
    /// In the same pass, two things about the file itself. No vector expects
    /// the checker to accept bytes that Solana rejects: the requirement of
    /// section 7 of the note. And each of the nineteen errors is the expected
    /// result of some vector, and no vector expects anything else.
    function test_everyVectorGivesItsExpectedResult() public view {
        string memory json = _readVectors();
        uint256 count = _count(json);
        string[19] memory names = _errorNames();
        uint256[19] memory seen;
        uint256 accepted;
        for (uint256 i = 0; i < count; i++) {
            Case memory c = _load(json, i);
            _assertCase(c);
            if (c.accept) {
                accepted++;
                assertTrue(c.solanaAccepts, string.concat(c.name, ": accepted, and Solana rejects it"));
                continue;
            }
            bool known;
            for (uint256 j = 0; j < names.length; j++) {
                if (keccak256(bytes(c.expected)) == keccak256(bytes(names[j]))) {
                    seen[j]++;
                    known = true;
                }
            }
            assertTrue(known, string.concat(c.name, ": unknown error ", c.expected));
        }
        assertEq(count, 143, "the number of vectors");
        assertEq(accepted, 18, "the number of accepted vectors");
        for (uint256 j = 0; j < names.length; j++) {
            assertGt(seen[j], 0, names[j]);
        }
    }

    /// The nineteen errors have nineteen different selectors, and they are
    /// the ones the interface declares.
    function test_theErrorSelectors() public pure {
        string[19] memory names = _errorNames();
        for (uint256 i = 0; i < names.length; i++) {
            for (uint256 j = i + 1; j < names.length; j++) {
                assertTrue(_selector(names[i]) != _selector(names[j]), names[i]);
            }
        }
        assertEq(_selector("TxTooLarge"), ISignatureChecker.TxTooLarge.selector);
        assertEq(_selector("TxTruncated"), ISignatureChecker.TxTruncated.selector);
        assertEq(_selector("UnsupportedVersion"), ISignatureChecker.UnsupportedVersion.selector);
        assertEq(_selector("NoSignatures"), ISignatureChecker.NoSignatures.selector);
        assertEq(_selector("SignatureCountMismatch"), ISignatureChecker.SignatureCountMismatch.selector);
        assertEq(_selector("BadHeader"), ISignatureChecker.BadHeader.selector);
        assertEq(_selector("BadKeyCount"), ISignatureChecker.BadKeyCount.selector);
        assertEq(_selector("BadCompactU16"), ISignatureChecker.BadCompactU16.selector);
        assertEq(_selector("BadProgramIndex"), ISignatureChecker.BadProgramIndex.selector);
        assertEq(_selector("BadAccountIndex"), ISignatureChecker.BadAccountIndex.selector);
        assertEq(_selector("InstructionNotAllowed"), ISignatureChecker.InstructionNotAllowed.selector);
        assertEq(_selector("BadComputeBudget"), ISignatureChecker.BadComputeBudget.selector);
        assertEq(_selector("DuplicateComputeBudget"), ISignatureChecker.DuplicateComputeBudget.selector);
        assertEq(_selector("MultipleMemos"), ISignatureChecker.MultipleMemos.selector);
        assertEq(_selector("NoMemo"), ISignatureChecker.NoMemo.selector);
        assertEq(_selector("LookupsNotAllowed"), ISignatureChecker.LookupsNotAllowed.selector);
        assertEq(_selector("TrailingBytes"), ISignatureChecker.TrailingBytes.selector);
        assertEq(_selector("OwnerNotSigner"), ISignatureChecker.OwnerNotSigner.selector);
        assertEq(_selector("BadSignature"), ISignatureChecker.BadSignature.selector);
    }

    // ------------------------------------------------ the worked example

    /// Section 2 of the note, with the values the note prints.
    function test_theWorkedExampleOfTheNote() public view {
        bytes32 owner = 0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a;
        bytes32 approvalIdOfExampleA = 0x5562e690e48b453a00754a64b39b5229e26706d42648d1c66c8ad6a9772ff216;

        string memory vectors = _readVectors();
        Case memory legacy = _named(vectors, "a-legacy");
        assertEq(legacy.owner, owner);
        assertEq(legacy.signedTx.length, 564);
        (bytes32 memoHash, bytes32 txHash) = checker.check(owner, legacy.signedTx);
        assertEq(memoHash, approvalIdOfExampleA);
        assertEq(txHash, 0x1259749cca2df0b6c79eed3266efbe1f874c7d24b2ce1a0856fa9d199e719ba8);

        Case memory versionZero = _named(vectors, "a-v0");
        assertEq(versionZero.signedTx.length, 566);
        (memoHash, txHash) = checker.check(owner, versionZero.signedTx);
        assertEq(memoHash, approvalIdOfExampleA);
        assertEq(txHash, 0xdb8307fe36c42e745e7284e8b923cb7ce383b9d4716578be0ffb4fec727e0299);
    }

    /// vectors/approval.json: each approval id is the hash of its memo, and
    /// the memo hash the checker returns for the transactions that carry
    /// examples A and E is the approval id of that example.
    function test_theMemoHashIsTheApprovalId() public view {
        string memory json = vm.readFile("../../vectors/approval.json");
        uint256 examples = vm.parseJsonUint(json, ".count");
        assertEq(examples, 5);
        bytes32[5] memory ids;
        for (uint256 i = 0; i < examples; i++) {
            string memory at = string.concat(".cases[", vm.toString(i), "].");
            bytes memory memo = bytes(vm.parseJsonString(json, string.concat(at, "memo")));
            ids[i] = vm.parseJsonBytes32(json, string.concat(at, "approvalId"));
            assertEq(keccak256(memo), ids[i], "the approval id is keccak256 of the memo");
            assertEq(memo.length, vm.parseJsonUint(json, string.concat(at, "memoLength")));
            assertEq(vm.parseJsonBytes(json, string.concat(at, "abiEncoded")).length, 352);
        }
        string memory vectors = _readVectors();
        assertEq(_named(vectors, "a-legacy").memoHash, ids[0], "example A");
        assertEq(_named(vectors, "a-budget-four").memoHash, ids[0], "example A");
        assertEq(_named(vectors, "e-largest-shape").memoHash, ids[4], "example E");
    }

    // --------------------------------------------- what holds for any bytes

    /// Every strict prefix of an accepted transaction is rule 2, wherever
    /// the cut falls: in a signature, in the header, in a key, in a list.
    function test_everyStrictPrefixIsTruncated() public view {
        string memory vectors = _readVectors();
        string[3] memory names = ["a-legacy", "a-v0", "e-largest-shape"];
        uint256 checked;
        for (uint256 n = 0; n < names.length; n++) {
            Case memory c = _named(vectors, names[n]);
            bytes memory prefix = c.signedTx;
            uint256 fullLength = prefix.length;
            assertGe(fullLength, 564);
            for (uint256 length = 0; length < fullLength; length++) {
                // Shorten the array in place. It is the same memory as
                // `c.signedTx`.
                assembly ("memory-safe") {
                    mstore(prefix, length)
                }
                _assertRejects(c.owner, prefix, "TxTruncated", string.concat(names[n], " cut at ", vm.toString(length)));
                checked++;
            }
        }
        assertEq(checked, 564 + 566 + 902, "every prefix was tried");
    }

    /// Any bytes after an accepted transaction are rule 18.
    function testFuzz_bytesAfterTheMessageAreRejected(bytes memory tail, bool versionZero) public view {
        vm.assume(tail.length > 0);
        Case memory c = versionZero ? exampleVersionZero : exampleLegacy;
        bytes memory longer = abi.encodePacked(c.signedTx, tail);
        if (longer.length > 964) _assertRejects(c.owner, longer, "TxTooLarge", "longer than 964 bytes");
        else _assertRejects(c.owner, longer, "TrailingBytes", "bytes after the message");
    }

    /// One changed bit anywhere in a one-signer transaction is rejected, with
    /// a named error: the bit is in the owner's signature or in the bytes it
    /// signs.
    function testFuzz_oneChangedBitIsRejected(uint256 position, uint8 bit, bool versionZero) public view {
        Case memory c = versionZero ? exampleVersionZero : exampleLegacy;
        position = bound(position, 0, c.signedTx.length - 1);
        c.signedTx[position] ^= bytes1(uint8(1 << (bit % 8)));
        (bool accepted,,, bytes memory revertData) = _call(c.owner, c.signedTx);
        assertFalse(accepted, "a changed transaction is accepted");
        assertTrue(_isNamedError(revertData), "not a named error");
    }

    /// A key is compared as all of its 32 bytes. One changed bit, at any of
    /// the 256 places, makes another key: the owner asked about is then not a
    /// signer, and a program whose key is one bit away from the Memo key or
    /// from the ComputeBudget key is another program.
    ///
    /// The fuzz test above changes one bit at a random place, and accepts any
    /// named error. This test tries every place of the four keys and names
    /// the error. A changed key in the transaction also breaks the
    /// signature, so the error shows that the parser stopped first.
    function test_everyBitOfAKeyCounts() public view {
        Case memory c = exampleLegacy;
        // Example A: key 0, the owner, is bytes 69 to 100. Key 1, the Memo
        // key, is bytes 101 to 132.
        for (uint256 bit = 0; bit < 256; bit++) {
            string memory what = string.concat("bit ", vm.toString(bit));
            bytes1 mask = bytes1(uint8(1 << (bit % 8)));

            // The key `check` is asked about.
            _assertRejects(c.owner ^ bytes32(uint256(1) << bit), c.signedTx, "OwnerNotSigner", what);

            // The owner's key in the transaction.
            c.signedTx[69 + bit / 8] ^= mask;
            _assertRejects(c.owner, c.signedTx, "OwnerNotSigner", what);
            c.signedTx[69 + bit / 8] ^= mask;

            // The Memo key in the transaction.
            c.signedTx[101 + bit / 8] ^= mask;
            _assertRejects(c.owner, c.signedTx, "InstructionNotAllowed", what);
            c.signedTx[101 + bit / 8] ^= mask;
        }
        _assertCase(c);

        // `a-budget-two`: key 1, bytes 101 to 132, is the ComputeBudget key.
        Case memory budget = _named(_readVectors(), "a-budget-two");
        for (uint256 bit = 0; bit < 256; bit++) {
            bytes1 mask = bytes1(uint8(1 << (bit % 8)));
            budget.signedTx[101 + bit / 8] ^= mask;
            _assertRejects(budget.owner, budget.signedTx, "InstructionNotAllowed", vm.toString(bit));
            budget.signedTx[101 + bit / 8] ^= mask;
        }
        _assertCase(budget);
    }

    /// With a separate fee payer, a changed bit in the fee payer's signature
    /// leaves the owner's signature valid: the checker accepts, `memoHash` is
    /// the same and `txHash` is another. A changed bit anywhere else is
    /// rejected. Section 8 of the note says why `txHash` does not name an
    /// approval.
    function testFuzz_onlyTheOwnersSignatureIsChecked(uint256 position, uint8 bit) public view {
        Case memory c = exampleSeparatePayer;
        position = bound(position, 0, c.signedTx.length - 1);
        c.signedTx[position] ^= bytes1(uint8(1 << (bit % 8)));
        (bool accepted, bytes32 memoHash, bytes32 txHash, bytes memory revertData) = _call(c.owner, c.signedTx);
        if (position >= 1 && position < 65) {
            assertTrue(accepted, "the fee payer's signature is not checked");
            assertEq(memoHash, c.memoHash);
            assertTrue(txHash != c.txHash);
            assertEq(txHash, keccak256(c.signedTx));
        } else {
            assertFalse(accepted, "a changed transaction is accepted");
            assertTrue(_isNamedError(revertData), "not a named error");
        }
    }

    /// Any bytes at all, with any owner: never accepted, never a panic or an
    /// empty revert. The answer is one of the nineteen errors.
    function testFuzz_randomBytesGiveANamedError(bytes32 owner, bytes memory signedTx) public view {
        (bool accepted,,, bytes memory revertData) = _call(owner, signedTx);
        assertFalse(accepted, "random bytes are accepted");
        assertTrue(_isNamedError(revertData), "not a named error");
    }

    /// Random bytes that start like a transaction, so that the parser gets
    /// past the header: one signature, a plausible header, the owner as key
    /// 0 and the Memo program as key 1, then the fuzzer's bytes.
    function testFuzz_randomInstructionsGiveANamedError(bytes memory body, uint8 keyCount, bool versionZero)
        public
        view
    {
        Case memory c = exampleLegacy;
        keyCount = uint8(bound(keyCount, 2, 4));
        bytes memory keys = new bytes(32 * uint256(keyCount));
        for (uint256 i = 0; i < 64; i++) {
            keys[i] = c.signedTx[69 + i];
        }
        bytes memory signedTx = abi.encodePacked(
            hex"01",
            new bytes(64),
            versionZero ? bytes(hex"80") : bytes(""),
            hex"010001",
            keyCount,
            keys,
            bytes32(0),
            body
        );
        (bool accepted,,, bytes memory revertData) = _call(c.owner, signedTx);
        assertFalse(accepted, "a transaction with a zero signature is accepted");
        assertTrue(_isNamedError(revertData), "not a named error");
    }

    /// The call takes no value and has no other entry point.
    function test_onlyCheckCanBeCalled() public {
        Case memory c = exampleLegacy;
        (bool success,) =
            address(checker).call{value: 1}(abi.encodeCall(ISignatureChecker.check, (c.owner, c.signedTx)));
        assertFalse(success, "check takes value");
        (success,) = address(checker).call("");
        assertFalse(success, "empty calldata is accepted");
        (success,) = address(checker).call(hex"12345678");
        assertFalse(success, "an unknown selector is accepted");
    }
}
