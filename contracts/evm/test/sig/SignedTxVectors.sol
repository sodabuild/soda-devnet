// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ISignatureChecker} from "../../src/interfaces/ISignatureChecker.sol";
import {SolanaSigChecker} from "../../src/sig/SolanaSigChecker.sol";

/// Shared by the tests of the signature checker: the contract under test and
/// the reading of vectors/signed-tx.json at the repository root.
///
/// The file is written by scripts/vectors/gen-signed-tx.mjs. Every
/// transaction in it is synthetic: built and signed by that script, not by a
/// wallet. Each case carries:
///
///   `expected`       "accept", with `memoHash` and `txHash`, or the name of
///                    the one error `check` must revert with.
///   `solanaAccepts`  whether Solana's own parser accepts the bytes and the
///                    owner's signature verifies. crates/sig-oracle checks
///                    this with the real crates.
abstract contract SignedTxVectors is Test {
    struct Case {
        string name;
        bytes32 owner;
        bytes signedTx;
        string expected;
        bool accept;
        bytes32 memoHash;
        bytes32 txHash;
        bool solanaAccepts;
    }

    string internal constant VECTORS = "../../vectors/signed-tx.json";
    bytes32 private constant ACCEPT = keccak256("accept");

    ISignatureChecker internal checker;

    /// Three accepted transactions the fuzz tests start from, kept in storage
    /// so that a fuzz run does not read the file again: the worked example of
    /// the note, its version 0 form, and the same with a separate fee payer.
    Case internal exampleLegacy;
    Case internal exampleVersionZero;
    Case internal exampleSeparatePayer;

    function setUp() public virtual {
        checker = new SolanaSigChecker();
        string memory json = _readVectors();
        exampleLegacy = _named(json, "a-legacy");
        exampleVersionZero = _named(json, "a-v0");
        exampleSeparatePayer = _named(json, "a-separate-payer");
    }

    /// The whole file. Read it once in a test and pass it on: it is large.
    function _readVectors() internal view returns (string memory) {
        return vm.readFile(VECTORS);
    }

    function _count(string memory json) internal pure returns (uint256) {
        return vm.parseJsonUint(json, ".count");
    }

    function _at(uint256 i, string memory field) private pure returns (string memory) {
        return string.concat(".cases[", vm.toString(i), "].", field);
    }

    function _load(string memory json, uint256 i) internal pure returns (Case memory c) {
        c.name = vm.parseJsonString(json, _at(i, "name"));
        c.owner = vm.parseJsonBytes32(json, _at(i, "owner"));
        c.signedTx = vm.parseJsonBytes(json, _at(i, "signedTx"));
        c.expected = vm.parseJsonString(json, _at(i, "expected"));
        c.accept = keccak256(bytes(c.expected)) == ACCEPT;
        if (c.accept) {
            c.memoHash = vm.parseJsonBytes32(json, _at(i, "memoHash"));
            c.txHash = vm.parseJsonBytes32(json, _at(i, "txHash"));
        }
        c.solanaAccepts = vm.parseJsonBool(json, _at(i, "solanaAccepts"));
    }

    /// The case with this name.
    function _named(string memory json, string memory name) internal pure returns (Case memory c) {
        bytes32 wanted = keccak256(bytes(name));
        uint256 count = _count(json);
        for (uint256 i = 0; i < count; i++) {
            if (keccak256(bytes(vm.parseJsonString(json, _at(i, "name")))) == wanted) return _load(json, i);
        }
        revert(string.concat("no such case: ", name));
    }

    /// The four bytes `check` reverts with for the error of this name.
    function _selector(string memory errorName) internal pure returns (bytes4) {
        return bytes4(keccak256(bytes(string.concat(errorName, "()"))));
    }

    /// The nineteen errors of the note, by name.
    function _errorNames() internal pure returns (string[19] memory) {
        return [
            "TxTooLarge",
            "TxTruncated",
            "UnsupportedVersion",
            "NoSignatures",
            "SignatureCountMismatch",
            "BadHeader",
            "BadKeyCount",
            "BadCompactU16",
            "BadProgramIndex",
            "BadAccountIndex",
            "InstructionNotAllowed",
            "BadComputeBudget",
            "DuplicateComputeBudget",
            "MultipleMemos",
            "NoMemo",
            "LookupsNotAllowed",
            "TrailingBytes",
            "OwnerNotSigner",
            "BadSignature"
        ];
    }

    /// Calls `check` and returns what happened, without reverting.
    function _call(bytes32 owner, bytes memory signedTx)
        internal
        view
        returns (bool accepted, bytes32 memoHash, bytes32 txHash, bytes memory revertData)
    {
        bool success;
        bytes memory data;
        (success, data) = address(checker).staticcall(abi.encodeCall(ISignatureChecker.check, (owner, signedTx)));
        if (!success) return (false, 0, 0, data);
        assertEq(data.length, 64, "check returns two words");
        (memoHash, txHash) = abi.decode(data, (bytes32, bytes32));
        accepted = true;
    }

    /// True if `revertData` is exactly the four bytes of one named error.
    function _isNamedError(bytes memory revertData) internal pure returns (bool) {
        if (revertData.length != 4) return false;
        string[19] memory names = _errorNames();
        for (uint256 i = 0; i < names.length; i++) {
            if (bytes4(revertData) == _selector(names[i])) return true;
        }
        return false;
    }

    /// `check` must revert with exactly the four bytes of this error.
    function _assertRejects(bytes32 owner, bytes memory signedTx, string memory errorName, string memory what)
        internal
        view
    {
        (bool accepted,,, bytes memory revertData) = _call(owner, signedTx);
        assertFalse(accepted, string.concat(what, ": accepted, expected ", errorName));
        assertEq(revertData, abi.encodePacked(_selector(errorName)), string.concat(what, ": expected ", errorName));
    }

    /// `check` must give the result the case expects.
    function _assertCase(Case memory c) internal view {
        if (!c.accept) {
            _assertRejects(c.owner, c.signedTx, c.expected, c.name);
            return;
        }
        (bool accepted, bytes32 memoHash, bytes32 txHash, bytes memory revertData) = _call(c.owner, c.signedTx);
        assertTrue(accepted, string.concat(c.name, ": rejected with ", vm.toString(revertData)));
        assertEq(memoHash, c.memoHash, string.concat(c.name, ": memoHash"));
        assertEq(txHash, c.txHash, string.concat(c.name, ": txHash"));
        assertEq(txHash, keccak256(c.signedTx), string.concat(c.name, ": txHash is the hash of the bytes"));
    }
}
