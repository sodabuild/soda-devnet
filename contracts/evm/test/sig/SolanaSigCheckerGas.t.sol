// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISignatureChecker} from "../../src/interfaces/ISignatureChecker.sol";
import {SolanaMessage} from "../../src/sig/SolanaMessage.sol";
import {SolanaSigChecker} from "../../src/sig/SolanaSigChecker.sol";
import {Ed25519Caller} from "./Ed25519Caller.sol";
import {SignedTxVectors} from "./SignedTxVectors.sol";
import {SolanaSigCheckerProbe} from "./SolanaSigCheckerProbe.sol";

/// Gas of one `check`, end to end, written to snapshots/sig-checker.json on
/// every run. The file is committed: a change in the measured gas shows up as
/// a diff, and CI fails if the committed file is not what the tests write.
///
/// What is measured: the gas used inside one call of
/// `SolanaSigChecker.check`, from its first opcode to its return. It is what
/// `vm.lastFrameGas` reports for the callee's frame. It leaves out what the
/// caller pays to make the call: the CALL itself, 2,600 gas for touching the
/// checker's address the first time, and the calldata.
///
/// Three figures for each transaction:
///
///   check/      the whole check.
///   parse/      the same frame without rule 20: rules 1 to 19 and the two
///               hashes, measured on `SolanaSigCheckerProbe`.
///   ed25519/    rule 20 alone: one `Ed25519.verify` over the same key,
///               signature and message, measured on `Ed25519Caller`.
///
/// The first is a little less than the sum of the other two, because each of
/// those is a call of its own and pays for its own entry and its own copy
/// of the arguments.
///
/// Compiler settings: those of the `sig` profile in foundry.toml. solc
/// 0.8.28, EVM version prague, optimizer on with 200 runs, via_ir off.
/// Measured on forge's local EVM, not on a real chain. Every transaction is
/// synthetic.
///
/// THE GUARD. gas-baseline/sig-checker.json holds the figures of 2026-12-08.
/// `test_gas_snapshot` fails if a figure it measures is more than 5 percent
/// above its baseline, or has no baseline. The snapshot file moves with
/// every change. The baseline moves only when someone edits it, in a commit
/// that says why.
///
/// THE STATED MOST. The documents tell a caller what to allow for the most
/// expensive check the checker can accept: `MOST_PRAGUE` and `MOST_OSAKA`
/// below. `test_gas_snapshot` fails if a whole check it measures is above
/// the stated figure, or if the highest is more than 1,000 gas below it. So
/// the figure in the documents cannot fall behind a costlier transaction
/// added here, and it cannot be left too high after a saving. A gas ceiling
/// set from the documents rests on this.
contract SolanaSigCheckerGasTest is SignedTxVectors {
    string private constant GROUP = "sig-checker";
    string private constant BASELINE = "gas-baseline/sig-checker.json";

    /// What docs/results/2026-12-08-sig-checker-gas.md says to allow for one
    /// check of the most expensive accepted transaction, with modexp at the
    /// Prague price and at the Osaka price. Change them with that document.
    uint256 private constant MOST_PRAGUE = 591_000;
    uint256 private constant MOST_OSAKA = 607_000;

    SolanaSigCheckerProbe private probe;
    Ed25519Caller private verifier;

    /// Every figure of this run, for the guard.
    string[] private recordedNames;
    uint256[] private recordedValues;

    function setUp() public override {
        super.setUp();
        probe = new SolanaSigCheckerProbe();
        verifier = new Ed25519Caller();
    }

    function _record(string memory name, uint256 value) private {
        vm.snapshotValue(GROUP, name, value);
        recordedNames.push(name);
        recordedValues.push(value);
    }

    // ------------------------------------------------------- measuring

    /// Which frame to measure.
    enum Part {
        Check,
        Parse,
        Ed25519
    }

    /// Each measurement runs in a call that reverts, so nothing it touched
    /// stays warm for the next one.
    function _gas(Part part, bytes32 owner, bytes memory signedTx) private returns (uint256 gasUsed) {
        try this.measureThenRevert(part, owner, signedTx) {
            fail("the measuring call did not revert");
        } catch (bytes memory data) {
            gasUsed = abi.decode(data, (uint256));
        }
    }

    function measureThenRevert(Part part, bytes32 owner, bytes calldata signedTx) external view {
        if (part == Part.Check) {
            checker.check(owner, signedTx);
        } else if (part == Part.Parse) {
            probe.checkWithoutSignature(owner, signedTx);
        } else {
            // The same key, signature and message the check verifies.
            SolanaMessage.Parsed memory parsed = probe.parse(signedTx);
            uint256 at = 1 + 64 * probe.signerIndex(owner, signedTx);
            bytes32 r = bytes32(signedTx[at:at + 32]);
            bytes32 s = bytes32(signedTx[at + 32:at + 64]);
            require(verifier.verify(owner, r, s, signedTx[parsed.messageStart:]), "the signature is not valid");
        }
        uint256 gasUsed = vm.lastFrameGas().gasTotalUsed;
        bytes memory result = abi.encode(gasUsed);
        assembly ("memory-safe") {
            revert(add(result, 0x20), mload(result))
        }
    }

    /// The three figures of one accepted transaction.
    function _recordTransaction(string memory name, bytes32 owner, bytes memory signedTx) private {
        // It is accepted, and by the probe's two halves too.
        checker.check(owner, signedTx);
        _record(string.concat("check/", name), _gas(Part.Check, owner, signedTx));
        _record(string.concat("parse/", name), _gas(Part.Parse, owner, signedTx));
        _record(string.concat("ed25519/", name), _gas(Part.Ed25519, owner, signedTx));
    }

    /// The seven synthetic transactions of the ed25519 gas experiment, from
    /// vectors/ed25519/solana-synthetic.json.
    function _recordSynthetic(string memory prefix, bool allThree) private {
        string memory json = vm.readFile("../../vectors/ed25519/solana-synthetic.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 7);
        for (uint256 i = 0; i < count; i++) {
            string memory at = string.concat(".cases[", vm.toString(i), "].");
            string memory name = string.concat("synthetic/", vm.parseJsonString(json, string.concat(at, "name")));
            bytes32 owner = vm.parseJsonBytes32(json, string.concat(at, "publicKey"));
            bytes memory signedTx = vm.parseJsonBytes(json, string.concat(at, "signedTx"));
            if (allThree) {
                (bytes32 memoHash, bytes32 txHash) = checker.check(owner, signedTx);
                assertEq(memoHash, vm.parseJsonBytes32(json, string.concat(at, "memoHash")), name);
                assertEq(txHash, keccak256(signedTx), name);
                _recordTransaction(name, owner, signedTx);
            } else {
                _record(string.concat(prefix, "check/", name), _gas(Part.Check, owner, signedTx));
            }
        }
    }

    /// Vectors of vectors/signed-tx.json: the worked example, the largest
    /// shape a page builds, and six ways to fill a transaction to the
    /// 964-byte limit. `extra-most-parser-work` is the one with the most
    /// work for the parser. `extra-most-gas` adds the most work for the
    /// signature check: the most gas found for an accepted transaction.
    function _vectorNames() private pure returns (string[10] memory) {
        return [
            "a-legacy",
            "a-v0",
            "a-budget-four",
            "e-largest-shape",
            "unused-keys-12",
            "size-964",
            "memo-793-bytes",
            "extra-most-account-indexes",
            "extra-most-parser-work",
            "extra-most-gas"
        ];
    }

    // ------------------------------------------------------- the tests

    /// A check on the measuring method itself. The gas of the checker's
    /// frame must be a little below what the caller sees disappear around
    /// the call.
    function test_gas_frameGasIsBelowWhatTheCallerPays() public view {
        Case memory c = exampleLegacy;
        (bytes32 owner, bytes memory signedTx) = (c.owner, c.signedTx);
        uint256 before = gasleft();
        checker.check(owner, signedTx);
        uint256 callerView = before - gasleft();
        uint256 frame = vm.lastFrameGas().gasTotalUsed;
        assertLt(frame, callerView, "the frame costs less than the call");
        assertLt(callerView - frame, 10_000, "and not much less");
    }

    /// Every measurement, in one test, so that a run writes the whole file or
    /// none of it. Then the guard.
    function test_gas_snapshot() public {
        // The seven synthetic transactions of the ed25519 gas experiment.
        _recordSynthetic("", true);

        // Vectors of the signature checker.
        string memory json = _readVectors();
        string[10] memory names = _vectorNames();
        for (uint256 i = 0; i < names.length; i++) {
            Case memory c = _named(json, names[i]);
            assertTrue(c.accept, names[i]);
            _recordTransaction(string.concat("vector/", names[i]), c.owner, c.signedTx);
        }

        // A rejected transaction stops early. Two of them: one byte too
        // long, and a valid shape with a signature that does not hold.
        Case memory rejected = _named(json, "too-large-965");
        _record("reject/too-large-965", _rejectGas(rejected));
        rejected = _named(json, "memo-bit-flipped");
        _record("reject/memo-bit-flipped", _rejectGas(rejected));

        // The deployed size, against the 24,576 bytes a contract may have
        // (EIP-170), and the size of the code that deploys it.
        uint256 size = address(checker).code.length;
        assertLt(size, 24_576);
        _record("runtime-bytes/SolanaSigChecker", size);
        _record("creation-bytes/SolanaSigChecker", type(SolanaSigChecker).creationCode.length);

        // The transactions again on an Osaka EVM. The bytecode is unchanged;
        // Osaka prices the modexp precompile higher (EIP-7883). Last, because
        // the switch stays for the rest of the test.
        vm.setEvmVersion("osaka");
        _recordSynthetic("osaka/", false);
        for (uint256 i = 0; i < names.length; i++) {
            Case memory c = _named(json, names[i]);
            _record(string.concat("osaka/check/vector/", names[i]), _gas(Part.Check, c.owner, c.signedTx));
        }

        _guard();
        _statedMost();
    }

    /// The gas of the frame of a `check` that reverts.
    function _rejectGas(Case memory c) private returns (uint256 gasUsed) {
        try this.measureRejectThenRevert(c.owner, c.signedTx) {
            fail("the measuring call did not revert");
        } catch (bytes memory data) {
            gasUsed = abi.decode(data, (uint256));
        }
    }

    function measureRejectThenRevert(bytes32 owner, bytes calldata signedTx) external view {
        (bool success,) = address(checker).staticcall(abi.encodeCall(ISignatureChecker.check, (owner, signedTx)));
        require(!success, "the transaction was accepted");
        uint256 gasUsed = vm.lastFrameGas().gasTotalUsed;
        bytes memory result = abi.encode(gasUsed);
        assembly ("memory-safe") {
            revert(add(result, 0x20), mload(result))
        }
    }

    /// No whole check measured is above the figure the documents state, and
    /// the highest is within 1,000 gas of it.
    function _statedMost() private view {
        uint256 highestPrague;
        uint256 highestOsaka;
        for (uint256 i = 0; i < recordedNames.length; i++) {
            string memory name = recordedNames[i];
            uint256 value = recordedValues[i];
            if (_startsWith(name, "check/")) {
                assertLe(value, MOST_PRAGUE, string.concat(name, ": above the stated most, Prague"));
                if (value > highestPrague) highestPrague = value;
            } else if (_startsWith(name, "osaka/check/")) {
                assertLe(value, MOST_OSAKA, string.concat(name, ": above the stated most, Osaka"));
                if (value > highestOsaka) highestOsaka = value;
            }
        }
        assertGe(highestPrague + 1000, MOST_PRAGUE, "the stated most is more than 1,000 above any check, Prague");
        assertGe(highestOsaka + 1000, MOST_OSAKA, "the stated most is more than 1,000 above any check, Osaka");
    }

    function _startsWith(string memory text, string memory prefix) private pure returns (bool) {
        bytes memory t = bytes(text);
        bytes memory p = bytes(prefix);
        if (t.length < p.length) return false;
        for (uint256 i = 0; i < p.length; i++) {
            if (t[i] != p[i]) return false;
        }
        return true;
    }

    /// No figure may be more than 5 percent above its baseline, and every
    /// figure has one.
    function _guard() private view {
        string memory baseline = vm.readFile(BASELINE);
        assertEq(
            vm.parseJsonKeys(baseline, "$").length, recordedNames.length, "a baseline for every figure, and no more"
        );
        for (uint256 i = 0; i < recordedNames.length; i++) {
            string memory name = recordedNames[i];
            string memory key = string.concat("$['", name, "']");
            assertTrue(vm.keyExistsJson(baseline, key), string.concat(name, ": no baseline"));
            uint256 allowed = vm.parseJsonUint(baseline, key) * 105 / 100;
            assertLe(recordedValues[i], allowed, string.concat(name, ": more than 5 percent above its baseline"));
        }
    }
}
