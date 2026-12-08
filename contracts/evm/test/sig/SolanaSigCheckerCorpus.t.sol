// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SignedTxVectors} from "./SignedTxVectors.sol";

/// The differential test: the signature checker against a corpus of signed
/// transactions that crates/sig-oracle generates from a seed.
///
/// A case is a valid transaction in one of the allowed shapes, or a changed
/// copy of one. For each case the oracle computed, from the bytes alone:
///
///   `expected`       the checker's rules written a second time, in Rust,
///                    with Solana's own `Signature::verify` for the
///                    signature: "accept" with the two hashes, or one error.
///   `solanaAccepts`  Solana's own parser and signature check
///                    (agave-transaction-view 10.1.0, solana-signature
///                    3.6.0).
///   `stricterThanSolana`
///                    where the rules reject and Solana accepts: the rule of
///                    the note that explains it.
///
/// This test fails on any case where the contract accepts and Solana
/// rejects, on any case where the contract rejects, Solana accepts and no
/// rule explains it, and on any case where the contract does not give
/// exactly `expected`.
///
/// Two corpora. The first 200 cases of the default seed are committed in
/// vectors/signed-tx-fuzz-sample.jsonl and run with every `forge test`. The
/// large corpus is not committed: scripts/sig-fuzz.sh generates it and runs
/// `test_theWholeCorpus` over it.
///
/// Every transaction is synthetic. None was signed by a wallet.
contract SolanaSigCheckerCorpusTest is SignedTxVectors {
    string private constant SAMPLE = "../../vectors/signed-tx-fuzz-sample.jsonl";
    bytes32 private constant ACCEPT_WORD = keccak256("accept");

    /// What a run over a corpus saw.
    struct Totals {
        uint256 cases;
        uint256 accepted;
        uint256 stricter;
        uint256[19] byError;
    }

    /// One line of a corpus: one case.
    function _checkLine(string memory line, Totals memory totals) private view {
        string memory id = vm.toString(vm.parseJsonUint(line, ".id"));
        bytes32 owner = vm.parseJsonBytes32(line, ".owner");
        bytes memory signedTx = vm.parseJsonBytes(line, ".signedTx");
        string memory expected = vm.parseJsonString(line, ".expected");
        bool solanaAccepts = vm.parseJsonBool(line, ".solanaAccepts");
        // The oracle marks a case it could not account for. It also fails
        // itself, so such a corpus should never reach this test.
        assertFalse(vm.keyExistsJson(line, ".problem"), string.concat("case ", id, ": the oracle reports a problem"));

        (bool accepted, bytes32 memoHash, bytes32 txHash, bytes memory revertData) = _call(owner, signedTx);

        // The requirement: whenever the checker accepts, Solana accepts.
        if (accepted) {
            assertTrue(solanaAccepts, string.concat("case ", id, ": UNSAFE, the checker accepts and Solana rejects"));
        }
        // The other direction must be one the note lists.
        if (!accepted && solanaAccepts) {
            assertTrue(
                vm.keyExistsJson(line, ".stricterThanSolana"),
                string.concat("case ", id, ": the checker rejects, Solana accepts, and no rule explains it")
            );
            totals.stricter++;
        }

        // And the checker gives exactly what the rules written in Rust give.
        totals.cases++;
        if (keccak256(bytes(expected)) == ACCEPT_WORD) {
            assertTrue(accepted, string.concat("case ", id, ": rejected with ", vm.toString(revertData)));
            assertEq(memoHash, vm.parseJsonBytes32(line, ".memoHash"), string.concat("case ", id, ": memoHash"));
            assertEq(txHash, vm.parseJsonBytes32(line, ".txHash"), string.concat("case ", id, ": txHash"));
            totals.accepted++;
            return;
        }
        assertFalse(accepted, string.concat("case ", id, ": accepted, expected ", expected));
        assertEq(revertData, abi.encodePacked(_selector(expected)), string.concat("case ", id, ": expected ", expected));
        string[19] memory names = _errorNames();
        for (uint256 i = 0; i < names.length; i++) {
            if (bytes4(revertData) == _selector(names[i])) totals.byError[i]++;
        }
    }

    /// Every line of the file at `path`.
    function _run(string memory path) private returns (Totals memory totals) {
        // One case costs up to 600,000 gas and a corpus has thousands. The
        // gas of this loop is not what is being tested.
        vm.pauseGasMetering();
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        while (true) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            _checkLine(line, totals);
            // Give back the memory of this case: nothing of it is used
            // again. Without this the test's memory grows with every line.
            assembly {
                mstore(0x40, freePointer)
            }
        }
        vm.closeFile(path);
        vm.resumeGasMetering();
    }

    function _log(Totals memory totals) private {
        emit log_named_uint("cases", totals.cases);
        emit log_named_uint("accepted", totals.accepted);
        emit log_named_uint("rejected by the checker and accepted by Solana, each explained by a rule", totals.stricter);
        string[19] memory names = _errorNames();
        for (uint256 i = 0; i < names.length; i++) {
            emit log_named_uint(names[i], totals.byError[i]);
        }
    }

    /// The committed sample: the first 200 cases of the default seed.
    function test_theCommittedSample() public {
        Totals memory totals = _run(SAMPLE);
        assertEq(totals.cases, 200, "the sample has 200 cases");
        assertGt(totals.accepted, 50, "a good share of the sample is accepted");
        assertGt(totals.stricter, 10);
    }

    /// The large corpus, when scripts/sig-fuzz.sh has made one. It names the
    /// file in SIG_FUZZ_CORPUS and the least number of cases it must hold in
    /// SIG_FUZZ_MIN_CASES. Without the first this test is skipped.
    function test_theWholeCorpus() public {
        string memory path = vm.envOr("SIG_FUZZ_CORPUS", string(""));
        if (bytes(path).length == 0) {
            vm.skip(true);
            return;
        }
        Totals memory totals = _run(path);
        _log(totals);
        assertGe(totals.cases, vm.envOr("SIG_FUZZ_MIN_CASES", uint256(10_000)), "the corpus is too small");
        // A corpus this size reaches every error and accepts a good share.
        assertGt(totals.accepted * 5, totals.cases, "less than a fifth of the corpus is accepted");
        string[19] memory names = _errorNames();
        for (uint256 i = 0; i < names.length; i++) {
            assertGt(totals.byError[i], 0, string.concat(names[i], " is never reached"));
        }
    }
}
