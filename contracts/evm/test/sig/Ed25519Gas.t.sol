// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ed25519Vectors} from "./Ed25519Vectors.sol";

/// Gas of one `Ed25519.verify`, written to snapshots/ed25519.json on every
/// run. The file is committed: a change in the measured gas shows up as a
/// diff, and CI fails if the committed file is not what the tests write.
///
/// What is measured: the gas used inside one call of
/// `Ed25519Caller.verify`, from its first opcode to its return. It is what
/// `vm.lastFrameGas` reports for the callee's frame. It leaves out what the
/// caller pays to make the call: the CALL itself, 2,600 gas for touching the
/// contract's address the first time, and the calldata.
///
/// Compiler settings: those of the `sig` profile in foundry.toml. solc
/// 0.8.28, EVM version prague, optimizer on with 200 runs, via_ir off.
///
/// `Ed25519Caller` stands in for the signature checker, which will also
/// parse the transaction and so cost more.
contract Ed25519GasTest is Ed25519Vectors {
    string private constant GROUP = "ed25519";

    /// Each measurement runs in a call that reverts, so nothing it touched
    /// stays warm for the next one.
    function _verifyGas(Sig memory c) internal returns (uint256 gasUsed) {
        try this.measureVerifyThenRevert(c.publicKey, c.r, c.s, c.message) {
            fail("the measuring call did not revert");
        } catch (bytes memory data) {
            bool accepted;
            (accepted, gasUsed) = abi.decode(data, (bool, uint256));
            assertTrue(accepted, c.name);
        }
    }

    function measureVerifyThenRevert(bytes32 publicKey, bytes32 r, bytes32 s, bytes calldata message) external view {
        bool accepted = verifier.verify(publicKey, r, s, message);
        uint256 gasUsed = vm.lastFrameGas().gasTotalUsed;
        bytes memory result = abi.encode(accepted, gasUsed);
        assembly ("memory-safe") {
            revert(add(result, 0x20), mload(result))
        }
    }

    function _record(string memory name, uint256 value) internal {
        vm.snapshotValue(GROUP, name, value);
    }

    function _recordSolanaCases(string memory prefix) private {
        string memory json = _read("solana-synthetic.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            _record(string.concat(prefix, c.name), _verifyGas(c));
        }
    }

    /// A check on the measuring method itself. The gas of the callee's frame
    /// must be a little below what the caller sees disappear around the call.
    /// The difference is the caller's own cost: the CALL, the first touch of
    /// the address (2,600) and writing the arguments into this test's memory,
    /// which is already large because the vector file was read into it.
    function test_gas_frameGasIsBelowWhatTheCallerPays() public view {
        Sig memory c = _load(_read("rfc8032.json"), "cases", 0);
        (bytes32 publicKey, bytes32 r, bytes32 s, bytes memory message) = (c.publicKey, c.r, c.s, c.message);
        uint256 before = gasleft();
        bool accepted = verifier.verify(publicKey, r, s, message);
        uint256 callerView = before - gasleft();
        uint256 frame = vm.lastFrameGas().gasTotalUsed;
        assertTrue(accepted);
        assertLt(frame, callerView, "the frame costs less than the call");
        assertLt(callerView - frame, 10_000, "and not much less");
    }

    /// Every measurement, in one test, so that a run writes the whole file or
    /// none of it. A run that picked single measurements would leave the
    /// committed file with only those.
    function test_gas_snapshot() public {
        // One verification of each synthetic Solana transaction.
        _recordSolanaCases("solana/");

        // One to nine SHA-512 blocks, four messages each, one key. The
        // largest message the signature checker accepts needs eight.
        string memory json = _read("sweep.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 36);
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            _record(string.concat("sweep/", c.name), _verifyGas(c));
        }

        // Sixteen keys, one message size.
        count = vm.parseJsonUint(json, ".spreadCount");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "spread", i);
            _record(string.concat("spread/", c.name), _verifyGas(c));
        }

        // SHA-512 alone, for inputs of one to nine blocks. The input is what
        // the verification hashes: 64 bytes and then the message.
        for (uint256 blocks = 1; blocks <= 9; blocks++) {
            bytes memory data = new bytes(128 * blocks - 17); // the longest input of `blocks` blocks
            for (uint256 i = 0; i < data.length; i++) {
                data[i] = bytes1(uint8(i * 131 + 7));
            }
            _record(string.concat("sha512/blocks-", vm.toString(blocks)), probe.sha512Gas(data));
        }

        // The deployed size of the smallest contract that uses the library,
        // against the 24,576 bytes a contract may have (EIP-170).
        uint256 size = address(verifier).code.length;
        assertLt(size, 24_576);
        _record("runtime-bytes/Ed25519Caller", size);

        // The transactions again on an Osaka EVM. The bytecode is unchanged;
        // Osaka prices the modexp precompile higher (EIP-7883). Last, because
        // the switch stays for the rest of the test.
        vm.setEvmVersion("osaka");
        _recordSolanaCases("osaka/solana/");
    }
}
