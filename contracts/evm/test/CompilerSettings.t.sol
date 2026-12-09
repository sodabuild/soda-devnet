// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

/// The compiler settings each contract was really built with, read from the
/// build output. The settings decide the bytecode and so every account
/// address: they are the lines marked ADDRESS in foundry.toml.
///
/// Everything is built through the IR pipeline except the signature checker's
/// code under src/sig/ and what imports it, which foundry.toml sends to the
/// `sig` compiler profile. This test fails if a change to foundry.toml, or an
/// import from src/sig/ in the wrong place, moves a contract from one side to
/// the other.
contract CompilerSettingsTest is Test {
    function _artifact(string memory path) private view returns (string memory) {
        return vm.readFile(string.concat("forge-out/", path));
    }

    /// What every contract shares: solc 0.8.28, EVM version prague, the
    /// optimizer on with 200 runs, and no metadata in the bytecode.
    function _checkShared(string memory json, string memory path) private pure {
        assertEq(vm.parseJsonString(json, ".metadata.compiler.version"), "0.8.28+commit.7893614a", path);
        assertEq(vm.parseJsonString(json, ".metadata.settings.evmVersion"), "prague", path);
        assertTrue(vm.parseJsonBool(json, ".metadata.settings.optimizer.enabled"), path);
        assertEq(vm.parseJsonUint(json, ".metadata.settings.optimizer.runs"), 200, path);
        assertEq(vm.parseJsonString(json, ".metadata.settings.metadata.bytecodeHash"), "none", path);
        assertFalse(vm.parseJsonBool(json, ".metadata.settings.metadata.appendCBOR"), path);
    }

    /// The compiler writes `viaIR` into a contract's settings only when it is
    /// on.
    function _viaIr(string memory json) private view returns (bool) {
        return vm.keyExistsJson(json, ".metadata.settings.viaIR") && vm.parseJsonBool(json, ".metadata.settings.viaIR");
    }

    /// The prototype contracts and the tests that pin them are built through
    /// the IR pipeline.
    function test_theProjectIsBuiltThroughTheIrPipeline() public view {
        string[6] memory paths = [
            "AlpenglowSim.sol/SodaAccount.json",
            "AlpenglowSim.sol/SodaAccountFactory.json",
            "AlpenglowSim.sol/SolanaLightClient.json",
            "PrototypeAccount.t.sol/PrototypeAccountTest.json",
            "PrototypeMerkle.t.sol/PrototypeMerkleTest.json",
            "Toolchain.t.sol/ToolchainTest.json"
        ];
        for (uint256 i = 0; i < paths.length; i++) {
            string memory json = _artifact(paths[i]);
            _checkShared(json, paths[i]);
            assertTrue(_viaIr(json), paths[i]);
        }
    }

    /// The signature checker's code is built without it, with every other
    /// setting the same.
    function test_theSignatureCheckerIsBuiltWithoutTheIrPipeline() public view {
        string[3] memory paths = [
            "Ed25519Caller.sol/Ed25519Caller.json",
            "Ed25519Probe.sol/Ed25519Probe.json",
            "Ed25519.t.sol/Ed25519Test.json"
        ];
        for (uint256 i = 0; i < paths.length; i++) {
            string memory json = _artifact(paths[i]);
            _checkShared(json, paths[i]);
            assertFalse(_viaIr(json), paths[i]);
        }
    }

    /// A test on the IR side cannot import from src/sig/: the import would
    /// move the test to the other side. It can deploy a contract of that side
    /// from the build output and call it. Here: `Ed25519Caller` and test 1 of
    /// RFC 8032, section 7.1, a signature over the empty message.
    function test_aContractOfTheSigSideCanBeDeployedFromTheBuildOutput() public {
        address caller = vm.deployCode("Ed25519Caller.sol:Ed25519Caller");
        (bool success, bytes memory result) = caller.staticcall(
            abi.encodeWithSignature(
                "verify(bytes32,bytes32,bytes32,bytes)",
                bytes32(0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a),
                bytes32(0xe5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155),
                bytes32(0x5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b),
                bytes("")
            )
        );
        assertTrue(success);
        assertTrue(abi.decode(result, (bool)), "the signature is accepted");
        // The deployed code is the build output of the `sig` side.
        assertEq(
            caller.code,
            vm.parseJsonBytes(_artifact("Ed25519Caller.sol/Ed25519Caller.json"), ".deployedBytecode.object")
        );
    }

    /// This test itself is on the IR side: it imports nothing from src/sig/.
    function test_thisTestIsBuiltThroughTheIrPipeline() public view {
        string memory json = _artifact("CompilerSettings.t.sol/CompilerSettingsTest.json");
        _checkShared(json, "CompilerSettings.t.sol");
        assertTrue(_viaIr(json));
    }
}
