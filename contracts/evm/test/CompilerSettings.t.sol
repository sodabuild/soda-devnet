// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ISignatureChecker} from "../src/interfaces/ISignatureChecker.sol";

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
        string[6] memory paths = [
            "SolanaSigChecker.sol/SolanaSigChecker.json",
            "SolanaSigCheckerProbe.sol/SolanaSigCheckerProbe.json",
            "SolanaSigChecker.t.sol/SolanaSigCheckerTest.json",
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

    /// The way a contract of the IR side reaches the signature checker: it
    /// imports the interface from src/interfaces/, which both sides may
    /// import, and is given the address of a checker deployed from the build
    /// output. Here: the worked example of spec/signature-checker.md,
    /// section 2, with the two hashes the note prints.
    function test_theCheckerIsCalledThroughItsInterfaceFromTheIrSide() public {
        ISignatureChecker checker = ISignatureChecker(vm.deployCode("SolanaSigChecker.sol:SolanaSigChecker"));
        assertEq(
            address(checker).code,
            vm.parseJsonBytes(_artifact("SolanaSigChecker.sol/SolanaSigChecker.json"), ".deployedBytecode.object")
        );
        string memory vectors = vm.readFile("../../vectors/signed-tx.json");
        assertEq(vm.parseJsonString(vectors, ".cases[0].name"), "a-legacy");
        bytes memory signedTx = vm.parseJsonBytes(vectors, ".cases[0].signedTx");
        bytes32 owner = 0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a;
        (bytes32 memoHash, bytes32 txHash) = checker.check(owner, signedTx);
        assertEq(memoHash, 0x5562e690e48b453a00754a64b39b5229e26706d42648d1c66c8ad6a9772ff216);
        assertEq(txHash, 0x1259749cca2df0b6c79eed3266efbe1f874c7d24b2ce1a0856fa9d199e719ba8);

        signedTx[200] ^= 0x01;
        vm.expectRevert(ISignatureChecker.BadSignature.selector);
        checker.check(owner, signedTx);
    }

    /// This test itself is on the IR side: it imports nothing from src/sig/.
    /// The interface it imports is in src/interfaces/.
    function test_thisTestIsBuiltThroughTheIrPipeline() public view {
        string memory json = _artifact("CompilerSettings.t.sol/CompilerSettingsTest.json");
        _checkShared(json, "CompilerSettings.t.sol");
        assertTrue(_viaIr(json));
    }
}
