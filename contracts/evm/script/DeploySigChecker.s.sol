// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {ISignatureChecker} from "../src/interfaces/ISignatureChecker.sol";

/// @title DeploySigChecker
/// @notice Deploys `SolanaSigChecker` through the standard CREATE2 factory, so
/// its address depends only on its bytecode and is the same on every chain.
///
/// The script never deploys twice: if code is already at the address, it only
/// checks it. Either way it ends by checking that the code at the address is
/// byte for byte the code of this build, and that the worked example of
/// spec/signature-checker.md gives the hashes the note prints.
///
///   forge script script/DeploySigChecker.s.sol                          (predict only)
///   forge script script/DeploySigChecker.s.sol --rpc-url <url> \
///       --private-key <key> --broadcast                                   (deploy)
///
/// The checker reads no storage and has no constructor arguments and no owner,
/// so the deployer gets no rights over it.
contract DeploySigChecker is Script {
    // CREATE2_FACTORY comes from forge-std: 0x4e59b44847b379578588920cA78FbF26c0B4956C,
    // the deterministic deployment proxy present on most chains,
    // https://github.com/Arachnid/deterministic-deployment-proxy.

    /// Zero. A new salt would give a second address for the same code.
    bytes32 internal constant SALT = bytes32(0);

    string internal constant ARTIFACT = "SolanaSigChecker.sol:SolanaSigChecker";

    function initCode() public view returns (bytes memory) {
        return vm.getCode(ARTIFACT);
    }

    /// The address the checker of this build has on every chain.
    function predict() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(initCode()), CREATE2_FACTORY);
    }

    function run() external returns (address checker) {
        checker = predict();
        console2.log("SolanaSigChecker address:", checker);
        console2.log("init code keccak256:");
        console2.logBytes32(keccak256(initCode()));

        if (checker.code.length == 0) {
            require(CREATE2_FACTORY.code.length > 0, "no CREATE2 factory on this chain");
            vm.startBroadcast();
            (bool ok, bytes memory ret) = CREATE2_FACTORY.call(abi.encodePacked(SALT, initCode()));
            vm.stopBroadcast();
            require(ok && ret.length == 20 && address(bytes20(ret)) == checker, "CREATE2 deployment failed");
            console2.log("deployed");
        } else {
            console2.log("already deployed, checking only");
        }

        verifyDeployed(checker);
    }

    /// The code at `checker` is this build's, and it answers the worked example.
    function verifyDeployed(address checker) public view {
        require(
            keccak256(checker.code) == keccak256(vm.getDeployedCode(ARTIFACT)), "code at the address is not this build"
        );

        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/../../vectors/signed-tx.json"));
        require(
            keccak256(bytes(vm.parseJsonString(json, ".cases[0].name"))) == keccak256("a-legacy"),
            "vectors: the first case is not the worked example"
        );
        bytes32 owner = vm.parseJsonBytes32(json, ".cases[0].owner");
        bytes memory signedTx = vm.parseJsonBytes(json, ".cases[0].signedTx");
        (bytes32 memoHash, bytes32 txHash) = ISignatureChecker(checker).check(owner, signedTx);
        require(memoHash == vm.parseJsonBytes32(json, ".cases[0].memoHash"), "worked example: wrong memo hash");
        require(txHash == vm.parseJsonBytes32(json, ".cases[0].txHash"), "worked example: wrong transaction hash");
        console2.log("worked example: memo hash and transaction hash match");
    }
}
