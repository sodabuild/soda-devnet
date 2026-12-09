// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

/// Checks that the tests run on a Prague EVM, as foundry.toml says. The light
/// client calls the BLS12-381 precompiles of EIP-2537. They do not exist on
/// Cancun, where these calls return empty data and the tests below fail.
contract ToolchainTest is Test {
    address internal constant BLS12_G1MSM = address(0x0c);
    address internal constant BLS12_G2ADD = address(0x0d);
    address internal constant BLS12_PAIRING_CHECK = address(0x0f);

    /// 0 * (point at infinity) is the point at infinity: 128 zero bytes.
    function test_prague_g1MsmPrecompileAnswers() public view {
        (bool ok, bytes memory out) = BLS12_G1MSM.staticcall(new bytes(160));
        assertTrue(ok, "G1MSM call failed");
        assertEq(out, new bytes(128));
    }

    /// Infinity plus infinity in G2 is infinity: 256 zero bytes.
    function test_prague_g2AddPrecompileAnswers() public view {
        (bool ok, bytes memory out) = BLS12_G2ADD.staticcall(new bytes(512));
        assertTrue(ok, "G2ADD call failed");
        assertEq(out, new bytes(256));
    }

    /// The pairing of two points at infinity is one.
    function test_prague_pairingPrecompileAnswers() public view {
        (bool ok, bytes memory out) = BLS12_PAIRING_CHECK.staticcall(new bytes(384));
        assertTrue(ok, "pairing call failed");
        assertEq(out, abi.encode(uint256(1)));
    }
}
