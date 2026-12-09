// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeploySigChecker} from "../../script/DeploySigChecker.s.sol";

/// The deploy script of the signature checker, run on the test chain.
contract DeploySigCheckerTest is Test {
    /// The checker's address on every chain that has the standard CREATE2
    /// factory. It is part of every account address. If this test fails, the
    /// checker's bytecode changed: that moves every account address, and the
    /// address rule of CONTRIBUTING.md applies. Update this value and
    /// contracts/evm/deployments/ in the same pull request.
    address internal constant EXPECTED = 0xe77dC2F89c9726851d288DAeb1f9BF2ed501840c;

    DeploySigChecker internal script;

    function setUp() public {
        script = new DeploySigChecker();
    }

    function test_predictedAddressIsPinned() public view {
        assertEq(script.predict(), EXPECTED);
    }

    function test_runDeploysAtThePredictedAddress() public {
        assertEq(EXPECTED.code.length, 0);
        address checker = script.run();
        assertEq(checker, EXPECTED);
        assertEq(keccak256(checker.code), keccak256(vm.getDeployedCode("SolanaSigChecker.sol:SolanaSigChecker")));
    }

    function test_runTwiceDoesNotDeployAgain() public {
        script.run();
        uint256 nonceBefore = vm.getNonce(address(script));
        assertEq(script.run(), EXPECTED);
        assertEq(vm.getNonce(address(script)), nonceBefore);
    }

    function test_verifyRejectsOtherCode() public {
        vm.etch(EXPECTED, hex"00");
        vm.expectRevert(bytes("code at the address is not this build"));
        script.verifyDeployed(EXPECTED);
    }
}
