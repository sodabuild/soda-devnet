// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SodaAccount, SodaAccountFactory} from "../../AlpenglowSim.sol";

// Pins the behaviour of the prototype's `SodaAccount` and `SodaAccountFactory`
// before the rewrite. Nothing here describes the new design.
//
// What the prototype account checks, in this order:
//   1. the nonce equals the account's nonce              else "nonce"
//   2. block.timestamp <= deadline                       else "deadline"
//   3. the light client has a root for the block id      else "block not final"
//   4. the approval leaf is under that root              else "approval not in block"
//   5. the call to the target succeeds                   else "call failed"
//
// The approval leaf is keccak256 of these 184 bytes, with no padding between
// fields:
//   chain id       32 bytes, big endian
//   account        20 bytes
//   owner          32 bytes
//   target         20 bytes
//   value          32 bytes, big endian
//   keccak256 of the calldata, 32 bytes
//   nonce           8 bytes, big endian
//   deadline        8 bytes, big endian

/// The only light client function the account reads: `finalized(blockId)`,
/// the approvals root of a finalized block, or zero.
contract MockLightClient {
    mapping(bytes32 => bytes32) public finalized;

    function setFinalized(bytes32 blockId, bytes32 root) external {
        finalized[blockId] = root;
    }
}

contract CallTarget {
    uint256 public calls;
    address public lastSender;
    uint256 public lastValue;
    uint256 public lastArg;

    function ping(uint256 arg) external payable returns (uint256) {
        calls += 1;
        lastSender = msg.sender;
        lastValue = msg.value;
        lastArg = arg;
        return arg + 1;
    }

    function fail() external pure {
        revert("target says no");
    }
}

abstract contract PrototypeFixture is Test {
    bytes32 internal constant OWNER = keccak256("a Solana wallet key");
    bytes32 internal constant PATH = bytes32(0);
    bytes32 internal constant BLOCK_ID = keccak256("a finalized block");
    uint64 internal constant NOW = 1_800_000_000;
    uint64 internal constant DEADLINE = NOW + 600;

    MockLightClient internal lc;
    CallTarget internal target;
    address internal relayer = makeAddr("relayer");

    function _setUpFixture() internal {
        vm.warp(NOW);
        lc = new MockLightClient();
        target = new CallTarget();
    }

    /// The approval leaf, built field by field with explicit widths so it does
    /// not share code with the contract's `abi.encodePacked` call.
    function _leaf(
        address account,
        bytes32 owner,
        address to,
        uint256 value,
        bytes memory data,
        uint64 nonce,
        uint64 deadline
    ) internal view returns (bytes32) {
        bytes memory packed = bytes.concat(
            bytes32(block.chainid),
            bytes20(account),
            owner,
            bytes20(to),
            bytes32(value),
            keccak256(data),
            bytes8(nonce),
            bytes8(deadline)
        );
        assertEq(packed.length, 184, "leaf preimage is 184 bytes");
        return keccak256(packed);
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function _noProof() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _ping(uint256 arg) internal pure returns (bytes memory) {
        return abi.encodeCall(CallTarget.ping, (arg));
    }
}

contract PrototypeAccountTest is PrototypeFixture {
    SodaAccount internal account;

    function setUp() public {
        _setUpFixture();
        account = new SodaAccount(OWNER, address(lc));
        vm.deal(address(account), 1 ether);
    }

    /// Finalizes a block that holds exactly one approval, so the leaf is the
    /// root and the proof is empty.
    function _approve(address to, uint256 value, bytes memory data, uint64 nonce, uint64 deadline) internal {
        lc.setFinalized(BLOCK_ID, _leaf(address(account), OWNER, to, value, data, nonce, deadline));
    }

    function test_constructor_storesOwnerAndLightClient() public view {
        assertEq(account.owner(), OWNER);
        assertEq(address(account.lc()), address(lc));
        assertEq(account.nonce(), 0);
    }

    function test_execute_makesTheApprovedCall() public {
        _approve(address(target), 0.25 ether, _ping(41), 0, DEADLINE);

        // Anyone may carry the approval. The call comes from the account.
        vm.prank(relayer);
        bytes memory ret = account.execute(address(target), 0.25 ether, _ping(41), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(abi.decode(ret, (uint256)), 42, "return data is passed back");
        assertEq(target.calls(), 1);
        assertEq(target.lastSender(), address(account));
        assertEq(target.lastValue(), 0.25 ether);
        assertEq(target.lastArg(), 41);
        assertEq(address(account).balance, 0.75 ether);
        assertEq(account.nonce(), 1);
    }

    function test_execute_acceptsAMerkleProof() public {
        bytes32 mine = _leaf(address(account), OWNER, address(target), 0, _ping(7), 0, DEADLINE);
        bytes32 other = keccak256("another approval in the same block");
        lc.setFinalized(BLOCK_ID, _pair(mine, other));
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = other;

        account.execute(address(target), 0, _ping(7), 0, DEADLINE, BLOCK_ID, proof);

        assertEq(target.lastArg(), 7);
        assertEq(account.nonce(), 1);
    }

    function test_execute_rejectsAWrongNonce() public {
        // The approval is valid in every other way, so only the nonce check
        // can be what fails.
        _approve(address(target), 0, _ping(1), 1, DEADLINE);

        vm.expectRevert(bytes("nonce"));
        account.execute(address(target), 0, _ping(1), 1, DEADLINE, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 0);
        assertEq(target.calls(), 0);
    }

    function testFuzz_execute_rejectsEveryNonceButTheCurrentOne(uint64 wrong) public {
        vm.assume(wrong != 0);
        _approve(address(target), 0, _ping(1), wrong, DEADLINE);

        vm.expectRevert(bytes("nonce"));
        account.execute(address(target), 0, _ping(1), wrong, DEADLINE, BLOCK_ID, _noProof());
    }

    function test_execute_rejectsAReplay() public {
        _approve(address(target), 0, _ping(1), 0, DEADLINE);
        account.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        vm.expectRevert(bytes("nonce"));
        account.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(target.calls(), 1);
        assertEq(account.nonce(), 1);
    }

    function test_execute_rejectsAPassedDeadline() public {
        _approve(address(target), 0, _ping(1), 0, DEADLINE);
        vm.warp(uint256(DEADLINE) + 1);

        vm.expectRevert(bytes("deadline"));
        account.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 0);
        assertEq(target.calls(), 0);
    }

    /// The deadline is inclusive: the last second still works.
    function test_execute_acceptsTheDeadlineSecond() public {
        _approve(address(target), 0, _ping(1), 0, DEADLINE);
        vm.warp(DEADLINE);

        account.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 1);
    }

    /// The prototype has no limit on how far ahead a deadline may be.
    function testFuzz_execute_deadlineIsTheOnlyTimeRule(uint64 deadline, uint64 time) public {
        _approve(address(target), 0, _ping(1), 0, deadline);
        vm.warp(time);

        if (time > deadline) {
            vm.expectRevert(bytes("deadline"));
        }
        account.execute(address(target), 0, _ping(1), 0, deadline, BLOCK_ID, _noProof());

        assertEq(account.nonce(), time > deadline ? 0 : 1);
    }

    function test_execute_rejectsABlockThatIsNotFinal() public {
        // The light client holds no root for this block id.
        assertEq(lc.finalized(BLOCK_ID), bytes32(0));

        vm.expectRevert(bytes("block not final"));
        account.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 0);
        assertEq(target.calls(), 0);
    }

    function test_execute_rejectsAnotherBlockId() public {
        _approve(address(target), 0, _ping(1), 0, DEADLINE);

        vm.expectRevert(bytes("block not final"));
        account.execute(address(target), 0, _ping(1), 0, DEADLINE, keccak256("some other block"), _noProof());
    }

    /// Each field of the approval is bound by the leaf. Changing any one of
    /// them after approval makes the call fail.
    function test_execute_rejectsAChangedField() public {
        _approve(address(target), 0.25 ether, _ping(1), 0, DEADLINE);

        vm.expectRevert(bytes("approval not in block"));
        account.execute(makeAddr("another target"), 0.25 ether, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        vm.expectRevert(bytes("approval not in block"));
        account.execute(address(target), 0.26 ether, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        vm.expectRevert(bytes("approval not in block"));
        account.execute(address(target), 0.25 ether, _ping(2), 0, DEADLINE, BLOCK_ID, _noProof());

        vm.expectRevert(bytes("approval not in block"));
        account.execute(address(target), 0.25 ether, _ping(1), 0, DEADLINE + 1, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 0);
        assertEq(target.calls(), 0);
    }

    function testFuzz_execute_rejectsAnyOtherCalldata(bytes calldata approved, bytes calldata sent) public {
        vm.assume(keccak256(approved) != keccak256(sent));
        _approve(address(target), 0, approved, 0, DEADLINE);

        vm.expectRevert(bytes("approval not in block"));
        account.execute(address(target), 0, sent, 0, DEADLINE, BLOCK_ID, _noProof());
    }

    /// The leaf holds the chain id, so an approval for one chain fails on another.
    function test_execute_rejectsAnotherChain() public {
        _approve(address(target), 0, _ping(1), 0, DEADLINE);
        vm.chainId(block.chainid + 1);

        vm.expectRevert(bytes("approval not in block"));
        account.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());
    }

    /// The leaf holds the account address and the owner, so one account's
    /// approval fails on another account, even with the same owner.
    function test_execute_rejectsAnotherAccountsApproval() public {
        _approve(address(target), 0, _ping(1), 0, DEADLINE);
        SodaAccount sameOwner = new SodaAccount(OWNER, address(lc));
        SodaAccount otherOwner = new SodaAccount(keccak256("another wallet"), address(lc));

        vm.expectRevert(bytes("approval not in block"));
        sameOwner.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        vm.expectRevert(bytes("approval not in block"));
        otherOwner.execute(address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());
    }

    /// A failed target call reverts the whole call. The nonce is not used up
    /// and no value leaves the account.
    function test_execute_failedCallRevertsAndKeepsTheNonce() public {
        bytes memory data = abi.encodeCall(CallTarget.fail, ());
        _approve(address(target), 0.25 ether, data, 0, DEADLINE);

        vm.expectRevert(bytes("call failed"));
        account.execute(address(target), 0.25 ether, data, 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 0);
        assertEq(address(account).balance, 1 ether);
    }

    function test_execute_failsWhenTheAccountCannotPay() public {
        _approve(address(target), 2 ether, _ping(1), 0, DEADLINE);

        vm.expectRevert(bytes("call failed"));
        account.execute(address(target), 2 ether, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(account.nonce(), 0);
    }

    function test_receive_acceptsNativeCoin() public {
        address payer = makeAddr("payer");
        vm.deal(payer, 1 ether);

        vm.prank(payer);
        (bool ok,) = address(account).call{value: 0.5 ether}("");

        assertTrue(ok);
        assertEq(address(account).balance, 1.5 ether);
    }
}

contract PrototypeFactoryTest is PrototypeFixture {
    SodaAccountFactory internal factory;

    function setUp() public {
        _setUpFixture();
        factory = new SodaAccountFactory(address(lc));
    }

    function _approveFor(address account, bytes32 owner, uint256 value, bytes memory data, uint64 nonce) internal {
        lc.setFinalized(BLOCK_ID, _leaf(account, owner, address(target), value, data, nonce, DEADLINE));
    }

    function test_accountAddress_equalsTheDeployedAddress() public {
        address predicted = factory.accountAddress(OWNER, PATH);
        assertEq(predicted.code.length, 0, "nothing is deployed yet");
        _approveFor(predicted, OWNER, 0, _ping(1), 0);

        vm.prank(relayer);
        address deployed =
            factory.deployAndExecute(OWNER, PATH, address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(deployed, predicted);
        assertGt(predicted.code.length, 0, "the account now has code");
        SodaAccount account = SodaAccount(payable(predicted));
        assertEq(account.owner(), OWNER);
        assertEq(address(account.lc()), address(lc));
        assertEq(account.nonce(), 1);
        assertEq(target.lastSender(), predicted);
    }

    function testFuzz_accountAddress_equalsTheDeployedAddress(bytes32 owner, bytes32 path) public {
        address predicted = factory.accountAddress(owner, path);
        _approveFor(predicted, owner, 0, _ping(1), 0);

        address deployed =
            factory.deployAndExecute(owner, path, address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(deployed, predicted);
        assertGt(predicted.code.length, 0);
        assertEq(SodaAccount(payable(predicted)).owner(), owner);
    }

    /// The CREATE2 rule, written out: salt = keccak256(owner || path), and the
    /// init code is the account's creation code followed by the ABI-encoded
    /// owner and light client.
    function testFuzz_accountAddress_followsTheCreate2Rule(bytes32 owner, bytes32 path) public view {
        bytes32 salt = keccak256(bytes.concat(owner, path));
        bytes32 initCodeHash = keccak256(bytes.concat(type(SodaAccount).creationCode, abi.encode(owner, address(lc))));
        assertEq(factory.accountAddress(owner, path), vm.computeCreate2Address(salt, initCodeHash, address(factory)));
    }

    function test_accountAddress_changesWithOwnerAndPath() public view {
        address base = factory.accountAddress(OWNER, PATH);
        assertNotEq(factory.accountAddress(keccak256("another wallet"), PATH), base);
        assertNotEq(factory.accountAddress(OWNER, bytes32(uint256(1))), base);
    }

    /// Today the light client is part of the account address. The rewrite
    /// removes this on purpose. Both factories sit at the same address here,
    /// so the light client is the only thing that differs.
    function test_accountAddress_changesWithTheLightClient() public {
        address before = factory.accountAddress(OWNER, PATH);
        SodaAccountFactory other = new SodaAccountFactory(address(new MockLightClient()));
        vm.etch(address(factory), address(other).code);
        assertNotEq(factory.lc(), address(lc), "the factory now names another light client");

        assertNotEq(factory.accountAddress(OWNER, PATH), before);
    }

    /// An address can hold native coin before its account exists, and the
    /// first call can spend it.
    function test_deployAndExecute_spendsCoinSentBeforeDeployment() public {
        address predicted = factory.accountAddress(OWNER, PATH);
        vm.deal(predicted, 1 ether);
        _approveFor(predicted, OWNER, 0.4 ether, _ping(1), 0);

        factory.deployAndExecute(OWNER, PATH, address(target), 0.4 ether, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(target.lastValue(), 0.4 ether);
        assertEq(predicted.balance, 0.6 ether);
    }

    function test_deployAndExecute_reusesAnExistingAccount() public {
        address predicted = factory.accountAddress(OWNER, PATH);
        _approveFor(predicted, OWNER, 0, _ping(1), 0);
        factory.deployAndExecute(OWNER, PATH, address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        _approveFor(predicted, OWNER, 0, _ping(2), 1);
        address again =
            factory.deployAndExecute(OWNER, PATH, address(target), 0, _ping(2), 1, DEADLINE, BLOCK_ID, _noProof());

        assertEq(again, predicted);
        assertEq(SodaAccount(payable(predicted)).nonce(), 2);
        assertEq(target.calls(), 2);
    }

    /// When the first call is refused, the deployment is undone with it.
    function test_deployAndExecute_refusedCallLeavesNoAccount() public {
        address predicted = factory.accountAddress(OWNER, PATH);

        vm.expectRevert(bytes("block not final"));
        factory.deployAndExecute(OWNER, PATH, address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(predicted.code.length, 0);
    }

    function test_deployAndExecute_rejectsAWrongNonceAndAPassedDeadline() public {
        address predicted = factory.accountAddress(OWNER, PATH);
        _approveFor(predicted, OWNER, 0, _ping(1), 1);

        vm.expectRevert(bytes("nonce"));
        factory.deployAndExecute(OWNER, PATH, address(target), 0, _ping(1), 1, DEADLINE, BLOCK_ID, _noProof());

        _approveFor(predicted, OWNER, 0, _ping(1), 0);
        vm.warp(uint256(DEADLINE) + 1);

        vm.expectRevert(bytes("deadline"));
        factory.deployAndExecute(OWNER, PATH, address(target), 0, _ping(1), 0, DEADLINE, BLOCK_ID, _noProof());

        assertEq(predicted.code.length, 0);
    }
}
