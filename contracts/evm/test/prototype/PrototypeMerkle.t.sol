// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Merkle} from "../../AlpenglowSim.sol";

// Pins the behaviour of the prototype's `Merkle` library before the rewrite.
//
// The tree it checks: a parent is keccak256 of its two children, smaller value
// first. A leaf and a parent are hashed the same way, with no tag to tell them
// apart. A proof is the list of sibling hashes from the leaf up to the root.

/// `Merkle.verify` is internal and takes a calldata proof, so the tests call it
/// through this contract.
contract MerkleHarness {
    function verify(bytes32[] calldata proof, bytes32 root, bytes32 leaf) external pure returns (bool) {
        return Merkle.verify(proof, root, leaf);
    }
}

contract PrototypeMerkleTest is Test {
    MerkleHarness internal harness;

    // A four-leaf tree worked out with `cast keccak`, not with this file's
    // helpers. L1..L4 are keccak256 of the ASCII strings "soda-leaf-1" to
    // "soda-leaf-4". N12 = keccak256(L2 || L1), N34 = keccak256(L3 || L4),
    // ROOT = keccak256(N12 || N34).
    bytes32 internal constant L1 = 0x5f50051eb8488b95c27c1b314f966ffd11147608dea0e6f03b80d052fd2b27af;
    bytes32 internal constant L2 = 0x2f327294010f68bf2fd9999b7942f93b9dcc7fd791494294c459c2a2dcbd7ab6;
    bytes32 internal constant L3 = 0xbab823983addc189be6e8939d379bc4b1866ed139f1c3206ed2d58ebff59a69d;
    bytes32 internal constant L4 = 0xdd4477dfd5b443f85661f62e65c22de9e28ffed4e6970f25256c14b4549becb8;
    bytes32 internal constant N12 = 0xd02b9d1ee67a3ecffc7f41d68edbb5b39b150ebb9e1f9c896fbe2b02b2cc5f80;
    bytes32 internal constant N34 = 0xd678bd7516a96617c134dab53a168613d01b8b5a8603597fa027047130fc6910;
    bytes32 internal constant ROOT = 0x1020db68b03f1015dfcf4ca2c3e97e6b5feb38f700c666759258586dc16735bb;

    function setUp() public {
        harness = new MerkleHarness();
    }

    function _proof(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory proof) {
        proof = new bytes32[](2);
        proof[0] = a;
        proof[1] = b;
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// Builds an eight-leaf tree and the proof for `index`.
    function _tree(bytes32[8] memory leaves, uint256 index)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        proof = new bytes32[](3);
        bytes32[] memory level = new bytes32[](8);
        for (uint256 i = 0; i < 8; i++) {
            level[i] = leaves[i];
        }
        for (uint256 depth = 0; depth < 3; depth++) {
            proof[depth] = level[index ^ 1];
            bytes32[] memory next = new bytes32[](level.length / 2);
            for (uint256 i = 0; i < next.length; i++) {
                next[i] = _pair(level[2 * i], level[2 * i + 1]);
            }
            level = next;
            index /= 2;
        }
        root = level[0];
    }

    function test_verify_acceptsEachLeafOfTheFixedTree() public view {
        assertTrue(harness.verify(_proof(L2, N34), ROOT, L1), "leaf 1");
        assertTrue(harness.verify(_proof(L1, N34), ROOT, L2), "leaf 2");
        assertTrue(harness.verify(_proof(L4, N12), ROOT, L3), "leaf 3");
        assertTrue(harness.verify(_proof(L3, N12), ROOT, L4), "leaf 4");
    }

    function test_verify_rejectsAChangedLeaf() public view {
        bytes32 changed = L1 ^ bytes32(uint256(1));
        assertFalse(harness.verify(_proof(L2, N34), ROOT, changed), "one bit flipped");
        assertFalse(harness.verify(_proof(L2, N34), ROOT, L3), "another leaf of the same tree");
        assertFalse(harness.verify(_proof(L2, N34), ROOT, bytes32(0)), "zero leaf");
    }

    function test_verify_rejectsAChangedProof() public view {
        assertFalse(harness.verify(_proof(L2 ^ bytes32(uint256(1)), N34), ROOT, L1), "changed sibling");
        assertFalse(harness.verify(_proof(N34, L2), ROOT, L1), "siblings in the wrong order");
        bytes32[] memory shortProof = new bytes32[](1);
        shortProof[0] = L2;
        assertFalse(harness.verify(shortProof, ROOT, L1), "proof one step short");
        bytes32[] memory longProof = new bytes32[](3);
        longProof[0] = L2;
        longProof[1] = N34;
        longProof[2] = bytes32(0);
        assertFalse(harness.verify(longProof, ROOT, L1), "proof one step long");
    }

    function test_verify_rejectsAChangedRoot() public view {
        assertFalse(harness.verify(_proof(L2, N34), ROOT ^ bytes32(uint256(1)), L1));
    }

    /// With an empty proof the leaf must be the root. A block that holds one
    /// approval uses this form.
    function test_verify_emptyProofMeansLeafIsRoot() public view {
        bytes32[] memory none = new bytes32[](0);
        assertTrue(harness.verify(none, L1, L1));
        assertFalse(harness.verify(none, ROOT, L1));
    }

    /// Known property of the prototype: a parent passes as a leaf with a
    /// shorter proof, because leaves and parents are hashed the same way. It
    /// is not a hole in the prototype account, whose leaf is the hash of 184
    /// bytes while a parent is the hash of 64. The rewrite must not rely on
    /// this library for trees where a leaf could be 64 bytes long.
    function test_verify_acceptsAParentAsALeaf() public view {
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = N34;
        assertTrue(harness.verify(proof, ROOT, N12));
    }

    function testFuzz_verify_acceptsEveryLeaf(bytes32[8] memory leaves, uint256 index) public view {
        index = bound(index, 0, 7);
        (bytes32 root, bytes32[] memory proof) = _tree(leaves, index);
        assertTrue(harness.verify(proof, root, leaves[index]));
    }

    function testFuzz_verify_rejectsAnyOtherLeaf(bytes32[8] memory leaves, uint256 index, bytes32 other) public view {
        index = bound(index, 0, 7);
        vm.assume(other != leaves[index]);
        (bytes32 root, bytes32[] memory proof) = _tree(leaves, index);
        assertFalse(harness.verify(proof, root, other));
    }

    function testFuzz_verify_rejectsAnyChangedSibling(
        bytes32[8] memory leaves,
        uint256 index,
        uint256 step,
        bytes32 other
    ) public view {
        index = bound(index, 0, 7);
        step = bound(step, 0, 2);
        (bytes32 root, bytes32[] memory proof) = _tree(leaves, index);
        vm.assume(other != proof[step]);
        proof[step] = other;
        assertFalse(harness.verify(proof, root, leaves[index]));
    }
}
