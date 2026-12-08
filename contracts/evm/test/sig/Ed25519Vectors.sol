// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ed25519Caller} from "./Ed25519Caller.sol";
import {Ed25519Probe} from "./Ed25519Probe.sol";

/// Shared by the ed25519 tests: the contracts under test and the reading of
/// the test data in vectors/ed25519/ at the repository root.
///
/// The files are written by scripts/vectors/gen-ed25519.mjs. Each case
/// carries two expected answers:
///
///   `solanaAccepts`    what `Signature::verify` of solana-signature 3.6.0
///                      answers. crates/sig-oracle checks this with the
///                      real crate.
///   `verifierAccepts`  what `Ed25519.verify` must answer. It is
///                      `solanaAccepts`, except that it is false for the
///                      fourteen keys the library refuses and for a key
///                      whose y is written as p or more.
abstract contract Ed25519Vectors is Test {
    struct Sig {
        string name;
        bytes32 publicKey;
        bytes32 r;
        bytes32 s;
        bytes message;
        bool solanaAccepts;
        bool verifierAccepts;
    }

    string private constant DIR = "../../vectors/ed25519/";

    Ed25519Caller internal verifier;
    Ed25519Probe internal probe;

    function setUp() public virtual {
        verifier = new Ed25519Caller();
        probe = new Ed25519Probe();
    }

    function _read(string memory file) internal view returns (string memory) {
        return vm.readFile(string.concat(DIR, file));
    }

    function _at(string memory array, uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".", array, "[", vm.toString(i), "].", field);
    }

    function _load(string memory json, string memory array, uint256 i) internal pure returns (Sig memory c) {
        c.name = vm.parseJsonString(json, _at(array, i, "name"));
        c.publicKey = vm.parseJsonBytes32(json, _at(array, i, "publicKey"));
        c.r = vm.parseJsonBytes32(json, _at(array, i, "r"));
        c.s = vm.parseJsonBytes32(json, _at(array, i, "s"));
        c.message = vm.parseJsonBytes(json, _at(array, i, "message"));
        c.solanaAccepts = vm.parseJsonBool(json, _at(array, i, "solanaAccepts"));
        c.verifierAccepts = vm.parseJsonBool(json, _at(array, i, "verifierAccepts"));
    }

    /// The case with this name in `array` of `file`.
    function _named(string memory file, string memory array, string memory countField, string memory name)
        internal
        view
        returns (Sig memory c)
    {
        string memory json = _read(file);
        uint256 count = vm.parseJsonUint(json, string.concat(".", countField));
        for (uint256 i = 0; i < count; i++) {
            c = _load(json, array, i);
            if (keccak256(bytes(c.name)) == keccak256(bytes(name))) return c;
        }
        revert(string.concat("no such case: ", name));
    }

    function _verify(Sig memory c) internal view returns (bool) {
        return verifier.verify(c.publicKey, c.r, c.s, c.message);
    }

    function _word(bytes memory data, uint256 offset) internal pure returns (bytes32 word) {
        require(data.length >= offset + 32, "word out of range");
        assembly ("memory-safe") {
            word := mload(add(add(data, 0x20), offset))
        }
    }

    function _tail(bytes memory data, uint256 offset) internal pure returns (bytes memory tail) {
        require(data.length >= offset, "tail out of range");
        tail = new bytes(data.length - offset);
        for (uint256 i = 0; i < tail.length; i++) {
            tail[i] = data[offset + i];
        }
    }
}
