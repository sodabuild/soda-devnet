// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ed25519} from "../../src/sig/Ed25519.sol";

/// The smallest contract that uses the library: one function and no state.
/// The rule tests call it, and its `verify` frame is what the gas snapshot
/// of the ed25519 check measures. Test code: the signature checker is
/// `SolanaSigChecker`.
contract Ed25519Caller {
    function verify(bytes32 publicKey, bytes32 r, bytes32 s, bytes calldata message) external view returns (bool) {
        return Ed25519.verify(publicKey, r, s, message);
    }
}
