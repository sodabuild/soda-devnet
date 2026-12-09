// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ed25519Vectors} from "./Ed25519Vectors.sol";

/// `Ed25519.verify` against Solana's rule: every vector of vectors/ed25519/,
/// the two places where the library is stricter, what the curve code does
/// without the library's guards, and fuzz tests.
contract Ed25519Test is Ed25519Vectors {
    // -------------------------------------------------------------- rules

    /// The five vectors of RFC 8032, section 7.1.
    function test_rfc8032Vectors() public view {
        string memory json = _read("rfc8032.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 5);
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            assertTrue(_verify(c), c.name);
        }
    }

    /// Every part of the strict rule: changed bits, S out of range, keys and
    /// R values of small order, encodings that are not standard, points that
    /// are not on the curve. The library must answer what Solana answers.
    function test_strictRuleVectors() public view {
        string memory json = _read("strict-rules.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        uint256 accepted;
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            assertEq(c.verifierAccepts, c.solanaAccepts, c.name);
            assertEq(_verify(c), c.solanaAccepts, c.name);
            if (c.solanaAccepts) accepted++;
        }
        // The file holds both kinds, so a library that always says no fails.
        assertEq(accepted, 4, "accepting cases in the file");
        assertEq(count, 60, "cases in the file");
    }

    /// The fourteen 32-byte strings that decode to a small-order point, as
    /// the key and as R, each with a signature that is otherwise untouched.
    function test_rejectsEverySmallOrderEncoding() public view {
        string memory json = _read("strict-rules.json");
        bytes32[] memory encodings = vm.parseJsonBytes32Array(json, ".smallOrderEncodings");
        assertEq(encodings.length, 14);
        Sig memory valid = _load(json, "cases", 0);
        assertTrue(_verify(valid), "the base signature is valid");
        for (uint256 i = 0; i < encodings.length; i++) {
            assertFalse(verifier.verify(encodings[i], valid.r, valid.s, valid.message), "small-order key accepted");
            assertFalse(
                verifier.verify(valid.publicKey, encodings[i], valid.s, valid.message), "small-order R accepted"
            );
            (bool ok,,) = probe.decodePoint(encodings[i]);
            assertFalse(ok, "small-order encoding decoded");
        }
    }

    /// Signatures aimed at the special cases of the curve arithmetic: the
    /// running sum of the multiplication meets the point it adds or its
    /// opposite, keys and R of mixed order, keys whose secret is public, and
    /// five recorded signatures. The library must answer what Solana
    /// answers.
    function test_edgeCaseVectors() public view {
        string memory json = _read("edge-cases.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        uint256 accepted;
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            assertEq(c.verifierAccepts, c.solanaAccepts, c.name);
            assertEq(_verify(c), c.solanaAccepts, c.name);
            if (c.solanaAccepts) accepted++;
        }
        assertEq(count, 34, "cases in the file");
        assertEq(accepted, 29, "accepting cases in the file");
    }

    /// The synthetic Solana transactions. The key, R, S and message of each
    /// case are also cut out of the signed transaction bytes here, so the
    /// input is what the signature checker will pass.
    function test_syntheticSolanaTransactions() public view {
        string memory json = _read("solana-synthetic.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 7);
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            bytes memory signedTx = vm.parseJsonBytes(json, _at("cases", i, "signedTx"));
            uint256 signatureCount = vm.parseJsonUint(json, _at("cases", i, "signatureCount"));
            uint256 ownerIndex = vm.parseJsonUint(json, _at("cases", i, "ownerIndex"));
            assertLe(signedTx.length, 964, c.name);
            assertEq(uint8(signedTx[0]), signatureCount, c.name);
            assertEq(_word(signedTx, 1 + 64 * ownerIndex), c.r, c.name);
            assertEq(_word(signedTx, 33 + 64 * ownerIndex), c.s, c.name);
            assertEq(keccak256(_tail(signedTx, 1 + 64 * signatureCount)), keccak256(c.message), c.name);
            assertTrue(_verify(c), c.name);
        }
    }

    /// Valid signatures over messages of one to nine SHA-512 blocks, and
    /// sixteen different keys.
    function test_sweepVectors() public view {
        string memory json = _read("sweep.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 36, "cases in the file");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            assertTrue(_verify(c), c.name);
        }
        count = vm.parseJsonUint(json, ".spreadCount");
        assertEq(count, 16, "spread cases in the file");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "spread", i);
            assertTrue(_verify(c), c.name);
        }
    }

    /// `verifyMemory` answers what `verify` answers, for every case of the
    /// two files that hold rejections.
    function test_verifyMemoryAgreesWithVerify() public view {
        string memory json = _read("strict-rules.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            assertEq(probe.verifyMemory(c.publicKey, c.r, c.s, c.message), c.verifierAccepts, c.name);
        }
        json = _read("edge-cases.json");
        count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            assertEq(probe.verifyMemory(c.publicKey, c.r, c.s, c.message), c.verifierAccepts, c.name);
        }
    }

    // ------------------------------------ where the library is stricter

    /// The library's list of refused keys is the list the generator derived
    /// from its model of the engine's table, and an ordinary key is not on
    /// it.
    function test_refusesExactlyTheKeysWithADegenerateTable() public view {
        string memory json = _read("edge-cases.json");
        bytes32[] memory keys = vm.parseJsonBytes32Array(json, ".keysWithDegenerateTable");
        assertEq(keys.length, 14);
        for (uint256 i = 0; i < keys.length; i++) {
            assertTrue(probe.refusesKey(keys[i]), "a key with a degenerate table is refused");
            for (uint256 j = 0; j < i; j++) {
                assertTrue(keys[i] != keys[j], "the list has no repeats");
            }
        }
        assertFalse(probe.refusesKey(vm.parseJsonBytes32(_read("rfc8032.json"), ".cases[0].publicKey")));
        // Every other key in the vector files is accepted by `refusesKey`:
        // the keys of the 34 edge cases that are not on the list.
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "cases", i);
            bool listed;
            for (uint256 j = 0; j < keys.length; j++) {
                if (keys[j] == c.publicKey) listed = true;
            }
            assertEq(probe.refusesKey(c.publicKey), listed, c.name);
        }
    }

    /// Valid signatures by the fourteen refused keys. Solana accepts every
    /// one and the library rejects every one. Ten are `knownScalarKeys` in
    /// strict-rules.json, which also holds four keys of the same kind that
    /// are not refused. Four are `refused` in edge-cases.json.
    function test_validSignaturesByRefusedKeysAreRejected() public view {
        string memory json = _read("strict-rules.json");
        uint256 count = vm.parseJsonUint(json, ".knownScalarKeyCount");
        assertEq(count, 14);
        uint256 refused;
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "knownScalarKeys", i);
            assertTrue(c.solanaAccepts, c.name);
            assertEq(c.verifierAccepts, !probe.refusesKey(c.publicKey), c.name);
            assertEq(_verify(c), c.verifierAccepts, c.name);
            if (!c.verifierAccepts) refused++;
        }
        assertEq(refused, 10, "refused keys in strict-rules.json");

        json = _read("edge-cases.json");
        count = vm.parseJsonUint(json, ".refusedCount");
        assertEq(count, 4, "refused keys in edge-cases.json");
        for (uint256 i = 0; i < count; i++) {
            Sig memory c = _load(json, "refused", i);
            assertTrue(c.solanaAccepts, c.name);
            assertFalse(c.verifierAccepts, c.name);
            assertTrue(probe.refusesKey(c.publicKey), c.name);
            assertFalse(_verify(c), c.name);
        }
    }

    /// A key whose y is written as p or more is rejected for its form. The
    /// same point written with y below p decodes.
    function test_rejectsAKeyWhoseYIsNotReduced() public view {
        Sig memory c = _named("strict-rules.json", "cases", "count", "key-y-not-reduced");
        (bool ok,,) = probe.decodePoint(c.publicKey);
        assertFalse(ok, "y of p or more is rejected");
        assertFalse(_verify(c), c.name);

        (uint256 p,,,,) = probe.constants();
        uint256 v = probe.reverse(uint256(c.publicKey));
        uint256 y = (v & (type(uint256).max >> 1)) - p;
        (ok,,) = probe.decodePoint(bytes32(probe.reverse(y | ((v >> 255) << 255))));
        assertTrue(ok, "the same y, reduced, is accepted by the decoder");
    }

    // ---------------------------- the curve code without the two guards

    /// Why the library refuses the fourteen keys. The key of this recorded
    /// vector is the base point B, one of them. Solana rejects the signature.
    /// Without the refused-key check the library's curve code computes the
    /// vector's R, and the comparison would pass.
    function test_withoutTheRefusedKeyCheckAForgeryWouldPass() public view {
        Sig memory c = _named("edge-cases.json", "cases", "count", "recorded-refused-key-rejected");
        assertFalse(c.solanaAccepts, "Solana rejects it");
        assertTrue(probe.refusesKey(c.publicKey), "the key is refused");
        assertFalse(_verify(c), "the library rejects it");
        (bytes32 encoded,,) = probe.encodedResultWithoutKeyAndIdentityChecks(c.publicKey, c.r, c.s, c.message);
        assertEq(encoded, c.r, "the unchecked comparison would pass");
    }

    /// Why the library rejects the engine's (0, 0) itself. In this vector
    /// [S]B - [h]A is the identity. The engine returns (0, 0) for it, the
    /// curve library's Weierstrass-to-Edwards step turns (0, 0) into one
    /// fixed value, and that value is the R of the vector. Without the check
    /// the comparison would pass and a signature Solana rejects would be
    /// accepted.
    function test_withoutTheIdentityCheckAForgeryWouldPass() public view {
        Sig memory c = _named("strict-rules.json", "cases", "count", "result-is-identity-r-fixed-value");
        assertFalse(c.solanaAccepts, "Solana rejects it");
        assertFalse(probe.refusesKey(c.publicKey), "the key is an ordinary key");
        assertFalse(_verify(c), "the library rejects it");
        (bytes32 encoded, uint256 wx, uint256 wy) =
            probe.encodedResultWithoutKeyAndIdentityChecks(c.publicKey, c.r, c.s, c.message);
        assertEq(wx, 0, "the engine returns x = 0 for the identity");
        assertEq(wy, 0, "the engine returns y = 0 for the identity");
        assertEq(encoded, c.r, "the unchecked comparison would pass");
    }

    /// For an ordinary valid signature the same unchecked path computes R.
    /// This shows the two tests above look at the real code path.
    function test_uncheckedPathComputesRForAValidSignature() public view {
        Sig memory c = _load(_read("rfc8032.json"), "cases", 2);
        (bytes32 encoded, uint256 wx, uint256 wy) =
            probe.encodedResultWithoutKeyAndIdentityChecks(c.publicKey, c.r, c.s, c.message);
        assertEq(encoded, c.r);
        assertTrue(wx != 0 || wy != 0);
    }

    // -------------------------------------------------------------- parts

    /// The library's own constants equal the curve library's, and 2^256 mod
    /// L is what it says.
    function test_constantsAgreeWithTheCurveLibrary() public view {
        (uint256 p, uint256 libraryP, uint256 l, uint256 libraryL, uint256 twoPow256ModL) = probe.constants();
        assertEq(p, libraryP, "field prime");
        assertEq(p, (1 << 255) - 19, "field prime is 2^255 - 19");
        assertEq(l, libraryL, "group order");
        assertEq(l, (1 << 252) + 27742317777372353535851937790883648493, "group order is 2^252 + ...");
        assertEq(twoPow256ModL, mulmod(1 << 255, 2, l), "2^256 mod L");
        assertEq(twoPow256ModL, probe.libraryTwoPow256ModL(), "2^256 mod L, as the curve library has it");
    }

    function test_reverse() public view {
        assertEq(
            probe.reverse(0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f),
            0x1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100
        );
    }

    function testFuzz_reverseTwiceIsTheIdentity(uint256 v) public view {
        assertEq(probe.reverse(probe.reverse(v)), v);
    }

    /// S is accepted exactly when it is below L.
    function test_decodeScalarBounds() public view {
        (,, uint256 l,,) = probe.constants();
        (bool ok, uint256 s) = probe.decodeScalar(bytes32(probe.reverse(l - 1)));
        assertTrue(ok, "L - 1");
        assertEq(s, l - 1);
        (ok,) = probe.decodeScalar(bytes32(probe.reverse(l)));
        assertFalse(ok, "L");
        (ok,) = probe.decodeScalar(bytes32(type(uint256).max));
        assertFalse(ok, "2^256 - 1");
        (ok, s) = probe.decodeScalar(bytes32(0));
        assertTrue(ok, "0");
        assertEq(s, 0);
    }

    /// The x the library recovers is on the curve with the given y and has
    /// the wanted sign bit, for the key of every sweep vector.
    function test_recoverXGivesAPointOfTheCurve() public view {
        (uint256 p,,,,) = probe.constants();
        string memory json = _read("sweep.json");
        uint256 count = vm.parseJsonUint(json, ".spreadCount");
        for (uint256 i = 0; i < count; i++) {
            bytes32 key = vm.parseJsonBytes32(json, _at("spread", i, "publicKey"));
            (bool ok, uint256 y, uint256 sign) = probe.decodePoint(key);
            assertTrue(ok);
            uint256 x;
            (ok, x) = probe.recoverX(y, sign);
            assertTrue(ok);
            assertLt(x, p);
            assertEq(x & 1, sign);
            // -x^2 + y^2 = 1 + d x^2 y^2
            uint256 xx = mulmod(x, x, p);
            uint256 yy = mulmod(y, y, p);
            uint256 d = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
            assertEq(addmod(yy, p - xx, p), addmod(1, mulmod(d, mulmod(xx, yy, p), p), p));
        }
    }

    /// Condition 1 of the rule: a key whose y has no x on the curve is
    /// rejected, by `_recoverX`. The key is the off-curve value Solana's own
    /// test uses. Its form is fine, so only the curve equation rejects it.
    ///
    /// The vector tests do not pin this. Their signatures for such a key do
    /// not hold, so the comparison at the end rejects them whatever
    /// `_recoverX` says.
    function test_rejectsAKeyThatIsNotOnTheCurve() public view {
        Sig memory c = _named("strict-rules.json", "cases", "count", "key-not-on-curve");
        (bool ok, uint256 y, uint256 sign) = probe.decodePoint(c.publicKey);
        assertTrue(ok, "the form of the key is accepted: y is below p and not of a small-order point");
        (ok,) = probe.recoverX(y, sign);
        assertFalse(ok, "no point of the curve has this y");
        assertFalse(_verify(c), c.name);
    }

    /// `_recoverX` says a y is on the curve exactly when the curve equation
    /// has a solution, and then gives the x with the wanted sign bit.
    ///
    /// The test decides it another way than the library: x^2 = u / v has a
    /// solution exactly when u * v is a square, and u * v is a square exactly
    /// when (u * v)^((p - 1) / 2) is 1. The power is taken with `mulmod` in a
    /// loop here, not with the modexp precompile the library calls.
    function testFuzz_recoverXAgreesWithTheCurveEquation(uint256 y, bool signBit) public view {
        (uint256 p,,,,) = probe.constants();
        uint256 d = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
        // 0, 1 and p - 1 belong to small-order points: `_decodePoint` rejects
        // them before `_recoverX` is called.
        y = bound(y, 2, p - 2);
        uint256 sign = signBit ? 1 : 0;
        uint256 yy = mulmod(y, y, p);
        uint256 u = addmod(yy, p - 1, p);
        uint256 v = addmod(mulmod(d, yy, p), 1, p);
        assertTrue(u != 0 && v != 0, "u and v are not zero for these y");

        // (u * v)^((p - 1) / 2), square and multiply from the top bit.
        uint256 uv = mulmod(u, v, p);
        uint256 exponent = (p - 1) / 2;
        uint256 power = 1;
        for (uint256 bit = 255; bit > 0; bit--) {
            power = mulmod(power, power, p);
            if ((exponent >> (bit - 1)) & 1 == 1) power = mulmod(power, uv, p);
        }
        assertTrue(power == 1 || power == p - 1, "Euler's criterion gives 1 or -1");
        bool onCurve = power == 1;

        (bool ok, uint256 x) = probe.recoverX(y, sign);
        assertEq(ok, onCurve, "on the curve exactly when the equation has a solution");
        if (ok) {
            assertLt(x, p);
            assertEq(x & 1, sign, "the sign bit");
            assertEq(mulmod(v, mulmod(x, x, p), p), u, "v x^2 = u");
        }
    }

    // --------------------------------------------------------------- fuzz

    /// A signature made by forge's own ed25519 signer, for a random key and
    /// message, is accepted.
    function testFuzz_acceptsFreshSignatures(bytes32 salt, bytes memory message) public view {
        vm.assume(message.length <= 899); // the longest message of a 964-byte transaction
        (bytes32 publicKey, bytes32 privateKey) = vm.createEd25519Key(salt);
        vm.assume(!probe.refusesKey(publicKey));
        bytes memory signature = vm.signEd25519("", message, privateKey);
        assertEq(signature.length, 64);
        assertTrue(verifier.verify(publicKey, _word(signature, 0), _word(signature, 32), message));
        assertTrue(probe.verifyMemory(publicKey, _word(signature, 0), _word(signature, 32), message));
    }

    /// The same signature with any one bit changed, in the key, R, S or the
    /// message, is rejected.
    function testFuzz_rejectsOneChangedBit(bytes32 salt, bytes memory message, uint256 position) public view {
        vm.assume(message.length <= 899);
        (bytes32 publicKey, bytes32 privateKey) = vm.createEd25519Key(salt);
        bytes memory signature = vm.signEd25519("", message, privateKey);
        bytes memory all = abi.encodePacked(publicKey, signature, message);
        position = bound(position, 0, all.length * 8 - 1);
        all[position / 8] = all[position / 8] ^ bytes1(uint8(1 << (position % 8)));
        assertFalse(verifier.verify(_word(all, 0), _word(all, 32), _word(all, 64), _tail(all, 96)));
    }

    /// Random bytes are never a valid signature, and never make the library
    /// revert.
    function testFuzz_randomInputIsRejectedWithoutRevert(bytes32 publicKey, bytes32 r, bytes32 s, bytes memory message)
        public
        view
    {
        vm.assume(message.length <= 899);
        assertFalse(verifier.verify(publicKey, r, s, message));
    }
}
