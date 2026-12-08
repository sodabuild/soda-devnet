// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SCL_sha512} from "scl-sha512/SCL_sha512.sol";
import {SCL_EIP6565} from "scl-curve/lib/libSCL_EIP6565.sol";
import {ecGenMulmuladdB4W} from "scl-curve/elliptic/SCL_mulmuladdX_fullgenW.sol";
import {p, a, gx, gy} from "scl-curve/fields/SCL_wei25519.sol";

/// @title Ed25519
/// @notice One ed25519 signature check under the rule Solana applies to
/// transaction signatures. Internal library: its code becomes part of the
/// contract that calls it. It makes no call except to the modexp precompile
/// (address 5), reads no storage and emits nothing.
///
/// Not audited. See docs/results/2026-12-08-ed25519-gas.md for what was
/// tested and what is still open.
///
/// THE RULE
///
/// `Signature::verify` of solana-signature 3.6.0 (src/lib.rs, lines 121 to
/// 123). It calls `verify_dalek` of solana-ed25519 0.2.4
/// (src/ed_sigs/verification_key.rs, lines 391 to 428), which accepts and
/// rejects exactly what `verify_strict` of ed25519-dalek does.
///
/// A is the 32-byte public key. The signature is R, its first 32 bytes, then
/// S, its last 32 bytes. M is the message. B is the base point and L its
/// order. p = 2^255 - 19. A signature is accepted only if all six hold:
///
///   1. A decodes to a point on the curve.
///   2. A is not of small order: [8]A is not the identity.
///   3. R decodes to a point on the curve.
///   4. R is not of small order.
///   5. S < L.
///   6. The standard encoding of [S]B - [h]A equals the 32 bytes of R, where
///      h = SHA-512(R || A || M), read as a 64-byte little-endian number and
///      reduced modulo L. R and A go into the hash as the bytes given.
///
/// The equation of condition 6 is checked as it stands, without multiplying
/// by 8. This is not the ZIP-215 rule.
///
/// WHERE EACH CONDITION IS CHECKED
///
///   1. `_recoverX`: a y with no x on the curve is rejected.
///   2. `_decodePoint`: a y of one of the eight small-order points is
///      rejected. A point is of small order exactly when its y is one of
///      those five values, because y fixes x up to its sign.
///   3. Follows from condition 6: bytes that equal the standard encoding of
///      a computed point are the encoding of a point.
///   4. `_decodePoint`, the same test on R.
///   5. `_decodeScalar`.
///   6. `_verifyPacked`: the hash is `_hashToScalar`, the point is
///      `_doubleMul` and the comparison is on all 32 bytes.
///
/// WHERE THIS LIBRARY IS STRICTER THAN SOLANA
///
/// It never accepts a signature the rule rejects: that is the requirement.
/// It rejects two kinds of signature that the rule accepts.
///
///   - A key whose y is written as p or more. Solana reduces such a y and
///     goes on. Those encodings stand for y from 0 to 18. Nobody holds a
///     secret for such a point, so no valid signature is lost. An R written
///     that way is rejected by Solana too, by condition 6.
///   - The fourteen keys of `refusesKey`. Their secrets are public.
///
/// THE CODE IT IS BUILT ON
///
///   - Curve arithmetic: SmoothCryptoLib at commit d714e98
///     (get-smooth/crypto-lib, 2024-12-14), remapped as `scl-curve/`. Used:
///     `ecGenMulmuladdB4W`, `SCL_EIP6565.Edwards2WeierStrass`,
///     `SCL_EIP6565.WeierStrass2Edwards`, and `ModInv` through those two.
///   - SHA-512: SmoothCryptoLib 0.2.1 at commit 5d261bd, remapped as
///     `scl-sha512/`. Used: `SCL_sha512.sha512`.
///
/// The library's own entry points, `SCL_EIP6565.Verify` and `Verify_LE`,
/// are never called. They take the key's coordinates from the caller and
/// make none of the checks 1 to 4.
///
/// Three properties of the curve code need care here. Each has a test in
/// test/sig/.
///
///   - `ecGenMulmuladdB4W` writes to the fixed memory range 0x880 to 0x93f
///     and leaves the free memory pointer at the constant 0x880. See
///     "Memory" below and `_doubleMul`.
///   - It returns (0, 0) for the point at infinity, and
///     `WeierStrass2Edwards` maps (0, 0) to one fixed, ordinary-looking
///     value instead of failing. `_verifyPacked` rejects (0, 0) itself.
///   - For fourteen keys its table of points is built wrongly and it can
///     return a wrong point without saying so. `refusesKey` rejects them
///     before the engine is called.
///
/// MEMORY
///
/// `verify` and `verifyMemory` are safe to call with any memory state. F is
/// the free memory pointer when one of them is entered. On return:
///
///   - the free memory pointer is F again;
///   - every byte below F is what it was at entry. That covers Solidity's
///     scratch space at 0x00 to 0x3f, the pointer itself, the zero word at
///     0x60 and everything the caller allocated;
///   - memory at F and above is unspecified.
///
/// The result does not depend on what memory at F and above held at entry.
/// F does not have to be a multiple of 32.
///
/// Why this holds. Every write is listed, in the order of execution. "The
/// pointer" is the free memory pointer.
///
///   a. `abi.encodePacked(r, publicKey, message)` allocates the hash input
///      at F. F1 is the pointer after it.
///   b. `_recoverX` writes six words at F1 through `_modexp` and does not
///      move the pointer.
///   c. `Edwards2WeierStrass` calls `ModInv` twice. `ModInv` writes six
///      words at the pointer, F1, and does not move it.
///   d. `SCL_sha512.sha512` writes from F1 up to F1 + 0x1f00 + n, where n is
///      the padded length of its input, and does not move the pointer. It
///      writes every word before it reads it: the constants, the message
///      schedule, the saved state and the padded copy, which it zeroes
///      first.
///   e. `_doubleMul` copies the six words at 0x880 to 0x93f to G, where G is
///      F1 or 0x940, whichever is higher, and sets the pointer to G + 0xc0.
///      The engine's input array is then allocated there, above the saved
///      words. F2 is the pointer after it.
///   f. `ecGenMulmuladdB4W` adds 0x800 to the pointer, then writes its table
///      at F2 + 0x880 to F2 + 0x1000 and three working words at F2 + 0x1020
///      to F2 + 0x1080. It reads the table entries 1 to 15 and those words,
///      and writes each before it reads it. It never reads entry 0. After
///      its main loop it sets the pointer to 0x880 and writes six words at
///      0x880 to 0x93f for one modexp call. From there on it reads only the
///      word at 0x880 and the stack: not its table, and not its input
///      array. If both scalars are zero it returns at once and writes
///      nothing.
///   g. `_doubleMul` copies the six saved words back to 0x880 and sets the
///      pointer to F1.
///   h. `WeierStrass2Edwards` calls `ModInv` twice, at F1.
///   i. The entry function sets the pointer to F.
///
/// Every write but one is at F or above. The one is the engine's in step f,
/// to 0x880 to 0x93f, which is below F when F is above 0x880. Step e saved
/// those bytes in a place no later write reaches: G is at least 0x940, so
/// the saved copy and the input array lie above the fixed range, and the
/// engine's own table starts 0x880 above F2. Step g restores them before
/// anything else runs. Nothing can observe the range in between: the library
/// makes no call but to the modexp precompile.
///
/// The hash input of step a, and a message passed to `verifyMemory`, may lie
/// across the fixed range. The engine overwrites that part of them in step
/// f. By then the hash has been computed, and step g puts the bytes back.
///
/// The library reverts in one case only: a call to the modexp precompile
/// fails. The engine and `ModInv` then revert with their own error word and
/// `_modexp` with no data. With these inputs that precompile fails only when
/// it runs out of gas.
///
/// COMPILER SETTINGS
///
/// This file must be compiled with via_ir = false. The curve code does not
/// compile through the IR pipeline. contracts/evm/foundry.toml does this for
/// everything under src/sig/.
library Ed25519 {
    /// The field prime p, 2^255 - 19.
    uint256 internal constant P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed;
    /// The order L of the base point.
    uint256 internal constant L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;
    /// 2^256 mod L.
    uint256 internal constant TWO_POW_256_MOD_L = 0x0ffffffffffffffffffffffffffffffec6ef5bf4737dcf70d6ec31748d98951d;
    /// The curve constant d of -x^2 + y^2 = 1 + d x^2 y^2.
    uint256 internal constant D = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
    /// A square root of -1 modulo P.
    uint256 internal constant SQRT_M1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0;
    /// (P - 5) / 8, the exponent of the square-root step.
    uint256 internal constant P_MINUS_5_DIV_8 = 0x0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd;
    /// The y coordinates of the four points of order 8: this value and P minus it.
    uint256 internal constant Y_ORDER_8 = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826;
    uint256 internal constant Y_ORDER_8_NEG = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7;

    /// The memory range `ecGenMulmuladdB4W` writes to wherever the free
    /// memory pointer is: six words from 0x880. See "Memory" above.
    uint256 internal constant ENGINE_FIXED_START = 0x880;
    uint256 internal constant ENGINE_FIXED_SIZE = 0xc0;
    uint256 internal constant ENGINE_FIXED_END = 0x940;

    uint256 private constant MASK_255 = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;

    // ------------------------------------------------------------ entry

    /// @notice Checks one signature under the rule at the top of this file.
    /// @param publicKey The 32-byte key A, as Solana writes it.
    /// @param r The first 32 bytes of the 64-byte signature.
    /// @param s The last 32 bytes of the 64-byte signature.
    /// @param message The signed bytes M. For a Solana transaction: the
    ///        message, which is everything after the signatures.
    /// @return ok True if the rule accepts the signature and the key is not
    ///         one of the two kinds this library refuses. A bad signature
    ///         gives false. It never reverts, except when it runs out of
    ///         gas.
    /// @dev Memory: see "Memory" at the top of this file. The free memory
    /// pointer and all memory below it are the same on return as at entry.
    function verify(bytes32 publicKey, bytes32 r, bytes32 s, bytes calldata message) internal view returns (bool ok) {
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        ok = _verifyPacked(publicKey, r, s, abi.encodePacked(r, publicKey, message));
        // Give back everything allocated above. No reference to it is kept.
        assembly {
            mstore(0x40, freePointer)
        }
    }

    /// @notice The same check for a message held in memory.
    /// @param message The signed bytes M. It must be memory the caller has
    ///        allocated: all of it below the free memory pointer. It is not
    ///        changed.
    /// @dev The other parameters, the result and the memory guarantee are
    /// those of `verify`.
    function verifyMemory(bytes32 publicKey, bytes32 r, bytes32 s, bytes memory message)
        internal
        view
        returns (bool ok)
    {
        uint256 freePointer;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
        }
        ok = _verifyPacked(publicKey, r, s, abi.encodePacked(r, publicKey, message));
        assembly {
            mstore(0x40, freePointer)
        }
    }

    /// @notice True for the fourteen keys this library refuses although
    /// Solana accepts a valid signature by them.
    /// @dev `_doubleMul` is given Q = -A. The engine builds a table of the
    /// points i G + j Q for i and j from 0 to 3, with an addition formula
    /// that is wrong when its two inputs are equal or opposite. For these
    /// fourteen keys that happens while the table is built. The engine does
    /// not notice, and it can then return a wrong point. The library's own
    /// source says its function is "for use only after validation of the Q
    /// input"; this is that validation.
    ///
    /// The keys are [k]B for k in {1, -1, 2, 3, 1/2, -1/2, 3/2, 1/3, -1/3,
    /// 2/3} and [k]B + T2 for k in {1, 1/2, -1/2, 3/2}, where T2 is the point
    /// of order 2 and the fractions are modulo L. Their secrets are public,
    /// so no owner holds one of them.
    ///
    /// The list is `keysWithDegenerateTable` in
    /// vectors/ed25519/edge-cases.json. The script that writes that file
    /// derives it from a model of the table and checks that no other key
    /// [n/d]B + T has such a table, for n from -4 to 4, d from 1 to 4 and T
    /// each of the eight points of small order.
    function refusesKey(bytes32 publicKey) internal pure returns (bool) {
        return publicKey == 0x5866666666666666666666666666666666666666666666666666666666666666 // [1]B
            || publicKey == 0x58666666666666666666666666666666666666666666666666666666666666e6 // [-1]B
            || publicKey == 0xc9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022 // [2]B
            || publicKey == 0xd4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712 // [3]B
            || publicKey == 0xac1999070321b2c6309cc8e31aa89a8b3baa75b5f8febf47855555a3e744bcf0 // [1/2]B
            || publicKey == 0xac1999070321b2c6309cc8e31aa89a8b3baa75b5f8febf47855555a3e744bc70 // [-1/2]B
            || publicKey == 0xcb4269bd5ec3fbfb90bd3d1a992a667eb6976a8b72c0006df95ffd03a12cdfb5 // [3/2]B
            || publicKey == 0xa57766449a934461866051263c8785663857640e5a32d702f21e085bc31a0283 // [1/3]B
            || publicKey == 0xa57766449a934461866051263c8785663857640e5a32d702f21e085bc31a0203 // [-1/3]B
            || publicKey == 0x1647882d2be18721a0953ecee003dc765fbd1b0bf0a5370ba29a1599c952cf56 // [2/3]B
            || publicKey == 0x9599999999999999999999999999999999999999999999999999999999999999 // [1]B + T2
            || publicKey == 0x41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb430f // [1/2]B + T2
            || publicKey == 0x41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb438f // [-1/2]B + T2
            || publicKey == 0x22bd9642a13c04046f42c2e566d59981496895748d3fff9206a002fc5ed3204a; // [3/2]B + T2
    }

    // ------------------------------------------------------------- rule

    /// The check itself. `packed` is R || A || M, the input of the hash.
    /// It may allocate memory: the entry functions give it back.
    function _verifyPacked(bytes32 publicKey, bytes32 r, bytes32 s, bytes memory packed) private view returns (bool) {
        if (refusesKey(publicKey)) return false;
        // Conditions 2 and 4, and the form of A and R.
        (bool ok, uint256 y, uint256 sign) = _decodePoint(publicKey);
        if (!ok) return false;
        (ok,,) = _decodePoint(r);
        if (!ok) return false;
        // Condition 5.
        uint256 scalar;
        (ok, scalar) = _decodeScalar(s);
        if (!ok) return false;
        // Condition 1.
        uint256 x;
        (ok, x) = _recoverX(y, sign);
        if (!ok) return false;

        // Condition 6. The engine works on the short Weierstrass form of the
        // curve, so the key is converted to it. The point given to the
        // engine is -A: its y there is negated. Negating the point is exact
        // for every key. Negating the scalar, [L - h]A, is not: it is the
        // same point only for a key of order L.
        (uint256 qx, uint256 qy) = SCL_EIP6565.Edwards2WeierStrass(x, y);
        (uint256 wx, uint256 wy) = _doubleMul(qx, p - qy, scalar, _hashToScalar(packed));
        // (0, 0) is not on the curve. It is the engine's answer for the
        // point at infinity, which is the identity, a point of small order.
        // No R that passed condition 4 can equal it.
        if (wx == 0 && wy == 0) return false;
        (uint256 ex, uint256 ey) = SCL_EIP6565.WeierStrass2Edwards(wx, wy);
        // The standard encoding of the computed point: y below p, with the
        // lowest bit of x in bit 255.
        return _reverse(ey | ((ex & 1) << 255)) == uint256(r);
    }

    /// h of condition 6: SHA-512 of `packed`, read as a 64-byte little-endian
    /// number, modulo L.
    function _hashToScalar(bytes memory packed) internal pure returns (uint256) {
        (bytes32 first, bytes32 second) = SCL_sha512.sha512(packed);
        // The number is reverse(second) * 2^256 + reverse(first).
        return addmod(mulmod(_reverse(uint256(second)), TWO_POW_256_MOD_L, L), _reverse(uint256(first)), L);
    }

    /// [u]G + [v]Q on the short Weierstrass form of the curve, where G is
    /// the base point and Q = (qx, qy). (0, 0) stands for the point at
    /// infinity.
    ///
    /// Q must be on the curve, and -Q must not be a key `refusesKey` names.
    ///
    /// This is the only place the engine is called. The engine writes six
    /// words at 0x880 whatever the caller has there, and leaves the free
    /// memory pointer at 0x880. This function saves those words where the
    /// engine does not write, lets the engine run above them, and puts the
    /// words and the pointer back. See "Memory" at the top of this file,
    /// steps e to g.
    function _doubleMul(uint256 qx, uint256 qy, uint256 u, uint256 v) internal view returns (uint256 wx, uint256 wy) {
        uint256 freePointer;
        uint256 saved;
        assembly ("memory-safe") {
            freePointer := mload(0x40)
            saved := freePointer
            if lt(saved, ENGINE_FIXED_END) { saved := ENGINE_FIXED_END }
            mcopy(saved, ENGINE_FIXED_START, ENGINE_FIXED_SIZE)
            mstore(0x40, add(saved, ENGINE_FIXED_SIZE))
        }
        // Allocated above the saved words, so not in the fixed range.
        uint256[6] memory q = [qx, qy, p, a, gx, gy];
        (wx, wy) = ecGenMulmuladdB4W(q, u, v);
        // Not marked memory-safe: it writes to memory this function did not
        // allocate, and lowers the pointer. Both put back what was there.
        assembly {
            mcopy(ENGINE_FIXED_START, saved, ENGINE_FIXED_SIZE)
            mstore(0x40, freePointer)
        }
    }

    // -------------------------------------------------------- encodings

    /// Reverses the 32 bytes of `v`. Solana writes numbers least significant
    /// byte first; the EVM reads a word most significant byte first.
    function _reverse(uint256 v) internal pure returns (uint256) {
        v = ((v & 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00) >> 8)
            | ((v & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff) << 8);
        v = ((v & 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) >> 16)
            | ((v & 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff) << 16);
        v = ((v & 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000) >> 32)
            | ((v & 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff) << 32);
        v = ((v & 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000) >> 64)
            | ((v & 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff) << 64);
        return (v >> 128) | (v << 128);
    }

    /// True for the y coordinate of a point of small order. The eight such
    /// points have y in {1, P - 1, 0, Y_ORDER_8, P - Y_ORDER_8}, and no other
    /// point has one of these y values, because a y fixes x up to its sign.
    function _isSmallOrderY(uint256 y) internal pure returns (bool) {
        return y < 2 || y == P - 1 || y == Y_ORDER_8 || y == Y_ORDER_8_NEG;
    }

    /// Reads a 32-byte point encoding: `y` is the low 255 bits and `sign` is
    /// bit 255, the lowest bit of x. `ok` is false if y is P or more, or if y
    /// belongs to a point of small order. Together these reject all fourteen
    /// 32-byte strings that decode to a small-order point.
    ///
    /// It does not show that y is on the curve. See `_recoverX`.
    function _decodePoint(bytes32 encoding) internal pure returns (bool ok, uint256 y, uint256 sign) {
        uint256 v = _reverse(uint256(encoding));
        sign = v >> 255;
        y = v & MASK_255;
        ok = y < P && !_isSmallOrderY(y);
    }

    /// Reads the 32 bytes of S. `ok` is false unless S < L.
    function _decodeScalar(bytes32 encoding) internal pure returns (bool ok, uint256 s) {
        s = _reverse(uint256(encoding));
        ok = s < L;
    }

    /// The x coordinate of the point with this y and this sign bit. `ok` is
    /// false if no point has this y.
    ///
    /// x^2 = (y^2 - 1) / (d y^2 + 1). With u and v the two sides of that
    /// fraction, the candidate root is u v^3 (u v^7)^((P-5)/8), as in RFC 8032
    /// section 5.1.3. One call to the modexp precompile.
    ///
    /// `y` must be below P and not 1 or P - 1: `_decodePoint` ensures both.
    /// For those two values x is zero and the sign bit has no meaning.
    function _recoverX(uint256 y, uint256 sign) internal view returns (bool ok, uint256 x) {
        uint256 yy = mulmod(y, y, P);
        uint256 u = addmod(yy, P - 1, P);
        uint256 v = addmod(mulmod(D, yy, P), 1, P);
        uint256 v3 = mulmod(mulmod(v, v, P), v, P);
        uint256 uv7 = mulmod(mulmod(mulmod(v3, v3, P), v, P), u, P);
        x = mulmod(mulmod(u, v3, P), _modexp(uv7, P_MINUS_5_DIV_8), P);
        uint256 vxx = mulmod(v, mulmod(x, x, P), P);
        if (vxx != u) {
            if (vxx != P - u) return (false, 0);
            x = mulmod(x, SQRT_M1, P);
        }
        if (x & 1 != sign) x = P - x;
        return (true, x);
    }

    /// base^exponent mod P with the modexp precompile (address 5). It writes
    /// six words at the free memory pointer and does not move the pointer.
    function _modexp(uint256 base, uint256 exponent) private view returns (uint256 result) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, 0x20)
            mstore(add(m, 0x20), 0x20)
            mstore(add(m, 0x40), 0x20)
            mstore(add(m, 0x60), base)
            mstore(add(m, 0x80), exponent)
            mstore(add(m, 0xa0), P)
            if iszero(staticcall(gas(), 0x05, m, 0xc0, m, 0x20)) { revert(0, 0) }
            result := mload(m)
        }
    }
}
