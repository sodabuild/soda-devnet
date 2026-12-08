// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ISignatureChecker} from "../../src/interfaces/ISignatureChecker.sol";
import {SolanaSigChecker} from "../../src/sig/SolanaSigChecker.sol";
import {SignedTxVectors} from "./SignedTxVectors.sol";

/// A scan of the signature checker's bytecode, the code that will be
/// deployed and can then never change.
///
/// The checker must have no storage, create nothing, destroy nothing, run
/// nobody else's code and call nothing but a precompile. This test reads the
/// compiled code one instruction at a time and fails if it finds an opcode
/// that could do one of those things, or any opcode at all that is not on
/// the short list the checker needs.
///
/// HOW THE CODE IS READ. From the first byte, one instruction after another.
/// A PUSH instruction is followed by its data, which is skipped. That reads
/// the code the way the EVM does only if the code holds no data between
/// instructions. It holds none: the build appends no metadata (foundry.toml),
/// and the scan below finds no INVALID opcode, which is what the compiler
/// puts in front of data.
///
/// HOW THE TARGET OF A CALL IS KNOWN. The only call opcode present is
/// STATICCALL, and it takes the address from the stack, so the opcode alone
/// does not say where it goes. Two checks:
///
///   - In the code. Every STATICCALL is directly preceded by one of two
///     instruction sequences: `PUSH1 0x05, GAS` or `PUSH1 0x05, PUSH0, NOT`.
///     GAS, or PUSH0 NOT, puts the gas argument on the stack, and the
///     PUSH1 0x05 before it is then the address. None of those instructions
///     is a JUMPDEST, so execution cannot arrive at the STATICCALL from
///     anywhere else with other values on the stack. So every STATICCALL
///     that executes calls address 5, the modexp precompile.
///   - In a run. A check of an accepted transaction is recorded. Every
///     account the checker touches is address 5, each time by STATICCALL,
///     and it touches no storage.
contract SolanaSigCheckerBytecodeTest is SignedTxVectors {
    uint256 private constant OP_JUMPDEST = 0x5b;
    uint256 private constant OP_PUSH0 = 0x5f;
    uint256 private constant OP_PUSH1 = 0x60;
    uint256 private constant OP_PUSH32 = 0x7f;
    uint256 private constant OP_SWAP16 = 0x9f;
    uint256 private constant OP_NOT = 0x19;
    uint256 private constant OP_GAS = 0x5a;
    uint256 private constant OP_STATICCALL = 0xfa;
    address private constant MODEXP = address(5);

    /// What the scan of one piece of code found. `problem` is empty if the
    /// code passed; otherwise it says what is wrong with the instruction at
    /// byte `problemAt`.
    struct Scan {
        uint256 instructions;
        uint256 staticCalls;
        uint256 jumpDests;
        string problem;
        uint256 problemAt;
        uint256 problemOpcode;
    }

    /// The opcodes the checker's runtime code may contain, besides PUSH1 to
    /// PUSH32, DUP1 to DUP16 and SWAP1 to SWAP16. Arithmetic, comparison and
    /// bit operations; KECCAK256; reading the call's value and calldata;
    /// memory; jumps; GAS; RETURN, REVERT; and STATICCALL.
    ///
    /// Not on the list, among others: anything that reads or writes storage
    /// or transient storage, any other call, CREATE and CREATE2,
    /// SELFDESTRUCT, the LOG opcodes, and everything that reads the block,
    /// the caller, the origin, a balance or another account's code. So the
    /// answer of the checker can depend on its input and on nothing else.
    function _allowed() private pure returns (uint8[36] memory) {
        return [
            0x01, // ADD
            0x02, // MUL
            0x03, // SUB
            0x04, // DIV
            0x08, // ADDMOD
            0x09, // MULMOD
            0x10, // LT
            0x11, // GT
            0x12, // SLT
            0x13, // SGT
            0x14, // EQ
            0x15, // ISZERO
            0x16, // AND
            0x17, // OR
            0x18, // XOR
            0x19, // NOT
            0x1b, // SHL
            0x1c, // SHR
            0x20, // KECCAK256
            0x34, // CALLVALUE
            0x35, // CALLDATALOAD
            0x36, // CALLDATASIZE
            0x37, // CALLDATACOPY
            0x50, // POP
            0x51, // MLOAD
            0x52, // MSTORE
            0x53, // MSTORE8
            0x56, // JUMP
            0x57, // JUMPI
            0x5a, // GAS
            0x5b, // JUMPDEST
            0x5e, // MCOPY
            0x5f, // PUSH0
            0xf3, // RETURN
            0xfa, // STATICCALL
            0xfd // REVERT
        ];
    }

    /// The opcodes the task of this test names, for a clear message. All of
    /// them are also missing from the list above.
    function _forbiddenName(uint256 opcode) private pure returns (string memory) {
        if (opcode == 0x54) return "SLOAD";
        if (opcode == 0x55) return "SSTORE";
        if (opcode == 0x5c) return "TLOAD";
        if (opcode == 0x5d) return "TSTORE";
        if (opcode == 0xf0) return "CREATE";
        if (opcode == 0xf1) return "CALL";
        if (opcode == 0xf2) return "CALLCODE";
        if (opcode == 0xf4) return "DELEGATECALL";
        if (opcode == 0xf5) return "CREATE2";
        if (opcode == 0xff) return "SELFDESTRUCT";
        if (opcode == 0xfe) return "INVALID";
        if (opcode >= 0xa0 && opcode <= 0xa4) return "LOG";
        return "";
    }

    function _artifact(string memory field) private view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("forge-out/SolanaSigChecker.sol/SolanaSigChecker.json"), field);
    }

    /// Reads `code` one instruction at a time. Stops at the first opcode
    /// that is not allowed, and at the first STATICCALL whose target is not
    /// shown to be address 5.
    function _scan(bytes memory code) private pure returns (Scan memory scan) {
        bool[256] memory allowed;
        uint8[36] memory list = _allowed();
        for (uint256 i = 0; i < list.length; i++) {
            allowed[list[i]] = true;
        }
        for (uint256 opcode = OP_PUSH1; opcode <= OP_SWAP16; opcode++) {
            allowed[opcode] = true;
        }

        // The three instructions before the current one: the opcode, and for
        // a PUSH1 its one byte of data.
        uint256[3] memory previous;
        uint256[3] memory pushed;
        uint256 pc = 0;
        while (pc < code.length) {
            uint256 opcode = uint8(code[pc]);
            uint256 dataLength = opcode >= OP_PUSH1 && opcode <= OP_PUSH32 ? opcode - OP_PUSH0 : 0;
            if (!allowed[opcode]) {
                scan.problem = bytes(_forbiddenName(opcode)).length != 0
                    ? _forbiddenName(opcode)
                    : "an opcode that is not on the list of allowed opcodes";
            } else if (pc + 1 + dataLength > code.length) {
                scan.problem = "PUSH data that runs past the end";
            } else if (opcode == OP_STATICCALL) {
                bool gasThenFive = previous[2] == OP_GAS && previous[1] == OP_PUSH1 && pushed[1] == 5;
                bool allGasThenFive =
                    previous[2] == OP_NOT && previous[1] == OP_PUSH0 && previous[0] == OP_PUSH1 && pushed[0] == 5;
                if (!gasThenFive && !allGasThenFive) {
                    scan.problem = "a STATICCALL that is not shown to go to address 5";
                }
                scan.staticCalls++;
            }
            if (bytes(scan.problem).length != 0) {
                (scan.problemAt, scan.problemOpcode) = (pc, opcode);
                return scan;
            }
            if (opcode == OP_JUMPDEST) scan.jumpDests++;

            (previous[0], previous[1], previous[2]) = (previous[1], previous[2], opcode);
            (pushed[0], pushed[1], pushed[2]) = (pushed[1], pushed[2], opcode == OP_PUSH1 ? uint8(code[pc + 1]) : 0);
            pc += 1 + dataLength;
            scan.instructions++;
        }
    }

    function _assertClean(Scan memory scan, string memory what) private pure {
        assertEq(
            bytes(scan.problem).length,
            0,
            string.concat(
                what,
                ", byte ",
                vm.toString(scan.problemAt),
                ", opcode ",
                vm.toString(scan.problemOpcode),
                ": ",
                scan.problem
            )
        );
    }

    /// The runtime code: only allowed opcodes, and every call goes to the
    /// modexp precompile.
    function test_theRuntimeCodeHasOnlyAllowedOpcodes() public view {
        bytes memory runtime = address(checker).code;
        // What was deployed is the build output.
        assertEq(runtime, _artifact(".deployedBytecode.object"));
        assertLt(runtime.length, 24_576, "the EIP-170 limit");

        Scan memory scan = _scan(runtime);
        _assertClean(scan, "runtime code");
        assertGt(scan.instructions, 1000);
        // Three places call the precompile: the square root of the key
        // decoding, the inverse of the two changes of curve form, and the
        // inverse at the end of the multiplication.
        assertEq(scan.staticCalls, 3, "the number of STATICCALL opcodes");
        assertGt(scan.jumpDests, 0);
    }

    /// The scan does fail on what it is meant to find. Each forbidden opcode
    /// is appended to the real code in turn, and the scan must stop exactly
    /// there.
    function test_theScanRejectsEachForbiddenOpcode() public view {
        bytes memory runtime = address(checker).code;
        uint8[16] memory forbidden =
            [0x54, 0x55, 0x5c, 0x5d, 0xf0, 0xf1, 0xf2, 0xf4, 0xf5, 0xff, 0xfe, 0xa0, 0xa4, 0x31, 0x42, 0x3b];
        for (uint256 i = 0; i < forbidden.length; i++) {
            Scan memory scan = _scan(abi.encodePacked(runtime, forbidden[i]));
            assertGt(bytes(scan.problem).length, 0, vm.toString(uint256(forbidden[i])));
            assertEq(scan.problemAt, runtime.length);
            assertEq(scan.problemOpcode, forbidden[i]);
        }
        // A STATICCALL whose address is not the constant 5: to address 4,
        // with a JUMPDEST between the address and the call, and with one
        // more value pushed in between.
        bytes[3] memory calls = [bytes(hex"60045afa"), hex"60055b5afa", hex"60055f5afa"];
        for (uint256 i = 0; i < calls.length; i++) {
            Scan memory scan = _scan(abi.encodePacked(runtime, calls[i]));
            assertEq(scan.problem, "a STATICCALL that is not shown to go to address 5");
            assertEq(scan.problemAt, runtime.length + calls[i].length - 1);
        }
        // And it accepts the two forms the code does use.
        _assertClean(_scan(abi.encodePacked(runtime, hex"60055afa")), "PUSH1 5, GAS, STATICCALL");
        _assertClean(_scan(abi.encodePacked(runtime, hex"60055f19fa")), "PUSH1 5, PUSH0, NOT, STATICCALL");
        // A PUSH at the very end with its data missing.
        assertEq(_scan(abi.encodePacked(runtime, hex"61ff")).problem, "PUSH data that runs past the end");
    }

    /// The creation code is a short constructor followed by the runtime
    /// code, and nothing else: no constructor arguments, no storage written
    /// at deployment.
    function test_theCreationCodeIsAConstructorAndTheRuntimeCode() public view {
        bytes memory runtime = address(checker).code;
        bytes memory creation = type(SolanaSigChecker).creationCode;
        assertEq(creation, _artifact(".bytecode.object"));
        uint256 prefix = creation.length - runtime.length;
        assertLt(prefix, 64, "the constructor is a few instructions");
        for (uint256 i = 0; i < runtime.length; i++) {
            assertEq(creation[prefix + i], runtime[i], "the creation code ends with the runtime code");
        }
        // The constructor: it refuses value, copies the runtime code and
        // returns it. Its last byte is INVALID, the compiler's mark between
        // the two parts. No opcode of it reads or writes storage or calls.
        assertEq(uint8(creation[prefix - 1]), 0xfe);
        for (uint256 pc = 0; pc < prefix - 1;) {
            uint256 opcode = uint8(creation[pc]);
            assertEq(bytes(_forbiddenName(opcode)).length, 0, _forbiddenName(opcode));
            assertTrue(opcode != OP_STATICCALL, "the constructor makes a call");
            pc += opcode >= OP_PUSH1 && opcode <= OP_PUSH32 ? 1 + opcode - OP_PUSH0 : 1;
        }
    }

    /// One accepted check, recorded: every account the checker touches is
    /// the modexp precompile, reached by STATICCALL, and no storage is read
    /// or written.
    function test_aCheckCallsOnlyTheModexpPrecompile() public {
        string memory json = _readVectors();
        string[3] memory names = ["a-legacy", "e-largest-shape", "size-964"];
        for (uint256 n = 0; n < names.length; n++) {
            Case memory c = _named(json, names[n]);
            vm.startStateDiffRecording();
            checker.check(c.owner, c.signedTx);
            Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();

            uint256 byChecker;
            for (uint256 i = 0; i < accesses.length; i++) {
                assertEq(accesses[i].storageAccesses.length, 0, "storage was touched");
                if (accesses[i].accessor != address(checker)) {
                    // The one other access: this test calling the checker.
                    assertEq(accesses[i].account, address(checker));
                    continue;
                }
                assertEq(accesses[i].account, MODEXP, "the checker touched another account");
                assertEq(uint256(accesses[i].kind), uint256(VmSafe.AccountAccessKind.StaticCall));
                byChecker++;
            }
            // The square root, two inverses going to the other curve form,
            // one in the multiplication and two coming back.
            assertEq(byChecker, 6, "six calls of the modexp precompile for one check");
            assertEq(accesses.length, 7);
        }
    }

    /// The checker has no state: its storage is empty after deployment and a
    /// check is a static call.
    function test_theCheckerHasNoState() public view {
        for (uint256 slot = 0; slot < 16; slot++) {
            assertEq(vm.load(address(checker), bytes32(slot)), bytes32(0));
        }
        Case memory c = exampleLegacy;
        (bool success,) = address(checker).staticcall(abi.encodeCall(ISignatureChecker.check, (c.owner, c.signedTx)));
        assertTrue(success, "check runs in a static call");
    }
}
