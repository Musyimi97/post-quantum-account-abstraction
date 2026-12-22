// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {Test, console} from "forge-std/Test.sol";
import {PackedUserOperation} from "../src/ERC4337.sol";
import {PqSmartAccount} from "../src/PqSmartAccount.sol";
import {HybridSmartAccount} from "../src/HybridSmartAccount.sol";

/// Correctness is pinned to a real SPHINCS+-SHA2-128s-simple vector
/// (spike/vectors_simple.json): opsig is a genuine SLH-DSA signature over the
/// 32-byte OP_HASH below.
contract AccountsTest is Test {
    address entryPoint = address(0xEE);
    bytes32 constant OP_HASH = 0x112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f20;

    bytes pqPubKey;
    bytes pqOpSig;

    function setUp() public {
        string memory json = vm.readFile("spike/vectors_simple.json");
        pqPubKey = vm.parseBytes(string.concat("0x", vm.parseJsonString(json, ".pk_hex")));
        pqOpSig = vm.parseBytes(string.concat("0x", vm.parseJsonString(json, ".opsig_hex")));
        assertEq(pqPubKey.length, 32);
        assertEq(pqOpSig.length, 7856);
    }

    // ---------------- PqSmartAccount (PQ-only) ----------------

    function test_pq_validatesRealSignature() public {
        PqSmartAccount acct = new PqSmartAccount(pqPubKey, entryPoint);
        PackedUserOperation memory op = _op(pqOpSig);
        vm.prank(entryPoint);
        assertEq(acct.validateUserOp(op, OP_HASH, 0), 0, "valid PQ op must pass");
    }

    function test_pq_rejectsTamperedSignature() public {
        PqSmartAccount acct = new PqSmartAccount(pqPubKey, entryPoint);
        bytes memory bad = pqOpSig;
        bad[200] = bytes1(uint8(bad[200]) ^ 0x01);
        PackedUserOperation memory op = _op(bad);
        vm.prank(entryPoint);
        assertEq(acct.validateUserOp(op, OP_HASH, 0), 1, "tampered PQ sig must fail");
    }

    function test_pq_rejectsWrongHash() public {
        PqSmartAccount acct = new PqSmartAccount(pqPubKey, entryPoint);
        PackedUserOperation memory op = _op(pqOpSig);
        vm.prank(entryPoint);
        assertEq(acct.validateUserOp(op, keccak256("other"), 0), 1, "wrong hash must fail");
    }

    function test_pq_onlyEntryPoint() public {
        PqSmartAccount acct = new PqSmartAccount(pqPubKey, entryPoint);
        PackedUserOperation memory op = _op(pqOpSig);
        vm.expectRevert();
        acct.validateUserOp(op, OP_HASH, 0); // caller is test, not entryPoint
    }

    // ---------------- HybridSmartAccount (ECDSA + PQ) ----------------

    function test_hybrid_passesWhenBothValid() public {
        (address owner, uint256 pk) = makeAddrAndKey("owner");
        HybridSmartAccount acct = new HybridSmartAccount(owner, pqPubKey, entryPoint);

        bytes memory sig = abi.encode(_ecdsaOver(pk, OP_HASH), pqOpSig);
        PackedUserOperation memory op = _op(sig);
        vm.prank(entryPoint);
        assertEq(acct.validateUserOp(op, OP_HASH, 0), 0, "both valid => pass");
    }

    function test_hybrid_failsWithoutPq() public {
        (address owner, uint256 pk) = makeAddrAndKey("owner");
        HybridSmartAccount acct = new HybridSmartAccount(owner, pqPubKey, entryPoint);

        bytes memory badPq = pqOpSig;
        badPq[10] = bytes1(uint8(badPq[10]) ^ 0x01);
        bytes memory sig = abi.encode(_ecdsaOver(pk, OP_HASH), badPq);
        PackedUserOperation memory op = _op(sig);
        vm.prank(entryPoint);
        assertEq(acct.validateUserOp(op, OP_HASH, 0), 1, "bad PQ half => fail even with good ECDSA");
    }

    function test_hybrid_failsWithoutEcdsa() public {
        (address owner,) = makeAddrAndKey("owner");
        (, uint256 wrongPk) = makeAddrAndKey("attacker");
        HybridSmartAccount acct = new HybridSmartAccount(owner, pqPubKey, entryPoint);

        bytes memory sig = abi.encode(_ecdsaOver(wrongPk, OP_HASH), pqOpSig);
        PackedUserOperation memory op = _op(sig);
        vm.prank(entryPoint);
        assertEq(acct.validateUserOp(op, OP_HASH, 0), 1, "wrong ECDSA half => fail even with good PQ");
    }

    // ---------------- gas bench ----------------

    function test_gas_bench() public {
        (address owner, uint256 pk) = makeAddrAndKey("owner");

        // ECDSA-only reference: a bare EIP-191 ecrecover validation.
        bytes memory ecdsaSig = _ecdsaOver(pk, OP_HASH);
        uint256 g0 = gasleft();
        bytes32 eh = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", OP_HASH));
        address rec = _recover(eh, ecdsaSig);
        uint256 ecdsaGas = g0 - gasleft();
        assertEq(rec, owner);

        // PQ-only
        PqSmartAccount pqAcct = new PqSmartAccount(pqPubKey, entryPoint);
        PackedUserOperation memory opPq = _op(pqOpSig);
        vm.prank(entryPoint);
        uint256 g1 = gasleft();
        pqAcct.validateUserOp(opPq, OP_HASH, 0);
        uint256 pqGas = g1 - gasleft();

        // Hybrid
        HybridSmartAccount hyAcct = new HybridSmartAccount(owner, pqPubKey, entryPoint);
        PackedUserOperation memory opHy = _op(abi.encode(ecdsaSig, pqOpSig));
        vm.prank(entryPoint);
        uint256 g2 = gasleft();
        hyAcct.validateUserOp(opHy, OP_HASH, 0);
        uint256 hybridGas = g2 - gasleft();

        console.log("validateUserOp gas -- ECDSA-only :", ecdsaGas);
        console.log("validateUserOp gas -- PQ-only    :", pqGas);
        console.log("validateUserOp gas -- hybrid     :", hybridGas);
    }

    // ---------------- helpers ----------------

    function _op(bytes memory sig) internal pure returns (PackedUserOperation memory op) {
        op.signature = sig;
    }

    function _ecdsaOver(uint256 pk, bytes32 hash) internal pure returns (bytes memory) {
        bytes32 eh = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, eh);
        return abi.encodePacked(r, s, v);
    }

    function _recover(bytes32 h, bytes memory sig) private pure returns (address) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (v < 27) v += 27;
        return ecrecover(h, v, r, s);
    }
}
