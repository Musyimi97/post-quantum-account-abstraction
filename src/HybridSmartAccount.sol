// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {PackedUserOperation, IAccount, ValidationData} from "./ERC4337.sol";
import {SLHDSA_SHA2_128s} from "./SLHDSA_SHA2_128s.sol";

/// @title HybridSmartAccount
/// @notice A transition-window ERC-4337 account that requires BOTH a classical
///         ECDSA signature AND a post-quantum SLH-DSA signature to authorize a
///         user operation. Defense in depth: an attacker must break ECDSA *and*
///         forge SLH-DSA, and a bug in the young PQ verifier cannot alone
///         authorize an operation (the ECDSA check still gates it), nor can a
///         future quantum break alone (the PQ check still gates it).
/// @dev Signature encoding: abi.encode(bytes ecdsaSig65, bytes pqSig). Both are
///      checked over the same userOpHash.
contract HybridSmartAccount is IAccount {
    address public immutable ownerEcdsa; // secp256k1 owner address
    bytes public ownerPqPubKey; // 32-byte SLH-DSA public key
    address public immutable entryPoint;

    constructor(address _ownerEcdsa, bytes memory _ownerPqPubKey, address _entryPoint) {
        require(_ownerEcdsa != address(0), "bad ecdsa owner");
        require(_ownerPqPubKey.length == 32, "pq pubkey must be 32 bytes");
        ownerEcdsa = _ownerEcdsa;
        ownerPqPubKey = _ownerPqPubKey;
        entryPoint = _entryPoint;
    }

    /// @inheritdoc IAccount
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256) {
        require(msg.sender == entryPoint, "account: not from EntryPoint");

        bool ok = _validate(userOpHash, userOp.signature);

        if (missingAccountFunds > 0) {
            (bool sent,) = payable(msg.sender).call{value: missingAccountFunds}("");
            sent;
        }
        return ok ? ValidationData.SIG_OK : ValidationData.SIG_FAIL;
    }

    function isValidSignature(bytes32 userOpHash, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return _validate(userOpHash, signature);
    }

    function _validate(bytes32 userOpHash, bytes memory signature) internal view returns (bool) {
        // Decode the two-part signature. Malformed encodings fail closed.
        if (signature.length == 0) return false;
        (bytes memory ecdsaSig, bytes memory pqSig) = abi.decode(signature, (bytes, bytes));

        // 1. ECDSA over the EIP-191 personal hash of userOpHash.
        if (ecdsaSig.length != 65) return false;
        bytes32 ethHash =
            keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", userOpHash));
        if (_recover(ethHash, ecdsaSig) != ownerEcdsa) return false;

        // 2. SLH-DSA over the raw userOpHash bytes. BOTH must pass.
        return SLHDSA_SHA2_128s.verify(ownerPqPubKey, abi.encodePacked(userOpHash), pqSig);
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

    receive() external payable {}
}
