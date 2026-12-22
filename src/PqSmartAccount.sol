// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {PackedUserOperation, IAccount, ValidationData} from "./ERC4337.sol";
import {SLHDSA_SHA2_128s} from "./SLHDSA_SHA2_128s.sol";

/// @title PqSmartAccount
/// @notice An asset-agnostic ERC-4337 smart account whose sole owner is a
///         post-quantum key: an SLH-DSA / SPHINCS+-SHA2-128s public key. User
///         operations are authorized by an SLH-DSA signature over the userOpHash,
///         verified fully on-chain. No registry, no classical key — pure PQ.
contract PqSmartAccount is IAccount {
    /// 32-byte SLH-DSA-SHA2-128s public key (PK.seed || PK.root).
    bytes public ownerPubKey;
    address public immutable entryPoint;

    constructor(bytes memory _ownerPubKey, address _entryPoint) {
        require(_ownerPubKey.length == 32, "pubkey must be 32 bytes");
        ownerPubKey = _ownerPubKey;
        entryPoint = _entryPoint;
    }

    /// @inheritdoc IAccount
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256) {
        require(msg.sender == entryPoint, "account: not from EntryPoint");

        bool ok = SLHDSA_SHA2_128s.verify(
            ownerPubKey, abi.encodePacked(userOpHash), userOp.signature
        );

        _payPrefund(missingAccountFunds);
        return ok ? ValidationData.SIG_OK : ValidationData.SIG_FAIL;
    }

    /// Pure read helper: is `signature` a valid SLH-DSA signature by this owner
    /// over `userOpHash`? (Same check validateUserOp performs.)
    function isValidSignature(bytes32 userOpHash, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128s.verify(ownerPubKey, abi.encodePacked(userOpHash), signature);
    }

    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds > 0) {
            (bool sent,) = payable(msg.sender).call{value: missingAccountFunds}("");
            sent; // best-effort prefund (demo)
        }
    }

    receive() external payable {}
}
