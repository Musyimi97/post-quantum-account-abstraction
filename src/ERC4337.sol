// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

/// Minimal ERC-4337 v0.7 user operation (EntryPoint v0.7 shape).
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IAccount {
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData);
}

/// Standard ERC-4337 validation return codes (packed validationData, time-range omitted).
library ValidationData {
    uint256 internal constant SIG_OK = 0;
    uint256 internal constant SIG_FAIL = 1;
}
