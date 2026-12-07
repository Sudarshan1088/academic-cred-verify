// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @title MockSafeMultiSig
 * @notice Local Anvil / Foundry 3-of-5 Multi-Sig Smart Account simulator matching Safe threshold semantics.
 * @dev Supports both stateful submit/confirm/execute and stateless threshold ECDSA execution (`execTransaction`).
 */
contract MockSafeMultiSig {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    uint256 public immutable threshold;
    uint256 public nonce;
    address[] public owners;
    mapping(address => bool) public isOwner;

    struct Transaction {
        address to;
        uint256 value;
        bytes data;
        bool executed;
        uint256 confirmations;
    }

    Transaction[] public transactions;
    mapping(uint256 => mapping(address => bool)) public confirmedBy;

    error NotOwner();
    error InvalidOwners();
    error InvalidThreshold();
    error AlreadyConfirmed();
    error AlreadyExecuted();
    error InsufficientConfirmations();
    error InvalidSignature();
    error DuplicateOrUnsortedSigner();
    error ExecutionFailed(bytes reason);

    event TransactionSubmitted(uint256 indexed txId, address indexed proposer, address indexed to);
    event TransactionConfirmed(uint256 indexed txId, address indexed owner);
    event TransactionExecuted(uint256 indexed txId, address indexed executor);
    event SafeExecSuccess(uint256 indexed nonce, address indexed to);

    modifier onlyOwner() {
        if (!isOwner[msg.sender]) revert NotOwner();
        _;
    }

    constructor(address[] memory _owners, uint256 _threshold) {
        if (_owners.length == 0) revert InvalidOwners();
        if (_threshold == 0 || _threshold > _owners.length) revert InvalidThreshold();

        for (uint256 i = 0; i < _owners.length; ++i) {
            address owner = _owners[i];
            if (owner == address(0) || isOwner[owner]) revert InvalidOwners();
            isOwner[owner] = true;
            owners.push(owner);
        }
        threshold = _threshold;
    }

    function getOwners() external view returns (address[] memory) {
        return owners;
    }

    function submitTransaction(
        address to,
        uint256 value,
        bytes calldata data
    ) external onlyOwner returns (uint256 txId) {
        txId = transactions.length;
        transactions.push(
            Transaction({
                to: to,
                value: value,
                data: data,
                executed: false,
                confirmations: 1
            })
        );
        confirmedBy[txId][msg.sender] = true;
        emit TransactionSubmitted(txId, msg.sender, to);
        emit TransactionConfirmed(txId, msg.sender);
    }

    function confirmTransaction(uint256 txId) external onlyOwner {
        Transaction storage txn = transactions[txId];
        if (txn.executed) revert AlreadyExecuted();
        if (confirmedBy[txId][msg.sender]) revert AlreadyConfirmed();

        confirmedBy[txId][msg.sender] = true;
        txn.confirmations += 1;
        emit TransactionConfirmed(txId, msg.sender);
    }

    function executeTransaction(uint256 txId) external onlyOwner returns (bytes memory result) {
        Transaction storage txn = transactions[txId];
        if (txn.executed) revert AlreadyExecuted();
        if (txn.confirmations < threshold) revert InsufficientConfirmations();

        txn.executed = true;
        (bool success, bytes memory ret) = txn.to.call{value: txn.value}(txn.data);
        if (!success) revert ExecutionFailed(ret);

        emit TransactionExecuted(txId, msg.sender);
        return ret;
    }

    /**
     * @notice Computes the EIP-191 Safe transaction digest bound to contract address, chainId, and nonce.
     */
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(abi.encode(address(this), block.chainid, to, value, keccak256(data), _nonce));
    }

    /**
     * @notice Executes a call with `threshold` distinct owner signatures (EIP-191 signed over getTransactionHash).
     * @dev Signers must be provided in strictly ascending address order to prevent duplicates.
     */
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        bytes[] calldata signatures
    ) external returns (bytes memory result) {
        if (signatures.length < threshold) revert InsufficientConfirmations();

        uint256 currentNonce = nonce;
        bytes32 digest = getTransactionHash(to, value, data, currentNonce).toEthSignedMessageHash();

        address lastSigner = address(0);
        for (uint256 i = 0; i < signatures.length; ++i) {
            address signer = digest.recover(signatures[i]);
            if (!isOwner[signer]) revert InvalidSignature();
            if (signer <= lastSigner) revert DuplicateOrUnsortedSigner();
            lastSigner = signer;
        }

        nonce = currentNonce + 1;
        (bool success, bytes memory ret) = to.call{value: value}(data);
        if (!success) revert ExecutionFailed(ret);

        emit SafeExecSuccess(currentNonce, to);
        return ret;
    }

    receive() external payable {}
}

