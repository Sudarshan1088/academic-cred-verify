// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/**
 * @title CredentialRegistry
 * @notice Privacy-preserving academic credential registry for SKN Sinhgad Institute of Technology and Science.
 * @dev Zero PII on-chain. Only 32-byte credentialId hashes and per-student salted Merkle roots are anchored.
 *      All state-mutating operations are strictly gated to the 3-of-5 Safe Multi-Sig address.
 */
contract CredentialRegistry {
    /// @notice Address of the 3-of-5 Safe Smart Account authorized to issue, revoke, or update credentials.
    address public immutable SAFE_MULTISIG;

    struct CredentialRecord {
        bytes32 merkleRoot;
        uint64 issuedAt;
        uint32 version;
        bool revoked;
    }

    /// @notice Mapping from 32-byte opaque credentialId to its on-chain Merkle anchor record.
    mapping(bytes32 => CredentialRecord) public credentials;

    // --- Custom Errors ---
    error UnauthorizedCaller();
    error LengthMismatch();
    error AlreadyExists();
    error NotFoundOrRevoked();
    error ZeroAddress();
    error InvalidInput();

    // --- Events ---
    event CredentialIssued(
        bytes32 indexed credentialId,
        bytes32 indexed merkleRoot,
        uint32 version,
        uint64 issuedAt
    );

    event CredentialRevoked(bytes32 indexed credentialId, uint64 revokedAt);

    event CredentialUpdated(
        bytes32 indexed credentialId,
        bytes32 indexed oldRoot,
        bytes32 indexed newRoot,
        uint32 newVersion,
        uint64 updatedAt
    );

    modifier onlySafe() {
        if (msg.sender != SAFE_MULTISIG) revert UnauthorizedCaller();
        _;
    }

    constructor(address _safeMultisig) {
        if (_safeMultisig == address(0)) revert ZeroAddress();
        SAFE_MULTISIG = _safeMultisig;
    }

    /**
     * @notice Anchors a batch of per-student salted Merkle roots in a single Safe Multi-Sig transaction.
     * @param credentialIds Array of 32-byte opaque credential identifiers.
     * @param merkleRoots Array of 32-byte per-student Merkle roots corresponding 1:1 to credentialIds.
     */
    function batchIssueCredentials(
        bytes32[] calldata credentialIds,
        bytes32[] calldata merkleRoots
    ) external onlySafe {
        uint256 len = credentialIds.length;
        if (len != merkleRoots.length) revert LengthMismatch();
        if (len == 0) revert InvalidInput();

        uint64 ts = uint64(block.timestamp);

        for (uint256 i = 0; i < len; ) {
            bytes32 credId = credentialIds[i];
            bytes32 root = merkleRoots[i];

            if (credId == bytes32(0) || root == bytes32(0)) revert InvalidInput();
            if (credentials[credId].issuedAt != 0) revert AlreadyExists();

            credentials[credId] = CredentialRecord({
                merkleRoot: root,
                issuedAt: ts,
                version: 1,
                revoked: false
            });

            emit CredentialIssued(credId, root, 1, ts);

            unchecked {
                ++i;
            }
        }
    }

    /**
     * @notice Permanently revokes a credential on-chain. Future claim verifications immediately return false.
     * @param credentialId The 32-byte credential identifier to revoke.
     */
    function revokeCredential(bytes32 credentialId) external onlySafe {
        CredentialRecord storage rec = credentials[credentialId];
        if (rec.issuedAt == 0 || rec.revoked) revert NotFoundOrRevoked();

        rec.revoked = true;
        emit CredentialRevoked(credentialId, uint64(block.timestamp));
    }

    /**
     * @notice Updates a credential's Merkle root (e.g., grade correction / addendum) and increments version.
     * @param credentialId The 32-byte credential identifier to update.
     * @param newRoot The new 32-byte salted Merkle root.
     */
    function updateCredentialRoot(bytes32 credentialId, bytes32 newRoot) external onlySafe {
        if (newRoot == bytes32(0)) revert InvalidInput();

        CredentialRecord storage rec = credentials[credentialId];
        if (rec.issuedAt == 0 || rec.revoked) revert NotFoundOrRevoked();

        bytes32 oldRoot = rec.merkleRoot;
        rec.merkleRoot = newRoot;
        rec.version += 1;

        emit CredentialUpdated(credentialId, oldRoot, newRoot, rec.version, uint64(block.timestamp));
    }

    /**
     * @notice Verifies a selectively disclosed claim leaf against the credential's active on-chain Merkle root.
     * @dev Leaf must be double-hashed to match OpenZeppelin StandardMerkleTree:
     *      keccak256(bytes.concat(keccak256(abi.encode(claimKey, claimValue, salt))))
     * @param credentialId The 32-byte credential identifier.
     * @param leaf The double-hashed 32-byte leaf hash.
     * @param proof Lexicographically sorted Merkle sibling proof path.
     * @return True if the credential exists, is not revoked, and the Merkle proof is valid.
     */
    function verifyClaim(
        bytes32 credentialId,
        bytes32 leaf,
        bytes32[] calldata proof
    ) external view returns (bool) {
        CredentialRecord memory rec = credentials[credentialId];
        if (rec.issuedAt == 0 || rec.revoked) return false;
        return MerkleProof.verifyCalldata(proof, rec.merkleRoot, leaf);
    }

    /**
     * @notice Returns the full on-chain record for a credentialId.
     */
    function getCredential(bytes32 credentialId) external view returns (CredentialRecord memory) {
        return credentials[credentialId];
    }
}

