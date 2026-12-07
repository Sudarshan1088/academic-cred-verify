// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {CredentialRegistry} from "../src/CredentialRegistry.sol";
import {MockSafeMultiSig} from "../src/mocks/MockSafeMultiSig.sol";

contract CredentialRegistryTest is Test {
    using MessageHashUtils for bytes32;

    CredentialRegistry public registry;
    MockSafeMultiSig public safe;

    uint256[5] internal signerKeys;
    address[] internal signers;
    address internal attacker = makeAddr("attacker");

    function setUp() public {
        // 5 deterministic institutional signers (sorted by address for execTransaction tests)
        signerKeys[0] = 0x101;
        signerKeys[1] = 0x102;
        signerKeys[2] = 0x103;
        signerKeys[3] = 0x104;
        signerKeys[4] = 0x105;

        address[] memory rawSigners = new address[](5);
        for (uint256 i = 0; i < 5; ++i) {
            rawSigners[i] = vm.addr(signerKeys[i]);
        }

        // Bubble-sort both keys and addresses ascending by address
        for (uint256 i = 0; i < 5; ++i) {
            for (uint256 j = i + 1; j < 5; ++j) {
                if (rawSigners[j] < rawSigners[i]) {
                    (rawSigners[i], rawSigners[j]) = (rawSigners[j], rawSigners[i]);
                    (signerKeys[i], signerKeys[j]) = (signerKeys[j], signerKeys[i]);
                }
            }
        }

        signers = rawSigners;
        safe = new MockSafeMultiSig(signers, 3);
        registry = new CredentialRegistry(address(safe));
    }

    // --- Helper: OpenZeppelin StandardMerkleTree compatible double-hashed salted leaf ---
    function _computeLeaf(
        string memory claimKey,
        string memory claimValue,
        bytes32 salt
    ) internal pure returns (bytes32) {
        bytes32 inner = keccak256(abi.encode(claimKey, claimValue, salt));
        return keccak256(bytes.concat(inner));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b
            ? keccak256(bytes.concat(a, b))
            : keccak256(bytes.concat(b, a));
    }

    /// @dev Builds a balanced 4-leaf Merkle tree and returns (root, proofForLeaf0)
    function _build4LeafTree(
        bytes32 l0,
        bytes32 l1,
        bytes32 l2,
        bytes32 l3
    ) internal pure returns (bytes32 root, bytes32[] memory proof0) {
        bytes32 n01 = _hashPair(l0, l1);
        bytes32 n23 = _hashPair(l2, l3);
        root = _hashPair(n01, n23);

        proof0 = new bytes32[](2);
        proof0[0] = l1;
        proof0[1] = n23;
    }

    function _issueSingleAsSafe(bytes32 credId, bytes32 root) internal {
        bytes32[] memory ids = new bytes32[](1);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = credId;
        roots[0] = root;

        vm.prank(address(safe));
        registry.batchIssueCredentials(ids, roots);
    }

    // =========================================================================
    // 1. Access Control & Input Validation Tests
    // =========================================================================

    function test_RevertWhenZeroSafeAddress() public {
        vm.expectRevert(CredentialRegistry.ZeroAddress.selector);
        new CredentialRegistry(address(0));
    }

    function test_AccessControl_NonSafeReverts() public {
        bytes32[] memory ids = new bytes32[](1);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = keccak256("cred-1");
        roots[0] = keccak256("root-1");

        vm.startPrank(attacker);

        vm.expectRevert(CredentialRegistry.UnauthorizedCaller.selector);
        registry.batchIssueCredentials(ids, roots);

        vm.expectRevert(CredentialRegistry.UnauthorizedCaller.selector);
        registry.revokeCredential(ids[0]);

        vm.expectRevert(CredentialRegistry.UnauthorizedCaller.selector);
        registry.updateCredentialRoot(ids[0], keccak256("new-root"));

        vm.stopPrank();
    }

    function test_AccessControl_IndividualOwnerCannotBypassSafe() public {
        bytes32[] memory ids = new bytes32[](1);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = keccak256("cred-owner");
        roots[0] = keccak256("root-owner");

        vm.prank(signers[0]);
        vm.expectRevert(CredentialRegistry.UnauthorizedCaller.selector);
        registry.batchIssueCredentials(ids, roots);
    }

    function test_BatchIssueValidationErrors() public {
        bytes32[] memory ids = new bytes32[](2);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = keccak256("a");
        ids[1] = keccak256("b");
        roots[0] = keccak256("r");

        vm.prank(address(safe));
        vm.expectRevert(CredentialRegistry.LengthMismatch.selector);
        registry.batchIssueCredentials(ids, roots);

        bytes32[] memory empty = new bytes32[](0);
        vm.prank(address(safe));
        vm.expectRevert(CredentialRegistry.InvalidInput.selector);
        registry.batchIssueCredentials(empty, empty);
    }

    function test_DuplicateCredentialReverts() public {
        bytes32 credId = keccak256("dup-cred");
        bytes32 root = keccak256("dup-root");
        _issueSingleAsSafe(credId, root);

        bytes32[] memory ids = new bytes32[](1);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = credId;
        roots[0] = root;

        vm.prank(address(safe));
        vm.expectRevert(CredentialRegistry.AlreadyExists.selector);
        registry.batchIssueCredentials(ids, roots);
    }

    // =========================================================================
    // 2. Fuzz Tests: Salted Proof Verification & 1-Bit Mutation Rejection
    // =========================================================================

    function testFuzz_VerifyClaim(
        string memory key0,
        string memory val0,
        bytes32 salt0,
        bytes32 salt1,
        bytes32 salt2,
        bytes32 salt3,
        bytes32 credId
    ) public {
        vm.assume(credId != bytes32(0));
        vm.assume(bytes(key0).length > 0 && bytes(val0).length > 0);

        bytes32 l0 = _computeLeaf(key0, val0, salt0);
        bytes32 l1 = _computeLeaf("prn", "PRN2026001", salt1);
        bytes32 l2 = _computeLeaf("cgpa", "9.42", salt2);
        bytes32 l3 = _computeLeaf("graduation_year", "2026", salt3);

        (bytes32 root, bytes32[] memory proof0) = _build4LeafTree(l0, l1, l2, l3);
        vm.assume(root != bytes32(0));

        _issueSingleAsSafe(credId, root);

        // Valid proof must pass
        assertTrue(registry.verifyClaim(credId, l0, proof0), "Valid proof failed");

        // 1-bit mutation in salt must fail
        {
            bytes32 leafMutatedSalt = _computeLeaf(key0, val0, salt0 ^ bytes32(uint256(1)));
            assertFalse(registry.verifyClaim(credId, leafMutatedSalt, proof0), "Mutated salt passed");
        }

        // 1-bit mutation in claimKey must fail
        {
            bytes memory keyBytes = bytes(key0);
            keyBytes[0] = bytes1(uint8(keyBytes[0]) ^ 0x01);
            bytes32 leafMutatedKey = _computeLeaf(string(keyBytes), val0, salt0);
            assertFalse(registry.verifyClaim(credId, leafMutatedKey, proof0), "Mutated key passed");
        }

        // 1-bit mutation in claimValue must fail
        {
            bytes memory valBytes = bytes(val0);
            valBytes[0] = bytes1(uint8(valBytes[0]) ^ 0x01);
            bytes32 leafMutatedVal = _computeLeaf(key0, string(valBytes), salt0);
            assertFalse(registry.verifyClaim(credId, leafMutatedVal, proof0), "Mutated value passed");
        }

        // 1-bit mutation in proof sibling hash must fail
        {
            bytes32[] memory mutatedProof = new bytes32[](proof0.length);
            mutatedProof[0] = proof0[0] ^ bytes32(uint256(1));
            mutatedProof[1] = proof0[1];
            assertFalse(registry.verifyClaim(credId, l0, mutatedProof), "Mutated sibling proof passed");
        }
    }

    // =========================================================================
    // 3. Revocation & Root Update Lifecycle Tests
    // =========================================================================

    function test_RevocationInvalidatesProofImmediately() public {
        bytes32 credId = keccak256("sknsits-student-001");
        bytes32 l0 = _computeLeaf("full_name", "Aarav Kulkarni", bytes32(uint256(11)));
        bytes32 l1 = _computeLeaf("degree", "B.E. Computer Engineering", bytes32(uint256(22)));
        bytes32 l2 = _computeLeaf("cgpa", "9.15", bytes32(uint256(33)));
        bytes32 l3 = _computeLeaf("graduation_year", "2026", bytes32(uint256(44)));

        (bytes32 root, bytes32[] memory proof0) = _build4LeafTree(l0, l1, l2, l3);
        _issueSingleAsSafe(credId, root);

        assertTrue(registry.verifyClaim(credId, l0, proof0));

        vm.prank(address(safe));
        registry.revokeCredential(credId);

        assertFalse(registry.verifyClaim(credId, l0, proof0), "Revoked credential must fail");
        assertTrue(registry.getCredential(credId).revoked);

        // Double revocation reverts
        vm.prank(address(safe));
        vm.expectRevert(CredentialRegistry.NotFoundOrRevoked.selector);
        registry.revokeCredential(credId);
    }

    function test_UpdateCredentialRootIncrementsVersionAndInvalidatesOldProof() public {
        bytes32 credId = keccak256("sknsits-student-002");
        bytes32 l0 = _computeLeaf("cgpa", "8.90", bytes32(uint256(101)));
        bytes32 l1 = _computeLeaf("degree", "B.E. IT", bytes32(uint256(102)));
        bytes32 l2 = _computeLeaf("prn", "72200011B", bytes32(uint256(103)));
        bytes32 l3 = _computeLeaf("graduation_year", "2026", bytes32(uint256(104)));

        (bytes32 oldRoot, bytes32[] memory oldProof) = _build4LeafTree(l0, l1, l2, l3);
        _issueSingleAsSafe(credId, oldRoot);
        assertTrue(registry.verifyClaim(credId, l0, oldProof));

        // Update CGPA claim with fresh salt
        bytes32 newL0 = _computeLeaf("cgpa", "9.10", bytes32(uint256(999)));
        (bytes32 newRoot, bytes32[] memory newProof) = _build4LeafTree(newL0, l1, l2, l3);

        vm.prank(address(safe));
        registry.updateCredentialRoot(credId, newRoot);

        CredentialRegistry.CredentialRecord memory rec = registry.getCredential(credId);
        assertEq(rec.version, 2);
        assertEq(rec.merkleRoot, newRoot);

        assertFalse(registry.verifyClaim(credId, l0, oldProof), "Old proof must fail after update");
        assertTrue(registry.verifyClaim(credId, newL0, newProof), "New proof must pass after update");
    }

    // =========================================================================
    // 4. 3-of-5 Multi-Sig Governance End-to-End Test
    // =========================================================================

    function test_ThreeOfFiveSafeMultiSigExecution() public {
        bytes32[] memory ids = new bytes32[](1);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = keccak256("multisig-cred-1");
        roots[0] = keccak256("multisig-root-1");

        bytes memory calldataPayload = abi.encodeCall(
            CredentialRegistry.batchIssueCredentials,
            (ids, roots)
        );

        // Stateful flow: Signer 0 submits (1/3), Signer 1 confirms (2/3) -> execute reverts
        vm.prank(signers[0]);
        uint256 txId = safe.submitTransaction(address(registry), 0, calldataPayload);

        vm.prank(signers[1]);
        safe.confirmTransaction(txId);

        vm.prank(signers[0]);
        vm.expectRevert(MockSafeMultiSig.InsufficientConfirmations.selector);
        safe.executeTransaction(txId);

        // Signer 2 confirms (3/3) -> execute succeeds
        vm.prank(signers[2]);
        safe.confirmTransaction(txId);

        vm.prank(signers[0]);
        safe.executeTransaction(txId);

        assertEq(registry.getCredential(ids[0]).merkleRoot, roots[0]);
    }

    function test_ThreeOfFiveSafeSignatureExec() public {
        bytes32[] memory ids = new bytes32[](1);
        bytes32[] memory roots = new bytes32[](1);
        ids[0] = keccak256("sig-cred-1");
        roots[0] = keccak256("sig-root-1");

        bytes memory data = abi.encodeCall(
            CredentialRegistry.batchIssueCredentials,
            (ids, roots)
        );

        bytes32 digest = safe.getTransactionHash(address(registry), 0, data, safe.nonce()).toEthSignedMessageHash();

        bytes[] memory sigs = new bytes[](3);
        for (uint256 i = 0; i < 3; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKeys[i], digest);
            sigs[i] = abi.encodePacked(r, s, v);
        }

        safe.execTransaction(address(registry), 0, data, sigs);
        assertEq(registry.getCredential(ids[0]).merkleRoot, roots[0]);
    }

    // =========================================================================
    // 5. Gas Benchmarks for batchIssueCredentials (N = 1, 10, 50, 100)
    // =========================================================================

    function _benchmarkBatch(uint256 n) internal returns (uint256 gasUsed) {
        bytes32[] memory ids = new bytes32[](n);
        bytes32[] memory roots = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) {
            ids[i] = keccak256(abi.encodePacked("bench-id", n, i));
            roots[i] = keccak256(abi.encodePacked("bench-root", n, i));
        }

        vm.prank(address(safe));
        uint256 g0 = gasleft();
        registry.batchIssueCredentials(ids, roots);
        gasUsed = g0 - gasleft();
        console2.log("batchIssueCredentials N =", n, "gasUsed =", gasUsed);
    }

    function test_GasBenchmark_N1() public {
        _benchmarkBatch(1);
    }

    function test_GasBenchmark_N10() public {
        _benchmarkBatch(10);
    }

    function test_GasBenchmark_N50() public {
        _benchmarkBatch(50);
    }

    function test_GasBenchmark_N100() public {
        _benchmarkBatch(100);
    }
}

