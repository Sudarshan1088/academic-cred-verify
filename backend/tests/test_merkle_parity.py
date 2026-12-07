from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
CONTRACTS_DIR = REPO_ROOT / "contracts"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.crypto import generate_salt
from app.core.merkle import SaltedMerkleTree, compute_credential_id, compute_leaf, to_hex
from app.core.web3_client import (
    MOCK_SAFE_ABI,
    compute_safe_tx_digest,
    encode_batch_issue_calldata,
    encode_revoke_calldata,
    verify_claim_onchain,
)


def _find_foundry_bin(name: str) -> str | None:
    exe = shutil.which(name)
    if exe:
        return exe
    candidate = Path.home() / ".foundry" / "bin" / (f"{name}.exe" if os.name == "nt" else name)
    if candidate.exists():
        return str(candidate)
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.parametrize("claim_count", [1, 2, 3, 4, 5, 7, 8])
def test_python_merkle_tree_roundtrip_and_tamper_rejection(claim_count: int):
    entries = [(f"claim_{i}", f"value_{i}", generate_salt(32)) for i in range(claim_count)]
    tree = SaltedMerkleTree(entries)

    for key, val, salt in entries:
        leaf = compute_leaf(key, val, salt)
        proof = tree.get_proof(key)
        assert SaltedMerkleTree.verify_proof(leaf, proof, tree.root)

        # Mutating value or salt must fail
        bad_leaf = compute_leaf(key, val + "!", salt)
        assert not SaltedMerkleTree.verify_proof(bad_leaf, proof, tree.root)
        bad_salt = bytes([salt[0] ^ 1]) + salt[1:]
        assert not SaltedMerkleTree.verify_proof(compute_leaf(key, val, bad_salt), proof, tree.root)


def test_python_to_solidity_onchain_merkle_parity():
    """
    Compiles & deploys MockSafeMultiSig + CredentialRegistry to a real ephemeral Anvil node,
    executes a 3-of-5 signed batchIssueCredentials tx, and verifies Python-generated salted
    Merkle proofs directly against Solidity's CredentialRegistry.verifyClaim().
    """
    anvil_bin = _find_foundry_bin("anvil")
    forge_bin = _find_foundry_bin("forge")
    if not anvil_bin or not forge_bin:
        pytest.skip("Foundry (anvil/forge) binary not installed")

    # Ensure contracts are compiled (use cached artifacts if already built)
    reg_json = CONTRACTS_DIR / "out" / "CredentialRegistry.sol" / "CredentialRegistry.json"
    safe_json = CONTRACTS_DIR / "out" / "MockSafeMultiSig.sol" / "MockSafeMultiSig.json"
    if not (reg_json.exists() and safe_json.exists()):
        build_cmd = [forge_bin, "build"]
        local_solc = Path(os.environ.get("LOCALAPPDATA", "")) / "svm" / "0.8.28" / "solc-0.8.28.exe"
        if local_solc.exists():
            build_cmd.extend(["--use", str(local_solc)])
        subprocess.run(build_cmd, cwd=str(CONTRACTS_DIR), check=True)

    port = _free_port()
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [anvil_bin, "--port", str(port), "--chain-id", "31337"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        session = requests.Session()
        session.trust_env = False
        w3 = Web3(Web3.HTTPProvider(rpc_url, session=session))
        for _ in range(40):
            if w3.is_connected():
                break
            time.sleep(0.25)
        assert w3.is_connected(), "Anvil failed to start"

        # Anvil default accounts #0..#4
        signer_keys = [
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
            "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
            "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
            "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
        ]
        signers = [Account.from_key(k) for k in signer_keys]
        deployer = signers[0]

        safe_art = json.loads(
            (CONTRACTS_DIR / "out" / "MockSafeMultiSig.sol" / "MockSafeMultiSig.json").read_text(encoding="utf-8")
        )
        reg_art = json.loads(
            (CONTRACTS_DIR / "out" / "CredentialRegistry.sol" / "CredentialRegistry.json").read_text(encoding="utf-8")
        )

        # Deploy MockSafeMultiSig (3-of-5)
        SafeFactory = w3.eth.contract(abi=safe_art["abi"], bytecode=safe_art["bytecode"]["object"])
        tx_safe = SafeFactory.constructor([s.address for s in signers], 3).build_transaction(
            {
                "from": deployer.address,
                "nonce": w3.eth.get_transaction_count(deployer.address),
                "gas": 3_000_000,
                "gasPrice": w3.eth.gas_price,
            }
        )
        h_safe = w3.eth.send_raw_transaction(deployer.sign_transaction(tx_safe).raw_transaction)
        safe_addr = w3.eth.wait_for_transaction_receipt(h_safe).contractAddress

        # Deploy CredentialRegistry bound to MockSafeMultiSig
        RegFactory = w3.eth.contract(abi=reg_art["abi"], bytecode=reg_art["bytecode"]["object"])
        tx_reg = RegFactory.constructor(safe_addr).build_transaction(
            {
                "from": deployer.address,
                "nonce": w3.eth.get_transaction_count(deployer.address),
                "gas": 3_000_000,
                "gasPrice": w3.eth.gas_price,
            }
        )
        h_reg = w3.eth.send_raw_transaction(deployer.sign_transaction(tx_reg).raw_transaction)
        reg_addr = w3.eth.wait_for_transaction_receipt(h_reg).contractAddress

        # Build a 7-claim salted Merkle tree in Python (odd count tests odd-node promotion parity!)
        claims = [
            ("full_name", "Aarav Kulkarni", generate_salt(32)),
            ("prn", "72219042K", generate_salt(32)),
            ("degree", "B.E. Computer Engineering", generate_salt(32)),
            ("honors", "First Class with Distinction", generate_salt(32)),
            ("cgpa", "9.38", generate_salt(32)),
            ("graduation_year", "2026", generate_salt(32)),
            ("institution", "SKN Sinhgad Institute of Technology and Science", generate_salt(32)),
        ]
        tree = SaltedMerkleTree(claims)
        cred_id_hex = to_hex(compute_credential_id("did:web:sknsits.edu.in", "72219042K", 2026, generate_salt(32)))

        # Sign & execute 3-of-5 batchIssueCredentials
        calldata_hex = encode_batch_issue_calldata([cred_id_hex], [tree.root_hex])
        safe_contract = w3.eth.contract(address=safe_addr, abi=MOCK_SAFE_ABI)
        digest = compute_safe_tx_digest(
            safe_address=safe_addr,
            to_address=reg_addr,
            calldata_hex=calldata_hex,
            nonce=safe_contract.functions.nonce().call(),
            chain_id=31337,
        )

        # Sort 3 signers ascending by address as required by MockSafeMultiSig
        chosen = sorted(signers[:3], key=lambda s: int(s.address, 16))
        sigs = [deployer.sign_message(encode_defunct(hexstr=digest)).signature if s == deployer else s.sign_message(encode_defunct(hexstr=digest)).signature for s in chosen]
        tx_exec = safe_contract.functions.execTransaction(
            reg_addr, 0, bytes.fromhex(calldata_hex[2:]), sigs
        ).build_transaction(
            {
                "from": deployer.address,
                "nonce": w3.eth.get_transaction_count(deployer.address),
                "gas": 1_500_000,
                "gasPrice": w3.eth.gas_price,
            }
        )
        h_exec = w3.eth.send_raw_transaction(deployer.sign_transaction(tx_exec).raw_transaction)
        assert w3.eth.wait_for_transaction_receipt(h_exec).status == 1

        # Verify ALL 7 Python proofs pass Solidity CredentialRegistry.verifyClaim()
        for key, val, salt in claims:
            leaf_hex = to_hex(compute_leaf(key, val, salt))
            proof_hex = tree.get_proof_hex(key)
            ok, blk, rec = verify_claim_onchain(
                registry_address=reg_addr,
                credential_id_hex=cred_id_hex,
                leaf_hex=leaf_hex,
                proof_hex=proof_hex,
                rpc_url=rpc_url,
            )
            assert ok is True, f"Solidity verifyClaim failed for {key}"
            assert blk >= 1
            assert rec is not None and rec["revoked"] is False

            # Tampered value must return False on-chain
            bad_leaf_hex = to_hex(compute_leaf(key, val + "_tampered", salt))
            bad_ok, _, _ = verify_claim_onchain(
                registry_address=reg_addr,
                credential_id_hex=cred_id_hex,
                leaf_hex=bad_leaf_hex,
                proof_hex=proof_hex,
                rpc_url=rpc_url,
            )
            assert bad_ok is False

        # Revoke on-chain via 3-of-5 Safe and verify proofs immediately fail
        rev_calldata = encode_revoke_calldata(cred_id_hex)
        rev_digest = compute_safe_tx_digest(
            safe_address=safe_addr,
            to_address=reg_addr,
            calldata_hex=rev_calldata,
            nonce=safe_contract.functions.nonce().call(),
            chain_id=31337,
        )
        rev_sigs = [s.sign_message(encode_defunct(hexstr=rev_digest)).signature for s in chosen]
        tx_rev = safe_contract.functions.execTransaction(
            reg_addr, 0, bytes.fromhex(rev_calldata[2:]), rev_sigs
        ).build_transaction(
            {
                "from": deployer.address,
                "nonce": w3.eth.get_transaction_count(deployer.address),
                "gas": 1_500_000,
                "gasPrice": w3.eth.gas_price,
            }
        )
        h_rev = w3.eth.send_raw_transaction(deployer.sign_transaction(tx_rev).raw_transaction)
        assert w3.eth.wait_for_transaction_receipt(h_rev).status == 1

        leaf0_hex = to_hex(compute_leaf(claims[0][0], claims[0][1], claims[0][2]))
        after_rev_ok, _, rec_after = verify_claim_onchain(
            registry_address=reg_addr,
            credential_id_hex=cred_id_hex,
            leaf_hex=leaf0_hex,
            proof_hex=tree.get_proof_hex(claims[0][0]),
            rpc_url=rpc_url,
        )
        assert after_rev_ok is False
        assert rec_after is not None and rec_after["revoked"] is True
    finally:
        proc.terminate()
        proc.wait(timeout=5)

