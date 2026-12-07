from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address
import requests
from web3 import Web3

from app.config import ROOT_DIR, get_settings

logger = logging.getLogger(__name__)

# Minimal ABI matching contracts/src/CredentialRegistry.sol
CREDENTIAL_REGISTRY_ABI: List[Dict[str, Any]] = [
    {
        "inputs": [
            {"internalType": "bytes32[]", "name": "credentialIds", "type": "bytes32[]"},
            {"internalType": "bytes32[]", "name": "merkleRoots", "type": "bytes32[]"},
        ],
        "name": "batchIssueCredentials",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "credentialId", "type": "bytes32"}],
        "name": "revokeCredential",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "credentialId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "newRoot", "type": "bytes32"},
        ],
        "name": "updateCredentialRoot",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "credentialId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "leaf", "type": "bytes32"},
            {"internalType": "bytes32[]", "name": "proof", "type": "bytes32[]"},
        ],
        "name": "verifyClaim",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "credentialId", "type": "bytes32"}],
        "name": "getCredential",
        "outputs": [
            {
                "components": [
                    {"internalType": "bytes32", "name": "merkleRoot", "type": "bytes32"},
                    {"internalType": "uint64", "name": "issuedAt", "type": "uint64"},
                    {"internalType": "uint32", "name": "version", "type": "uint32"},
                    {"internalType": "bool", "name": "revoked", "type": "bool"},
                ],
                "internalType": "struct CredentialRegistry.CredentialRecord",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
        "type": "function",
    },
]

MOCK_SAFE_ABI: List[Dict[str, Any]] = [
    {"inputs": [], "name": "nonce", "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "threshold", "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"},
    {
        "inputs": [
            {"internalType": "address", "name": "to", "type": "address"},
            {"internalType": "uint256", "name": "value", "type": "uint256"},
            {"internalType": "bytes", "name": "data", "type": "bytes"},
            {"internalType": "uint256", "name": "_nonce", "type": "uint256"},
        ],
        "name": "getTransactionHash",
        "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "address", "name": "to", "type": "address"},
            {"internalType": "uint256", "name": "value", "type": "uint256"},
            {"internalType": "bytes", "name": "data", "type": "bytes"},
            {"internalType": "bytes[]", "name": "signatures", "type": "bytes[]"},
        ],
        "name": "execTransaction",
        "outputs": [{"internalType": "bytes", "name": "result", "type": "bytes"}],
        "stateMutability": "nonpayable",
        "type": "function",
    },
]


def load_registry_abi() -> List[Dict[str, Any]]:
    abi_path = Path(__file__).resolve().parent / "CredentialRegistry.abi.json"
    if abi_path.exists():
        return json.loads(abi_path.read_text(encoding="utf-8"))
    foundry_artifact = ROOT_DIR / "contracts" / "out" / "CredentialRegistry.sol" / "CredentialRegistry.json"
    if foundry_artifact.exists():
        return json.loads(foundry_artifact.read_text(encoding="utf-8")).get("abi", CREDENTIAL_REGISTRY_ABI)
    return CREDENTIAL_REGISTRY_ABI


def _to_bytes32(hex_val: str) -> bytes:
    clean = hex_val[2:] if hex_val.startswith(("0x", "0X")) else hex_val
    raw = bytes.fromhex(clean)
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


def get_web3(rpc_url: Optional[str] = None) -> Web3:
    settings = get_settings()
    target = rpc_url or settings.RPC_URL
    request_kwargs: Dict[str, Any] = {"timeout": 10}
    if "127.0.0.1" in target or "localhost" in target:
        session = requests.Session()
        session.trust_env = False
        return Web3(Web3.HTTPProvider(target, request_kwargs=request_kwargs, session=session))
    return Web3(Web3.HTTPProvider(target, request_kwargs=request_kwargs))


def derive_deterministic_sca(email: str, sub: str, factory_address: Optional[str] = None) -> str:
    """
    Derive a counterfactual deterministic ERC-4337 Smart Contract Account address (CREATE2 style)
    from the student's institutional identity without exposing or storing a seed phrase.
    """
    settings = get_settings()
    factory = factory_address or settings.SIMPLE_ACCOUNT_FACTORY_ADDRESS
    factory_bytes = bytes.fromhex(factory.lower().replace("0x", "").rjust(40, "0"))
    salt = keccak(encode(["string", "string"], [email.lower().strip(), sub.strip()]))
    init_code_hash = keccak(b"ERC4337_SKNSITS_SCA_V1" + factory_bytes)
    raw = keccak(b"\xff" + factory_bytes + salt + init_code_hash)[-20:]
    return to_checksum_address("0x" + raw.hex())


def encode_batch_issue_calldata(credential_ids: List[str], merkle_roots: List[str]) -> str:
    w3 = Web3()
    contract = w3.eth.contract(abi=load_registry_abi())
    return contract.encode_abi(
        "batchIssueCredentials",
        args=[[_to_bytes32(c) for c in credential_ids], [_to_bytes32(r) for r in merkle_roots]],
    )


def encode_revoke_calldata(credential_id: str) -> str:
    w3 = Web3()
    contract = w3.eth.contract(abi=load_registry_abi())
    return contract.encode_abi("revokeCredential", args=[_to_bytes32(credential_id)])


def encode_update_root_calldata(credential_id: str, new_root: str) -> str:
    w3 = Web3()
    contract = w3.eth.contract(abi=load_registry_abi())
    return contract.encode_abi("updateCredentialRoot", args=[_to_bytes32(credential_id), _to_bytes32(new_root)])


def compute_safe_tx_digest(
    *,
    safe_address: str,
    to_address: str,
    calldata_hex: str,
    nonce: int,
    chain_id: int,
) -> str:
    data_bytes = bytes.fromhex(calldata_hex[2:] if calldata_hex.startswith("0x") else calldata_hex)
    digest = keccak(
        encode(
            ["address", "uint256", "address", "uint256", "bytes32", "uint256"],
            [
                to_checksum_address(safe_address),
                chain_id,
                to_checksum_address(to_address),
                0,
                keccak(data_bytes),
                nonce,
            ],
        )
    )
    return "0x" + digest.hex()


def get_safe_nonce(safe_address: str, rpc_url: Optional[str] = None) -> int:
    try:
        w3 = get_web3(rpc_url)
        if w3.is_connected() and safe_address and w3.eth.get_code(to_checksum_address(safe_address)):
            safe = w3.eth.contract(address=to_checksum_address(safe_address), abi=MOCK_SAFE_ABI)
            return int(safe.functions.nonce().call())
    except Exception as exc:
        logger.debug("Safe nonce fallback to 0: %s", exc)
    return 0


def sign_digest_with_key(digest_hex: str, private_key: str) -> str:
    msg = encode_defunct(hexstr=digest_hex)
    signed = Account.sign_message(msg, private_key=private_key)
    return "0x" + signed.signature.hex()


def verify_eip191_signature(digest_hex: str, signature_hex: str, expected_signer: str) -> bool:
    try:
        msg = encode_defunct(hexstr=digest_hex)
        recovered = Account.recover_message(msg, signature=signature_hex)
        return recovered.lower() == expected_signer.lower()
    except Exception:
        return False


def execute_safe_transaction_onchain(
    *,
    safe_address: str,
    registry_address: str,
    calldata_hex: str,
    approvals: List[Dict[str, str]],
    rpc_url: Optional[str] = None,
) -> Optional[str]:
    """
    Executes an approved 3-of-5 proposal on MockSafeMultiSig (LOCAL_DEV / Anvil)
    or returns None if no live RPC/deployed Safe is configured.
    """
    settings = get_settings()
    w3 = get_web3(rpc_url)
    if not safe_address or not registry_address or not w3.is_connected():
        return None

    safe_cs = to_checksum_address(safe_address)
    reg_cs = to_checksum_address(registry_address)
    if not w3.eth.get_code(safe_cs) or not w3.eth.get_code(reg_cs):
        return None

    sorted_approvals = sorted(
        [a for a in approvals if a.get("signature") and a.get("signer_address")],
        key=lambda a: int(a["signer_address"], 16),
    )
    if len(sorted_approvals) < 3:
        raise ValueError("At least 3 distinct signer signatures are required")

    sigs_bytes = [
        bytes.fromhex(a["signature"][2:] if a["signature"].startswith("0x") else a["signature"])
        for a in sorted_approvals[:3]
    ]
    data_bytes = bytes.fromhex(calldata_hex[2:] if calldata_hex.startswith("0x") else calldata_hex)

    safe_contract = w3.eth.contract(address=safe_cs, abi=MOCK_SAFE_ABI)
    relayer = Account.from_key(settings.PRIVATE_KEY)

    tx = safe_contract.functions.execTransaction(reg_cs, 0, data_bytes, sigs_bytes).build_transaction(
        {
            "from": relayer.address,
            "nonce": w3.eth.get_transaction_count(relayer.address),
            "gas": 1_500_000,
            "gasPrice": w3.eth.gas_price,
            "chainId": w3.eth.chain_id,
        }
    )
    signed_tx = relayer.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed_tx.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    if receipt.status != 1:
        raise RuntimeError(f"On-chain Safe execution failed in tx {tx_hash.hex()}")
    return "0x" + tx_hash.hex()


def verify_claim_onchain(
    *,
    registry_address: str,
    credential_id_hex: str,
    leaf_hex: str,
    proof_hex: List[str],
    rpc_url: Optional[str] = None,
) -> Tuple[Optional[bool], int, Optional[Dict[str, Any]]]:
    """
    Calls CredentialRegistry.verifyClaim() via read-only eth_call.
    Returns (is_valid_or_none_if_offline, block_number, onchain_record_dict).
    """
    w3 = get_web3(rpc_url)
    if not registry_address or not w3.is_connected():
        return None, 0, None

    reg_cs = to_checksum_address(registry_address)
    if not w3.eth.get_code(reg_cs):
        return None, 0, None

    contract = w3.eth.contract(address=reg_cs, abi=load_registry_abi())
    cred_b32 = _to_bytes32(credential_id_hex)
    leaf_b32 = _to_bytes32(leaf_hex)
    proof_b32 = [_to_bytes32(p) for p in proof_hex]

    block_num = int(w3.eth.block_number)
    is_valid = bool(contract.functions.verifyClaim(cred_b32, leaf_b32, proof_b32).call())
    rec = contract.functions.getCredential(cred_b32).call()
    rec_dict = {
        "merkleRoot": "0x" + rec[0].hex(),
        "issuedAt": int(rec[1]),
        "version": int(rec[2]),
        "revoked": bool(rec[3]),
    }
    return is_valid, block_num, rec_dict

