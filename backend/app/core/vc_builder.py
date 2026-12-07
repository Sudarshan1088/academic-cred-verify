from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List


def build_w3c_vc_v2(
    *,
    credential_hash_id: str,
    merkle_root: str,
    issuer_did: str,
    issuer_name: str,
    subject_sca: str,
    chain_id: int,
    registry_contract: str,
    issued_at: datetime,
    expires_at: datetime,
    disclosed_claims: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Construct a W3C Verifiable Credentials Data Model v2.0 JSON-LD payload
    for selective disclosure of salted Merkle claims.
    Undisclosed claims and their salts are strictly absent from this payload.
    """
    credential_subject: Dict[str, Any] = {
        "id": f"did:pkh:eip155:{chain_id}:{subject_sca}" if subject_sca else f"urn:cred:{credential_hash_id}",
        "claims": {item["claim_key"]: item["claim_value"] for item in disclosed_claims},
    }

    merkle_disclosures = [
        {
            "claimKey": item["claim_key"],
            "claimValue": item["claim_value"],
            "salt": item["salt_hex"],
            "leafHash": item["leaf_hash"],
            "merkleProof": item["proof"],
        }
        for item in disclosed_claims
    ]

    return {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://w3id.org/security/suites/merkle-2024/v1",
        ],
        "id": f"urn:uuid:{credential_hash_id}",
        "type": ["VerifiableCredential", "AcademicCredential"],
        "issuer": {
            "id": issuer_did,
            "name": issuer_name,
        },
        "validFrom": issued_at.astimezone(timezone.utc).isoformat(),
        "validUntil": expires_at.astimezone(timezone.utc).isoformat(),
        "credentialSubject": credential_subject,
        "credentialStatus": {
            "id": f"eip155:{chain_id}:{registry_contract}#credentials/{credential_hash_id}",
            "type": "OnChainMerkleRegistryStatus2024",
            "chainId": chain_id,
            "registryContract": registry_contract,
        },
        "proof": {
            "type": "SaltedKeccak256MerkleProof2024",
            "created": datetime.now(timezone.utc).isoformat(),
            "proofPurpose": "assertionMethod",
            "verificationMethod": f"{issuer_did}#safe-multisig",
            "credentialId": credential_hash_id,
            "merkleRoot": merkle_root,
            "disclosures": merkle_disclosures,
        },
    }

