from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import require_roles
from app.config import get_settings
from app.core.crypto import decrypt_aes_gcm, parse_aes_key
from app.core.merkle import SaltedMerkleTree, to_hex
from app.core.paymaster_guard import PaymasterPolicyError, paymaster_guard
from app.core.vc_builder import build_w3c_vc_v2
from app.database import get_db
from app.models.entities import (
    Credential,
    CredentialClaim,
    DisclosureSession,
    Institution,
    User,
)
from app.schemas.dtos import (
    ClaimPreview,
    CreateDisclosureRequest,
    CreateDisclosureResponse,
    StudentCredentialOut,
)

router = APIRouter(prefix="/student", tags=["Student Gasless AA & Selective Disclosure"])


@router.get("/credentials", response_model=List[StudentCredentialOut])
async def get_student_credentials(
    student: User = Depends(require_roles("STUDENT")),
    db: AsyncSession = Depends(get_db),
) -> List[StudentCredentialOut]:
    settings = get_settings()
    aes_key = parse_aes_key(settings.AES_MASTER_KEY)

    res = await db.execute(
        select(Credential).where(Credential.student_id == student.id).order_by(Credential.created_at.desc())
    )
    creds = res.scalars().all()
    output: List[StudentCredentialOut] = []

    for cred in creds:
        claims_res = await db.execute(
            select(CredentialClaim)
            .where(CredentialClaim.credential_id == cred.id)
            .order_by(CredentialClaim.leaf_index)
        )
        claim_rows = claims_res.scalars().all()
        previews: List[ClaimPreview] = []
        for row in claim_rows:
            aad = f"{cred.credential_hash_id}:{row.claim_key}".encode("utf-8")
            plain_val = decrypt_aes_gcm(row.claim_value_enc, aes_key, aad).decode("utf-8")
            previews.append(
                ClaimPreview(
                    claim_key=row.claim_key,
                    claim_value=plain_val,
                    leaf_hash=row.leaf_hash,
                    leaf_index=row.leaf_index,
                )
            )
        output.append(
            StudentCredentialOut(
                id=cred.id,
                credential_hash_id=cred.credential_hash_id,
                cohort_year=cred.cohort_year,
                program_name=cred.program_name,
                merkle_root=cred.merkle_root,
                version=cred.version,
                status=cred.status,
                anchor_tx_hash=cred.anchor_tx_hash,
                issued_at=cred.issued_at,
                claims=previews,
            )
        )
    return output


@router.post("/disclosures", response_model=CreateDisclosureResponse)
async def create_selective_disclosure(
    req: CreateDisclosureRequest,
    student: User = Depends(require_roles("STUDENT")),
    db: AsyncSession = Depends(get_db),
) -> CreateDisclosureResponse:
    settings = get_settings()
    aes_key = parse_aes_key(settings.AES_MASTER_KEY)

    # Paymaster policy guard (rate limit sponsored session generation per student SCA)
    try:
        await paymaster_guard.check_rate_limit(student.smart_account_addr or str(student.id))
    except PaymasterPolicyError as exc:
        raise HTTPException(status_code=429, detail=str(exc))

    cred_res = await db.execute(
        select(Credential).where(Credential.id == req.credential_id, Credential.student_id == student.id)
    )
    cred = cred_res.scalar_one_or_none()
    if cred is None:
        raise HTTPException(status_code=404, detail="Credential not found")
    if cred.status != "ACTIVE":
        raise HTTPException(status_code=400, detail=f"Cannot share credential with status {cred.status}")

    claims_res = await db.execute(
        select(CredentialClaim)
        .where(CredentialClaim.credential_id == cred.id)
        .order_by(CredentialClaim.leaf_index)
    )
    claim_rows = claims_res.scalars().all()
    if not claim_rows:
        raise HTTPException(status_code=400, detail="No off-chain claims available (possibly erased under GDPR)")

    entries = []
    decrypted_map: Dict[str, Dict[str, Any]] = {}
    for row in claim_rows:
        aad = f"{cred.credential_hash_id}:{row.claim_key}".encode("utf-8")
        val = decrypt_aes_gcm(row.claim_value_enc, aes_key, aad).decode("utf-8")
        salt = decrypt_aes_gcm(row.salt_enc, aes_key, aad)
        entries.append((row.claim_key, val, salt))
        decrypted_map[row.claim_key] = {
            "claim_key": row.claim_key,
            "claim_value": val,
            "salt_hex": to_hex(salt),
            "leaf_hash": row.leaf_hash,
        }

    missing = [k for k in req.disclosed_keys if k not in decrypted_map]
    if missing:
        raise HTTPException(status_code=400, detail=f"Unknown claim keys: {missing}")

    tree = SaltedMerkleTree(entries)
    disclosed_items: List[Dict[str, Any]] = []
    for k in req.disclosed_keys:
        item = dict(decrypted_map[k])
        item["proof"] = tree.get_proof_hex(k)
        disclosed_items.append(item)

    # Explicitly clear full decrypted claim dictionary from RAM
    decrypted_map.clear()
    entries.clear()

    inst_res = await db.execute(select(Institution).where(Institution.id == cred.institution_id))
    inst = inst_res.scalar_one()

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=req.ttl_hours)

    vc_payload = build_w3c_vc_v2(
        credential_hash_id=cred.credential_hash_id,
        merkle_root=cred.merkle_root,
        issuer_did=inst.did,
        issuer_name=inst.name,
        subject_sca=student.smart_account_addr or "",
        chain_id=inst.chain_id,
        registry_contract=settings.CREDENTIAL_REGISTRY_ADDRESS or inst.registry_contract,
        issued_at=cred.issued_at or now,
        expires_at=expires_at,
        disclosed_claims=disclosed_items,
    )

    share_token = secrets.token_urlsafe(24)
    session = DisclosureSession(
        credential_id=cred.id,
        share_token=share_token,
        disclosed_keys=list(req.disclosed_keys),
        proof_payload_json=vc_payload,
        expires_at=expires_at,
    )
    db.add(session)
    await db.commit()
    await db.refresh(session)

    verify_url = f"{settings.PUBLIC_APP_URL}/verify?token={share_token}"
    return CreateDisclosureResponse(
        session_id=session.id,
        share_token=share_token,
        verify_url=verify_url,
        expires_at=expires_at,
        disclosed_keys=list(req.disclosed_keys),
        vc_payload=vc_payload,
    )

