from __future__ import annotations

import gc
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_optional_user
from app.config import get_settings
from app.core.merkle import SaltedMerkleTree, compute_leaf, from_hex, to_hex
from app.core.web3_client import verify_claim_onchain
from app.database import get_db
from app.forensics.pipeline import run_forensics_pipeline
from app.models.entities import Credential, DisclosureSession, User, VerificationLog
from app.schemas.dtos import (
    ClaimVerificationResult,
    ForensicsResponse,
    VerifyProofRequest,
    VerifyProofResponse,
)

router = APIRouter(prefix="/verify", tags=["Public Verification & AI Forensics"])


async def _verify_vc_payload(
    vc_payload: Dict[str, Any],
    db: AsyncSession,
    verifier: Optional[User] = None,
) -> VerifyProofResponse:
    settings = get_settings()
    t0 = time.perf_counter()

    proof_block = vc_payload.get("proof") or {}
    cred_status = vc_payload.get("credentialStatus") or {}
    issuer = vc_payload.get("issuer") or {}

    credential_hash_id = proof_block.get("credentialId")
    merkle_root_hex = proof_block.get("merkleRoot")
    disclosures = proof_block.get("disclosures") or []

    if not credential_hash_id or not merkle_root_hex or not disclosures:
        raise HTTPException(status_code=400, detail="Malformed W3C VC 2.0 Merkle proof payload")

    registry_contract = (
        cred_status.get("registryContract")
        or settings.CREDENTIAL_REGISTRY_ADDRESS
        or "0x0000000000000000000000000000000000000002"
    )
    chain_id = int(cred_status.get("chainId") or settings.CHAIN_ID)

    db_res = await db.execute(select(Credential).where(Credential.credential_hash_id == credential_hash_id))
    db_cred = db_res.scalar_one_or_none()

    claim_results: List[ClaimVerificationResult] = []
    block_number = 0
    onchain_revoked = False
    all_valid = True

    try:
        root_bytes = from_hex(merkle_root_hex)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid hex merkleRoot")

    for item in disclosures:
        key = str(item.get("claimKey", ""))
        val = str(item.get("claimValue", ""))
        salt_hex = str(item.get("salt", ""))
        declared_leaf = str(item.get("leafHash", ""))
        proof_hex = list(item.get("merkleProof") or [])

        claim_ok = False
        recomputed_leaf_hex = declared_leaf
        try:
            salt_bytes = from_hex(salt_hex)
            leaf_bytes = compute_leaf(key, val, salt_bytes)
            recomputed_leaf_hex = to_hex(leaf_bytes)

            leaf_matches = recomputed_leaf_hex.lower() == declared_leaf.lower()
            local_ok = SaltedMerkleTree.verify_proof(leaf_bytes, [from_hex(p) for p in proof_hex], root_bytes)

            onchain_ok, blk, rec_dict = verify_claim_onchain(
                registry_address=registry_contract,
                credential_id_hex=credential_hash_id,
                leaf_hex=recomputed_leaf_hex,
                proof_hex=proof_hex,
            )
            if blk > block_number:
                block_number = blk
            if rec_dict and rec_dict.get("revoked"):
                onchain_revoked = True

            if onchain_ok is not None:
                claim_ok = bool(leaf_matches and local_ok and onchain_ok)
            else:
                db_active = db_cred is not None and db_cred.status == "ACTIVE" and db_cred.merkle_root.lower() == merkle_root_hex.lower()
                claim_ok = bool(leaf_matches and local_ok and db_active)
        except Exception:
            claim_ok = False

        if not claim_ok:
            all_valid = False

        claim_results.append(
            ClaimVerificationResult(
                claim_key=key,
                claim_value=val,
                leaf_hash=recomputed_leaf_hex,
                verified=claim_ok,
            )
        )

    if onchain_revoked or (db_cred is not None and db_cred.status == "REVOKED"):
        status_onchain = "REVOKED"
        all_valid = False
    elif all_valid:
        status_onchain = "ACTIVE"
    elif db_cred is not None:
        status_onchain = db_cred.status
    else:
        status_onchain = "INVALID_OR_NOT_FOUND"

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    db.add(
        VerificationLog(
            verifier_id=verifier.id if verifier else None,
            verification_mode="MERKLE_PROOF",
            credential_hash_id=credential_hash_id,
            is_authentic=all_valid,
            latency_ms=latency_ms,
        )
    )
    await db.commit()

    return VerifyProofResponse(
        verified=all_valid,
        credential_hash_id=credential_hash_id,
        merkle_root=merkle_root_hex,
        issuer_did=str(issuer.get("id", "did:web:sknsits.edu.in")),
        issuer_name=str(issuer.get("name", "SKN Sinhgad Institute of Technology and Science")),
        status_onchain=status_onchain,
        block_number=block_number,
        anchor_tx_hash=db_cred.anchor_tx_hash if db_cred else None,
        registry_contract=registry_contract,
        chain_id=chain_id,
        latency_ms=latency_ms,
        claims=claim_results,
    )


@router.get("/session/{share_token}", response_model=VerifyProofResponse)
async def verify_share_session(
    share_token: str,
    db: AsyncSession = Depends(get_db),
    verifier: Optional[User] = Depends(get_optional_user),
) -> VerifyProofResponse:
    res = await db.execute(select(DisclosureSession).where(DisclosureSession.share_token == share_token))
    session = res.scalar_one_or_none()
    if session is None:
        raise HTTPException(status_code=404, detail="Disclosure share session not found")

    exp = session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        raise HTTPException(status_code=410, detail="Disclosure share link has expired")

    session.access_count += 1
    await db.commit()

    return await _verify_vc_payload(session.proof_payload_json, db, verifier)


@router.post("/proof", response_model=VerifyProofResponse)
async def verify_proof_json(
    req: VerifyProofRequest,
    db: AsyncSession = Depends(get_db),
    verifier: Optional[User] = Depends(get_optional_user),
) -> VerifyProofResponse:
    return await _verify_vc_payload(req.vc_payload, db, verifier)


@router.post("/legacy-pdf", response_model=ForensicsResponse)
async def verify_legacy_pdf(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    verifier: Optional[User] = Depends(get_optional_user),
) -> ForensicsResponse:
    settings = get_settings()
    max_bytes = settings.FORENSICS_MAX_PDF_MB * 1024 * 1024

    if file.content_type and file.content_type not in (
        "application/pdf",
        "application/x-pdf",
        "application/octet-stream",
    ):
        raise HTTPException(status_code=400, detail="Only PDF files are accepted")

    pdf_bytes = await file.read(max_bytes + 1)
    if len(pdf_bytes) > max_bytes:
        del pdf_bytes
        raise HTTPException(status_code=413, detail=f"PDF exceeds maximum size of {settings.FORENSICS_MAX_PDF_MB} MB")
    if not pdf_bytes.lstrip().startswith(b"%PDF-"):
        del pdf_bytes
        raise HTTPException(status_code=400, detail="Invalid PDF file signature (missing %PDF- header)")

    try:
        result = run_forensics_pipeline(pdf_bytes)
    finally:
        # Stateless RAM cleanup: uploaded PDF bytes are discarded immediately after inference
        del pdf_bytes
        gc.collect()

    db.add(
        VerificationLog(
            verifier_id=verifier.id if verifier else None,
            verification_mode="AI_FORENSICS",
            doc_sha256_hash=result["doc_sha256_hash"],
            is_authentic=result["is_authentic"],
            ai_tamper_score=result["tamper_probability"],
            ela_anomalies_json={
                "verdict": result["verdict"],
                "inference_mode": result["inference_mode"],
                "metadata_flags": result["metadata_flags"],
                "bounding_boxes_count": len(result["bounding_boxes"]),
            },
            latency_ms=result["latency_ms"],
        )
    )
    await db.commit()

    return ForensicsResponse(**result)


@router.get("/logs/recent")
async def get_recent_verification_logs(db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(VerificationLog).order_by(VerificationLog.created_at.desc()).limit(25))
    logs = res.scalars().all()
    return [
        {
            "id": str(log.id),
            "verification_mode": log.verification_mode,
            "credential_hash_id": log.credential_hash_id,
            "doc_sha256_hash": log.doc_sha256_hash,
            "is_authentic": log.is_authentic,
            "ai_tamper_score": log.ai_tamper_score,
            "latency_ms": log.latency_ms,
            "created_at": log.created_at,
        }
        for log in logs
    ]

