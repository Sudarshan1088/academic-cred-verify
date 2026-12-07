from __future__ import annotations

import csv
import hashlib
import io
import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_dev_signer_key, require_roles
from app.config import get_settings
from app.core.crypto import encrypt_aes_gcm, generate_salt, parse_aes_key
from app.core.merkle import SaltedMerkleTree, compute_credential_id, to_hex
from app.core.web3_client import (
    compute_safe_tx_digest,
    derive_deterministic_sca,
    encode_batch_issue_calldata,
    encode_revoke_calldata,
    execute_safe_transaction_onchain,
    get_safe_nonce,
    sign_digest_with_key,
    verify_eip191_signature,
)
from app.database import get_db
from app.models.entities import (
    Credential,
    CredentialClaim,
    GovernanceProposal,
    Institution,
    User,
)
from app.schemas.dtos import (
    ProposalOut,
    RevokeCredentialRequest,
    SignProposalRequest,
    StageCredentialsRequest,
    StageCredentialsResponse,
    StagedCredentialSummary,
    StudentCredentialInput,
)

router = APIRouter(prefix="/admin", tags=["Admin Issuance & 3-of-5 Safe Governance"])


def _to_proposal_out(prop: GovernanceProposal) -> ProposalOut:
    return ProposalOut(
        id=prop.id,
        safe_tx_hash=prop.safe_tx_hash,
        action_type=prop.action_type,
        target_cred_ids=list(prop.target_cred_ids or []),
        signatures_count=prop.signatures_count,
        required_threshold=prop.required_threshold,
        status=prop.status,
        approvals_json=list(prop.approvals_json or []),
        executed_tx_hash=prop.executed_tx_hash,
        created_at=prop.created_at,
        executed_at=prop.executed_at,
    )


async def _stage_batch_internal(
    req: StageCredentialsRequest,
    admin_user: User,
    db: AsyncSession,
) -> StageCredentialsResponse:
    settings = get_settings()
    aes_key = parse_aes_key(settings.AES_MASTER_KEY)

    inst_res = await db.execute(select(Institution).where(Institution.id == admin_user.institution_id))
    inst = inst_res.scalar_one()

    staged_summaries: List[StagedCredentialSummary] = []
    cred_ids_hex: List[str] = []
    merkle_roots_hex: List[str] = []
    target_db_ids: List[uuid.UUID] = []

    for item in req.students:
        email = item.email.strip().lower()
        stu_res = await db.execute(select(User).where(User.email == email))
        student = stu_res.scalar_one_or_none()
        if student is None:
            sub = hashlib.sha256(email.encode()).hexdigest()[:24]
            student = User(
                institution_id=inst.id,
                email=email,
                oauth_sub=sub,
                role="STUDENT",
                smart_account_addr=derive_deterministic_sca(email, sub),
                prn_number=item.prn.strip(),
                display_name=item.full_name.strip(),
            )
            db.add(student)
            await db.flush()

        version_salt = generate_salt(32)
        cred_hash_bytes = compute_credential_id(inst.did, item.prn.strip(), req.cohort_year, version_salt)
        cred_hash_hex = to_hex(cred_hash_bytes)

        claims_map = {
            "full_name": item.full_name.strip(),
            "prn": item.prn.strip(),
            "degree": item.degree.strip(),
            "honors": item.honors.strip(),
            "cgpa": str(item.cgpa).strip(),
            "graduation_year": str(item.graduation_year),
            "institution": item.institution.strip(),
        }

        entries = [(k, v, generate_salt(32)) for k, v in claims_map.items()]
        tree = SaltedMerkleTree(entries)

        cred = Credential(
            credential_hash_id=cred_hash_hex,
            institution_id=inst.id,
            student_id=student.id,
            cohort_year=req.cohort_year,
            program_name=req.program_name,
            merkle_root=tree.root_hex,
            version=1,
            status="PENDING_MULTISIG",
        )
        db.add(cred)
        await db.flush()

        for leaf in tree.leaves:
            aad = f"{cred_hash_hex}:{leaf.claim_key}".encode("utf-8")
            db.add(
                CredentialClaim(
                    credential_id=cred.id,
                    claim_key=leaf.claim_key,
                    claim_value_enc=encrypt_aes_gcm(leaf.claim_value.encode("utf-8"), aes_key, aad),
                    salt_enc=encrypt_aes_gcm(leaf.salt, aes_key, aad),
                    leaf_hash=to_hex(leaf.leaf_hash),
                    leaf_index=leaf.leaf_index,
                )
            )

        cred_ids_hex.append(cred_hash_hex)
        merkle_roots_hex.append(tree.root_hex)
        target_db_ids.append(cred.id)
        staged_summaries.append(
            StagedCredentialSummary(
                credential_db_id=cred.id,
                credential_hash_id=cred_hash_hex,
                student_email=email,
                prn=item.prn.strip(),
                merkle_root=tree.root_hex,
                claim_count=len(tree.leaves),
                status=cred.status,
            )
        )

    calldata_hex = encode_batch_issue_calldata(cred_ids_hex, merkle_roots_hex)
    safe_addr = settings.SAFE_MULTISIG_ADDRESS or inst.safe_address
    reg_addr = settings.CREDENTIAL_REGISTRY_ADDRESS or inst.registry_contract
    nonce = get_safe_nonce(safe_addr)
    safe_tx_hash = compute_safe_tx_digest(
        safe_address=safe_addr,
        to_address=reg_addr,
        calldata_hex=calldata_hex,
        nonce=nonce,
        chain_id=settings.CHAIN_ID,
    )

    proposal = GovernanceProposal(
        institution_id=inst.id,
        safe_tx_hash=safe_tx_hash,
        action_type="BATCH_ISSUE",
        target_cred_ids=target_db_ids,
        proposer_id=admin_user.id,
        signatures_count=0,
        required_threshold=3,
        status="PENDING",
        calldata_hex=calldata_hex,
        approvals_json=[],
    )
    db.add(proposal)
    await db.commit()
    await db.refresh(proposal)

    return StageCredentialsResponse(
        proposal=_to_proposal_out(proposal),
        staged_credentials=staged_summaries,
    )


@router.post("/credentials/stage", response_model=StageCredentialsResponse)
async def stage_credentials(
    req: StageCredentialsRequest,
    admin_user: User = Depends(require_roles("ADMIN_SIGNER")),
    db: AsyncSession = Depends(get_db),
) -> StageCredentialsResponse:
    return await _stage_batch_internal(req, admin_user, db)


@router.post("/credentials/stage-csv", response_model=StageCredentialsResponse)
async def stage_credentials_csv(
    file: UploadFile = File(...),
    cohort_year: int = Form(2026),
    program_name: str = Form("B.E. Computer Engineering"),
    admin_user: User = Depends(require_roles("ADMIN_SIGNER")),
    db: AsyncSession = Depends(get_db),
) -> StageCredentialsResponse:
    raw = await file.read()
    text = raw.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    students: List[StudentCredentialInput] = []
    for row in reader:
        students.append(
            StudentCredentialInput(
                email=row["email"],
                prn=row["prn"],
                full_name=row["full_name"],
                degree=row.get("degree", program_name),
                honors=row.get("honors", "First Class with Distinction"),
                cgpa=row["cgpa"],
                graduation_year=int(row.get("graduation_year", cohort_year)),
                institution=row.get("institution", "SKN Sinhgad Institute of Technology and Science"),
            )
        )
    if not students:
        raise HTTPException(status_code=400, detail="CSV contained zero student rows")
    req = StageCredentialsRequest(cohort_year=cohort_year, program_name=program_name, students=students)
    return await _stage_batch_internal(req, admin_user, db)


@router.get("/proposals", response_model=List[ProposalOut])
async def list_proposals(
    _: User = Depends(require_roles("ADMIN_SIGNER")),
    db: AsyncSession = Depends(get_db),
) -> List[ProposalOut]:
    res = await db.execute(select(GovernanceProposal).order_by(GovernanceProposal.created_at.desc()))
    return [_to_proposal_out(p) for p in res.scalars().all()]


@router.get("/credentials")
async def list_admin_credentials(
    admin_user: User = Depends(require_roles("ADMIN_SIGNER")),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Credential, User)
        .join(User, Credential.student_id == User.id)
        .where(Credential.institution_id == admin_user.institution_id)
        .order_by(Credential.created_at.desc())
    )
    rows = res.all()
    return [
        {
            "id": str(c.id),
            "credential_hash_id": c.credential_hash_id,
            "student_email": u.email,
            "student_name": u.display_name,
            "prn": u.prn_number,
            "program_name": c.program_name,
            "cohort_year": c.cohort_year,
            "merkle_root": c.merkle_root,
            "version": c.version,
            "status": c.status,
            "anchor_tx_hash": c.anchor_tx_hash,
            "revocation_tx_hash": c.revocation_tx_hash,
            "issued_at": c.issued_at,
            "revoked_at": c.revoked_at,
        }
        for c, u in rows
    ]


@router.post("/proposals/{proposal_id}/sign", response_model=ProposalOut)
async def sign_proposal(
    proposal_id: uuid.UUID,
    req: SignProposalRequest,
    admin_user: User = Depends(require_roles("ADMIN_SIGNER")),
    db: AsyncSession = Depends(get_db),
) -> ProposalOut:
    settings = get_settings()
    prop_res = await db.execute(select(GovernanceProposal).where(GovernanceProposal.id == proposal_id))
    prop = prop_res.scalar_one_or_none()
    if prop is None:
        raise HTTPException(status_code=404, detail="Proposal not found")
    if prop.status != "PENDING":
        raise HTTPException(status_code=400, detail=f"Proposal already {prop.status}")

    signer = admin_user
    if req.signer_email and settings.DEV_AUTH_BYPASS:
        s_res = await db.execute(
            select(User).where(User.email == req.signer_email.strip().lower(), User.role == "ADMIN_SIGNER")
        )
        found = s_res.scalar_one_or_none()
        if found is None:
            raise HTTPException(status_code=404, detail="Specified dev admin signer not found")
        signer = found

    approvals = list(prop.approvals_json or [])
    if any(a.get("signer_email") == signer.email for a in approvals):
        raise HTTPException(status_code=409, detail="This admin signer has already approved this proposal")

    signer_addr = signer.signer_eoa_addr or "0x0000000000000000000000000000000000000000"
    signature = req.signature

    if signature:
        if not verify_eip191_signature(prop.safe_tx_hash, signature, signer_addr):
            raise HTTPException(status_code=400, detail="Invalid EIP-191 signer signature")
    elif settings.DEV_AUTH_BYPASS:
        dev_key = get_dev_signer_key(signer.email)
        if dev_key:
            signature = sign_digest_with_key(prop.safe_tx_hash, dev_key)
        else:
            signature = "0x" + hashlib.sha256(f"{prop.safe_tx_hash}:{signer.email}".encode()).hexdigest()
    else:
        raise HTTPException(status_code=400, detail="Cryptographic EIP-191 signature required")

    approvals.append(
        {
            "signer_id": str(signer.id),
            "signer_email": signer.email,
            "signer_title": signer.signer_title or "Admin Signer",
            "signer_address": signer_addr,
            "signature": signature,
            "signed_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    prop.approvals_json = approvals
    prop.signatures_count = len(approvals)

    if prop.signatures_count >= prop.required_threshold:
        inst_res = await db.execute(select(Institution).where(Institution.id == prop.institution_id))
        inst = inst_res.scalar_one()
        safe_addr = settings.SAFE_MULTISIG_ADDRESS or inst.safe_address
        reg_addr = settings.CREDENTIAL_REGISTRY_ADDRESS or inst.registry_contract

        onchain_tx = None
        if prop.calldata_hex:
            onchain_tx = execute_safe_transaction_onchain(
                safe_address=safe_addr,
                registry_address=reg_addr,
                calldata_hex=prop.calldata_hex,
                approvals=approvals,
            )

        now = datetime.now(timezone.utc)
        tx_hash = onchain_tx or ("0x" + hashlib.sha256(f"executed:{prop.safe_tx_hash}".encode()).hexdigest())
        prop.status = "EXECUTED"
        prop.executed_tx_hash = tx_hash
        prop.executed_at = now

        target_ids = [uuid.UUID(str(cid)) for cid in (prop.target_cred_ids or [])]
        if target_ids:
            creds_res = await db.execute(select(Credential).where(Credential.id.in_(target_ids)))
            for cred in creds_res.scalars().all():
                if prop.action_type == "BATCH_ISSUE":
                    cred.status = "ACTIVE"
                    cred.issued_at = now
                    cred.anchor_tx_hash = tx_hash
                elif prop.action_type == "REVOKE":
                    cred.status = "REVOKED"
                    cred.revoked_at = now
                    cred.revocation_tx_hash = tx_hash
                    if prop.erase_offchain_pii:
                        await db.execute(delete(CredentialClaim).where(CredentialClaim.credential_id == cred.id))

    await db.commit()
    await db.refresh(prop)
    return _to_proposal_out(prop)


@router.post("/credentials/{cred_id}/revoke", response_model=ProposalOut)
async def revoke_credential_proposal(
    cred_id: uuid.UUID,
    req: RevokeCredentialRequest,
    admin_user: User = Depends(require_roles("ADMIN_SIGNER")),
    db: AsyncSession = Depends(get_db),
) -> ProposalOut:
    settings = get_settings()
    cred_res = await db.execute(select(Credential).where(Credential.id == cred_id))
    cred = cred_res.scalar_one_or_none()
    if cred is None:
        raise HTTPException(status_code=404, detail="Credential not found")
    if cred.status == "REVOKED":
        raise HTTPException(status_code=400, detail="Credential already revoked")

    inst_res = await db.execute(select(Institution).where(Institution.id == cred.institution_id))
    inst = inst_res.scalar_one()

    calldata_hex = encode_revoke_calldata(cred.credential_hash_id)
    safe_addr = settings.SAFE_MULTISIG_ADDRESS or inst.safe_address
    reg_addr = settings.CREDENTIAL_REGISTRY_ADDRESS or inst.registry_contract
    nonce = get_safe_nonce(safe_addr)
    safe_tx_hash = compute_safe_tx_digest(
        safe_address=safe_addr,
        to_address=reg_addr,
        calldata_hex=calldata_hex,
        nonce=nonce,
        chain_id=settings.CHAIN_ID,
    )

    proposal = GovernanceProposal(
        institution_id=inst.id,
        safe_tx_hash=safe_tx_hash,
        action_type="REVOKE",
        target_cred_ids=[cred.id],
        proposer_id=admin_user.id,
        signatures_count=0,
        required_threshold=3,
        status="PENDING",
        calldata_hex=calldata_hex,
        approvals_json=[],
        erase_offchain_pii=req.erase_offchain_pii,
    )
    db.add(proposal)
    await db.commit()
    await db.refresh(proposal)
    return _to_proposal_out(proposal)

