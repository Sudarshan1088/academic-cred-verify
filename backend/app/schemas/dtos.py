from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# --- Auth ---
class AuthLoginRequest(BaseModel):
    email: str
    oauth_token: Optional[str] = None
    dev_role: Optional[str] = None  # STUDENT | ADMIN_SIGNER | VERIFIER (used only when DEV_AUTH_BYPASS=true)
    display_name: Optional[str] = None
    prn_number: Optional[str] = None


class UserOut(BaseModel):
    id: uuid.UUID
    institution_id: uuid.UUID
    email: str
    role: str
    smart_account_addr: Optional[str] = None
    signer_eoa_addr: Optional[str] = None
    prn_number: Optional[str] = None
    display_name: Optional[str] = None
    signer_title: Optional[str] = None


class AuthLoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# --- Admin Issuance & Governance ---
class StudentCredentialInput(BaseModel):
    email: str
    prn: str
    full_name: str
    degree: str
    honors: str = "First Class with Distinction"
    cgpa: str
    graduation_year: int = Field(ge=1990, le=2100)
    institution: str = "SKN Sinhgad Institute of Technology and Science"


class StageCredentialsRequest(BaseModel):
    cohort_year: int = Field(ge=1990, le=2100)
    program_name: str = "B.E. Computer Engineering"
    students: List[StudentCredentialInput] = Field(min_length=1, max_length=200)


class StagedCredentialSummary(BaseModel):
    credential_db_id: uuid.UUID
    credential_hash_id: str
    student_email: str
    prn: str
    merkle_root: str
    claim_count: int
    status: str


class ProposalOut(BaseModel):
    id: uuid.UUID
    safe_tx_hash: str
    action_type: str
    target_cred_ids: List[uuid.UUID]
    signatures_count: int
    required_threshold: int
    status: str
    approvals_json: List[Dict[str, Any]]
    executed_tx_hash: Optional[str] = None
    created_at: datetime
    executed_at: Optional[datetime] = None


class StageCredentialsResponse(BaseModel):
    proposal: ProposalOut
    staged_credentials: List[StagedCredentialSummary]


class SignProposalRequest(BaseModel):
    signature: Optional[str] = None  # EIP-191 signature over safe_tx_hash; optional in DEV_AUTH_BYPASS mode
    signer_email: Optional[str] = None  # For dev demo signing convenience


class RevokeCredentialRequest(BaseModel):
    reason: str = "Administrative revocation"
    erase_offchain_pii: bool = True


# --- Student & Selective Disclosure ---
class ClaimPreview(BaseModel):
    claim_key: str
    claim_value: str
    leaf_hash: str
    leaf_index: int


class StudentCredentialOut(BaseModel):
    id: uuid.UUID
    credential_hash_id: str
    cohort_year: int
    program_name: str
    merkle_root: str
    version: int
    status: str
    anchor_tx_hash: Optional[str] = None
    issued_at: Optional[datetime] = None
    claims: List[ClaimPreview]


class CreateDisclosureRequest(BaseModel):
    credential_id: uuid.UUID
    disclosed_keys: List[str] = Field(min_length=1)
    ttl_hours: int = Field(default=72, ge=1, le=720)


class CreateDisclosureResponse(BaseModel):
    session_id: uuid.UUID
    share_token: str
    verify_url: str
    expires_at: datetime
    disclosed_keys: List[str]
    vc_payload: Dict[str, Any]


# --- Verification & Forensics ---
class VerifyProofRequest(BaseModel):
    vc_payload: Dict[str, Any]


class ClaimVerificationResult(BaseModel):
    claim_key: str
    claim_value: str
    leaf_hash: str
    verified: bool


class VerifyProofResponse(BaseModel):
    verified: bool
    credential_hash_id: str
    merkle_root: str
    issuer_did: str
    issuer_name: str
    status_onchain: str
    block_number: int
    anchor_tx_hash: Optional[str] = None
    registry_contract: str
    chain_id: int
    latency_ms: float
    claims: List[ClaimVerificationResult]


class BoundingBox(BaseModel):
    x: int
    y: int
    w: int
    h: int
    area: int
    mean_residual: float


class ForensicsResponse(BaseModel):
    doc_sha256_hash: str
    tamper_probability: float
    verdict: str  # LOW_RISK | MANUAL_REVIEW | HIGH_TAMPER_PROBABILITY
    is_authentic: bool
    structural_risk: float
    visual_ela_risk: float
    inference_mode: str  # onnx_cnn | ela_heuristic_fallback
    metadata_flags: List[str]
    pdf_metadata: Dict[str, Any]
    eof_markers: int
    bounding_boxes: List[BoundingBox]
    original_preview_b64: Optional[str] = None
    heatmap_b64: Optional[str] = None
    latency_ms: float

