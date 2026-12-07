from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UUIDArrayType(TypeDecorator):
    """Stores UUID[] on PostgreSQL and JSON list of hex UUID strings on SQLite."""

    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(ARRAY(PG_UUID(as_uuid=True)))
        return dialect.type_descriptor(JSON())

    def process_bind_param(self, value, dialect):
        if value is None:
            return []
        if dialect.name == "postgresql":
            return [v if isinstance(v, uuid.UUID) else uuid.UUID(str(v)) for v in value]
        return [str(v) for v in value]

    def process_result_value(self, value, dialect):
        if value is None:
            return []
        return [v if isinstance(v, uuid.UUID) else uuid.UUID(str(v)) for v in value]


JSONBType = JSONB().with_variant(JSON(), "sqlite")
TextArrayType = ARRAY(Text).with_variant(JSON(), "sqlite")


class Institution(Base):
    __tablename__ = "institutions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    did: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    safe_address: Mapped[str] = mapped_column(String(64), nullable=False)
    registry_contract: Mapped[str] = mapped_column(String(64), nullable=False)
    paymaster_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    chain_id: Mapped[int] = mapped_column(Integer, nullable=False, default=80002)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    users: Mapped[List["User"]] = relationship(back_populates="institution", cascade="all, delete-orphan")
    credentials: Mapped[List["Credential"]] = relationship(back_populates="institution")
    proposals: Mapped[List["GovernanceProposal"]] = relationship(back_populates="institution")


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    institution_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("institutions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    oauth_sub: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # STUDENT | ADMIN_SIGNER | VERIFIER
    smart_account_addr: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    signer_eoa_addr: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    prn_number: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    display_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    signer_title: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    institution: Mapped["Institution"] = relationship(back_populates="users")
    credentials: Mapped[List["Credential"]] = relationship(back_populates="student")


class Credential(Base):
    __tablename__ = "credentials"
    __table_args__ = (
        Index("ix_credentials_inst_status", "institution_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    credential_hash_id: Mapped[str] = mapped_column(String(66), nullable=False, unique=True, index=True)
    institution_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("institutions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    student_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cohort_year: Mapped[int] = mapped_column(Integer, nullable=False)
    program_name: Mapped[str] = mapped_column(String(255), nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(66), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="PENDING_MULTISIG", index=True
    )  # DRAFT | PENDING_MULTISIG | ACTIVE | REVOKED | SUPERSEDED
    anchor_tx_hash: Mapped[Optional[str]] = mapped_column(String(66), nullable=True)
    revocation_tx_hash: Mapped[Optional[str]] = mapped_column(String(66), nullable=True)
    issued_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    institution: Mapped["Institution"] = relationship(back_populates="credentials")
    student: Mapped["User"] = relationship(back_populates="credentials")
    claims: Mapped[List["CredentialClaim"]] = relationship(
        back_populates="credential", cascade="all, delete-orphan", passive_deletes=True
    )
    disclosure_sessions: Mapped[List["DisclosureSession"]] = relationship(
        back_populates="credential", cascade="all, delete-orphan", passive_deletes=True
    )


class CredentialClaim(Base):
    __tablename__ = "credential_claims"
    __table_args__ = (
        UniqueConstraint("credential_id", "claim_key", name="uq_credential_claim_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    credential_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("credentials.id", ondelete="CASCADE"), nullable=False, index=True
    )
    claim_key: Mapped[str] = mapped_column(String(128), nullable=False)
    claim_value_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    salt_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    leaf_hash: Mapped[str] = mapped_column(String(66), nullable=False, index=True)
    leaf_index: Mapped[int] = mapped_column(Integer, nullable=False)

    credential: Mapped["Credential"] = relationship(back_populates="claims")


class GovernanceProposal(Base):
    __tablename__ = "governance_proposals"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    institution_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("institutions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    safe_tx_hash: Mapped[str] = mapped_column(String(66), nullable=False, unique=True, index=True)
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)  # BATCH_ISSUE | REVOKE | UPDATE_ROOT
    target_cred_ids: Mapped[List[uuid.UUID]] = mapped_column(UUIDArrayType, nullable=False, default=list)
    proposer_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    signatures_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    required_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING", index=True)
    calldata_hex: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    approvals_json: Mapped[Any] = mapped_column(JSONBType, nullable=False, default=list)
    erase_offchain_pii: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    executed_tx_hash: Mapped[Optional[str]] = mapped_column(String(66), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    institution: Mapped["Institution"] = relationship(back_populates="proposals")


class DisclosureSession(Base):
    __tablename__ = "disclosure_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    credential_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("credentials.id", ondelete="CASCADE"), nullable=False, index=True
    )
    share_token: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    disclosed_keys: Mapped[List[str]] = mapped_column(TextArrayType, nullable=False, default=list)
    proof_payload_json: Mapped[Any] = mapped_column(JSONBType, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    access_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    credential: Mapped["Credential"] = relationship(back_populates="disclosure_sessions")


class VerificationLog(Base):
    __tablename__ = "verification_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    verifier_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    verification_mode: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # MERKLE_PROOF | AI_FORENSICS
    credential_hash_id: Mapped[Optional[str]] = mapped_column(String(66), nullable=True, index=True)
    doc_sha256_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    is_authentic: Mapped[bool] = mapped_column(Boolean, nullable=False)
    ai_tamper_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ela_anomalies_json: Mapped[Optional[Any]] = mapped_column(JSONBType, nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

