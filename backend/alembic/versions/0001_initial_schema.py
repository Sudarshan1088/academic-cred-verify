"""Initial 7-table schema for Academic Credential Verification System

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-07 00:00:00+00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "institutions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("did", sa.String(255), nullable=False),
        sa.Column("safe_address", sa.String(64), nullable=False),
        sa.Column("registry_contract", sa.String(64), nullable=False),
        sa.Column("paymaster_address", sa.String(64), nullable=True),
        sa.Column("chain_id", sa.Integer(), nullable=False, server_default="80002"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_institutions_did", "institutions", ["did"], unique=True)

    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "institution_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("institutions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("oauth_sub", sa.String(255), nullable=True),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("smart_account_addr", sa.String(64), nullable=True),
        sa.Column("signer_eoa_addr", sa.String(64), nullable=True),
        sa.Column("prn_number", sa.String(64), nullable=True),
        sa.Column("display_name", sa.String(255), nullable=True),
        sa.Column("signer_title", sa.String(128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_institution_id", "users", ["institution_id"])
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_oauth_sub", "users", ["oauth_sub"])
    op.create_index("ix_users_role", "users", ["role"])
    op.create_index("ix_users_smart_account_addr", "users", ["smart_account_addr"])
    op.create_index("ix_users_signer_eoa_addr", "users", ["signer_eoa_addr"])
    op.create_index("ix_users_prn_number", "users", ["prn_number"])

    op.create_table(
        "credentials",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("credential_hash_id", sa.String(66), nullable=False),
        sa.Column(
            "institution_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("institutions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "student_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("cohort_year", sa.Integer(), nullable=False),
        sa.Column("program_name", sa.String(255), nullable=False),
        sa.Column("merkle_root", sa.String(66), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("status", sa.String(32), nullable=False, server_default="PENDING_MULTISIG"),
        sa.Column("anchor_tx_hash", sa.String(66), nullable=True),
        sa.Column("revocation_tx_hash", sa.String(66), nullable=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_credentials_credential_hash_id", "credentials", ["credential_hash_id"], unique=True)
    op.create_index("ix_credentials_institution_id", "credentials", ["institution_id"])
    op.create_index("ix_credentials_student_id", "credentials", ["student_id"])
    op.create_index("ix_credentials_status", "credentials", ["status"])
    op.create_index("ix_credentials_inst_status", "credentials", ["institution_id", "status"])

    op.create_table(
        "credential_claims",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "credential_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("credentials.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("claim_key", sa.String(128), nullable=False),
        sa.Column("claim_value_enc", sa.LargeBinary(), nullable=False),
        sa.Column("salt_enc", sa.LargeBinary(), nullable=False),
        sa.Column("leaf_hash", sa.String(66), nullable=False),
        sa.Column("leaf_index", sa.Integer(), nullable=False),
        sa.UniqueConstraint("credential_id", "claim_key", name="uq_credential_claim_key"),
    )
    op.create_index("ix_credential_claims_credential_id", "credential_claims", ["credential_id"])
    op.create_index("ix_credential_claims_leaf_hash", "credential_claims", ["leaf_hash"])

    op.create_table(
        "governance_proposals",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "institution_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("institutions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("safe_tx_hash", sa.String(66), nullable=False),
        sa.Column("action_type", sa.String(32), nullable=False),
        sa.Column("target_cred_ids", postgresql.ARRAY(postgresql.UUID(as_uuid=True)).with_variant(sa.JSON(), "sqlite"), nullable=False),
        sa.Column(
            "proposer_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("signatures_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("required_threshold", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("status", sa.String(32), nullable=False, server_default="PENDING"),
        sa.Column("calldata_hex", sa.Text(), nullable=True),
        sa.Column("approvals_json", postgresql.JSONB().with_variant(sa.JSON(), "sqlite"), nullable=False),
        sa.Column("erase_offchain_pii", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("executed_tx_hash", sa.String(66), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_governance_proposals_institution_id", "governance_proposals", ["institution_id"])
    op.create_index("ix_governance_proposals_safe_tx_hash", "governance_proposals", ["safe_tx_hash"], unique=True)
    op.create_index("ix_governance_proposals_status", "governance_proposals", ["status"])

    op.create_table(
        "disclosure_sessions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "credential_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("credentials.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("share_token", sa.String(128), nullable=False),
        sa.Column("disclosed_keys", postgresql.ARRAY(sa.Text()).with_variant(sa.JSON(), "sqlite"), nullable=False),
        sa.Column("proof_payload_json", postgresql.JSONB().with_variant(sa.JSON(), "sqlite"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("access_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_disclosure_sessions_credential_id", "disclosure_sessions", ["credential_id"])
    op.create_index("ix_disclosure_sessions_share_token", "disclosure_sessions", ["share_token"], unique=True)
    op.create_index("ix_disclosure_sessions_expires_at", "disclosure_sessions", ["expires_at"])

    op.create_table(
        "verification_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "verifier_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("verification_mode", sa.String(32), nullable=False),
        sa.Column("credential_hash_id", sa.String(66), nullable=True),
        sa.Column("doc_sha256_hash", sa.String(64), nullable=True),
        sa.Column("is_authentic", sa.Boolean(), nullable=False),
        sa.Column("ai_tamper_score", sa.Float(), nullable=True),
        sa.Column("ela_anomalies_json", postgresql.JSONB().with_variant(sa.JSON(), "sqlite"), nullable=True),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_verification_logs_verifier_id", "verification_logs", ["verifier_id"])
    op.create_index("ix_verification_logs_verification_mode", "verification_logs", ["verification_mode"])
    op.create_index("ix_verification_logs_credential_hash_id", "verification_logs", ["credential_hash_id"])
    op.create_index("ix_verification_logs_doc_sha256_hash", "verification_logs", ["doc_sha256_hash"])


def downgrade() -> None:
    op.drop_table("verification_logs")
    op.drop_table("disclosure_sessions")
    op.drop_table("governance_proposals")
    op.drop_table("credential_claims")
    op.drop_table("credentials")
    op.drop_table("users")
    op.drop_table("institutions")

