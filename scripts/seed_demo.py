"""
Seed script for Academic Credential Verification System (SKN Sinhgad Institute of Technology and Science).
Pre-populates:
  1. SKN SITS Institution record
  2. 5 Institutional Admin Signers (Registrar, Dean Academics, CoE, Principal, Compliance Officer)
  3. 3 Sample B.E. Students with AES-256-GCM encrypted salted Merkle credentials
  4. A 3-of-5 signed & active sample credential (anchored on-chain if Anvil/Amoy RPC is live)
"""
from __future__ import annotations

import asyncio
import hashlib
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.v1.deps import (
    DEFAULT_INSTITUTION_DID,
    DEFAULT_INSTITUTION_NAME,
    DEV_ADMIN_SIGNERS,
    get_dev_signer_key,
)
from app.config import get_settings
from app.core.crypto import encrypt_aes_gcm, generate_salt, parse_aes_key
from app.core.merkle import SaltedMerkleTree, compute_credential_id, to_hex
from app.core.web3_client import (
    compute_safe_tx_digest,
    derive_deterministic_sca,
    encode_batch_issue_calldata,
    execute_safe_transaction_onchain,
    get_safe_nonce,
    sign_digest_with_key,
)
from app.database import Base, get_engine, get_session_factory
from app.models.entities import (
    Credential,
    CredentialClaim,
    GovernanceProposal,
    Institution,
    User,
)

SAMPLE_STUDENTS = [
    {
        "email": "aarav.kulkarni@sknsits.edu.in",
        "prn": "72219042K",
        "full_name": "Aarav Kulkarni",
        "degree": "B.E. Computer Engineering",
        "honors": "First Class with Distinction",
        "cgpa": "9.38",
        "graduation_year": 2026,
    },
    {
        "email": "sneha.desai@sknsits.edu.in",
        "prn": "72219055D",
        "full_name": "Sneha Desai",
        "degree": "B.E. Information Technology",
        "honors": "First Class with Distinction",
        "cgpa": "9.12",
        "graduation_year": 2026,
    },
    {
        "email": "rohan.shinde@sknsits.edu.in",
        "prn": "72219071S",
        "full_name": "Rohan Shinde",
        "degree": "B.E. Electronics & Telecommunication",
        "honors": "First Class",
        "cgpa": "8.45",
        "graduation_year": 2026,
    },
]


async def seed() -> None:
    settings = get_settings()
    aes_key = parse_aes_key(settings.AES_MASTER_KEY)

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = get_session_factory()
    async with factory() as db:
        # 1. Institution
        inst = (
            await db.execute(select(Institution).where(Institution.did == DEFAULT_INSTITUTION_DID))
        ).scalar_one_or_none()
        if inst is None:
            inst = Institution(
                name=DEFAULT_INSTITUTION_NAME,
                did=DEFAULT_INSTITUTION_DID,
                safe_address=settings.SAFE_MULTISIG_ADDRESS or "0x0000000000000000000000000000000000000001",
                registry_contract=settings.CREDENTIAL_REGISTRY_ADDRESS or "0x0000000000000000000000000000000000000002",
                paymaster_address=settings.PAYMASTER_ADDRESS or "0x0000000000000000000000000000000000000003",
                chain_id=settings.CHAIN_ID,
            )
            db.add(inst)
            await db.flush()
            print(f"[+] Created institution: {inst.name} ({inst.did})")
        else:
            print(f"[=] Institution already exists: {inst.name}")

        # 2. 5 Admin Signers
        admin_users = []
        for s in DEV_ADMIN_SIGNERS:
            u = (await db.execute(select(User).where(User.email == s["email"]))).scalar_one_or_none()
            if u is None:
                u = User(
                    institution_id=inst.id,
                    email=s["email"],
                    oauth_sub=hashlib.sha256(s["email"].encode()).hexdigest()[:24],
                    role="ADMIN_SIGNER",
                    signer_eoa_addr=s["signer_eoa_addr"],
                    display_name=s["display_name"],
                    signer_title=s["signer_title"],
                )
                db.add(u)
                await db.flush()
                print(f"[+] Created Admin Signer: {s['signer_title']} <{s['email']}>")
            admin_users.append(u)

        # 3. Sample Students + Salted Merkle Credentials
        new_cred_ids_hex = []
        new_roots_hex = []
        new_cred_objs = []

        for stu in SAMPLE_STUDENTS:
            u = (await db.execute(select(User).where(User.email == stu["email"]))).scalar_one_or_none()
            sub = hashlib.sha256(stu["email"].encode()).hexdigest()[:24]
            if u is None:
                u = User(
                    institution_id=inst.id,
                    email=stu["email"],
                    oauth_sub=sub,
                    role="STUDENT",
                    smart_account_addr=derive_deterministic_sca(stu["email"], sub),
                    prn_number=stu["prn"],
                    display_name=stu["full_name"],
                )
                db.add(u)
                await db.flush()
                print(f"[+] Created Student: {stu['full_name']} (SCA: {u.smart_account_addr})")

            existing_cred = (
                await db.execute(select(Credential).where(Credential.student_id == u.id))
            ).scalar_one_or_none()
            if existing_cred is not None:
                continue

            version_salt = generate_salt(32)
            cred_hash_hex = to_hex(
                compute_credential_id(inst.did, stu["prn"], stu["graduation_year"], version_salt)
            )
            claims_map = {
                "full_name": stu["full_name"],
                "prn": stu["prn"],
                "degree": stu["degree"],
                "honors": stu["honors"],
                "cgpa": stu["cgpa"],
                "graduation_year": str(stu["graduation_year"]),
                "institution": DEFAULT_INSTITUTION_NAME,
            }
            tree = SaltedMerkleTree([(k, v, generate_salt(32)) for k, v in claims_map.items()])

            cred = Credential(
                credential_hash_id=cred_hash_hex,
                institution_id=inst.id,
                student_id=u.id,
                cohort_year=stu["graduation_year"],
                program_name=stu["degree"],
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

            new_cred_ids_hex.append(cred_hash_hex)
            new_roots_hex.append(tree.root_hex)
            new_cred_objs.append(cred)

        # 4. Execute 3-of-5 issuance proposal for seeded credentials
        if new_cred_objs:
            calldata_hex = encode_batch_issue_calldata(new_cred_ids_hex, new_roots_hex)
            nonce = get_safe_nonce(inst.safe_address)
            safe_tx_hash = compute_safe_tx_digest(
                safe_address=inst.safe_address,
                to_address=inst.registry_contract,
                calldata_hex=calldata_hex,
                nonce=nonce,
                chain_id=settings.CHAIN_ID,
            )

            now = datetime.now(timezone.utc)
            approvals = []
            for signer in admin_users[:3]:
                key = get_dev_signer_key(signer.email)
                sig = sign_digest_with_key(safe_tx_hash, key) if key else ""
                approvals.append(
                    {
                        "signer_id": str(signer.id),
                        "signer_email": signer.email,
                        "signer_title": signer.signer_title,
                        "signer_address": signer.signer_eoa_addr,
                        "signature": sig,
                        "signed_at": now.isoformat(),
                    }
                )

            onchain_tx = execute_safe_transaction_onchain(
                safe_address=inst.safe_address,
                registry_address=inst.registry_contract,
                calldata_hex=calldata_hex,
                approvals=approvals,
            )
            tx_hash = onchain_tx or ("0x" + hashlib.sha256(f"seed:{safe_tx_hash}".encode()).hexdigest())

            prop = GovernanceProposal(
                institution_id=inst.id,
                safe_tx_hash=safe_tx_hash,
                action_type="BATCH_ISSUE",
                target_cred_ids=[c.id for c in new_cred_objs],
                proposer_id=admin_users[0].id,
                signatures_count=3,
                required_threshold=3,
                status="EXECUTED",
                calldata_hex=calldata_hex,
                approvals_json=approvals,
                executed_tx_hash=tx_hash,
                executed_at=now,
            )
            db.add(prop)

            for c in new_cred_objs:
                c.status = "ACTIVE"
                c.issued_at = now
                c.anchor_tx_hash = tx_hash

            print(f"[+] Anchored {len(new_cred_objs)} seeded credentials (tx: {tx_hash})")

        await db.commit()
    await engine.dispose()
    print("[✓] Demo seed complete.")


if __name__ == "__main__":
    asyncio.run(seed())

