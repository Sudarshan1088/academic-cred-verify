from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.mark.asyncio
async def test_end_to_end_issuance_selective_disclosure_verify_and_gdpr_erasure(tmp_path: Path):
    db_path = tmp_path / "test_acv.db"
    os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    os.environ["LOCAL_DEV"] = "true"
    os.environ["DEV_AUTH_BYPASS"] = "true"
    os.environ["RPC_URL"] = "http://127.0.0.1:1"  # force offline mode so no accidental RPC dependency

    from app.config import get_settings
    from app.database import Base, get_engine, get_session_factory, reset_engine
    from app.main import app
    from app.models.entities import CredentialClaim, VerificationLog

    get_settings.cache_clear()
    reset_engine()

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Admin Signer 1 login
        r_admin1 = await client.post(
            "/api/v1/auth/oauth",
            json={"email": "registrar@sknsits.edu.in", "dev_role": "ADMIN_SIGNER"},
        )
        assert r_admin1.status_code == 200
        admin1_token = r_admin1.json()["access_token"]
        headers_a1 = {"Authorization": f"Bearer {admin1_token}"}

        # Create Admin Signers 2 & 3 so 3-of-5 approvals exist
        for email in ("dean@sknsits.edu.in", "coe@sknsits.edu.in"):
            r = await client.post("/api/v1/auth/oauth", json={"email": email, "dev_role": "ADMIN_SIGNER"})
            assert r.status_code == 200

        # 2. Stage a student credential
        r_stage = await client.post(
            "/api/v1/admin/credentials/stage",
            headers=headers_a1,
            json={
                "cohort_year": 2026,
                "program_name": "B.E. Computer Engineering",
                "students": [
                    {
                        "email": "aarav.kulkarni@sknsits.edu.in",
                        "prn": "72219042K",
                        "full_name": "Aarav Kulkarni",
                        "degree": "B.E. Computer Engineering",
                        "honors": "First Class with Distinction",
                        "cgpa": "9.38",
                        "graduation_year": 2026,
                    }
                ],
            },
        )
        assert r_stage.status_code == 200
        stage_data = r_stage.json()
        prop_id = stage_data["proposal"]["id"]
        cred_db_id = stage_data["staged_credentials"][0]["credential_db_id"]
        assert stage_data["proposal"]["status"] == "PENDING"

        # 3. Collect 3-of-5 signatures
        for idx, signer_email in enumerate(
            ("registrar@sknsits.edu.in", "dean@sknsits.edu.in", "coe@sknsits.edu.in"), start=1
        ):
            r_sign = await client.post(
                f"/api/v1/admin/proposals/{prop_id}/sign",
                headers=headers_a1,
                json={"signer_email": signer_email},
            )
            assert r_sign.status_code == 200
            body = r_sign.json()
            assert body["signatures_count"] == idx
            if idx < 3:
                assert body["status"] == "PENDING"
            else:
                assert body["status"] == "EXECUTED"

        # 4. Student logs in (gasless SCA derived automatically)
        r_stu = await client.post(
            "/api/v1/auth/oauth",
            json={"email": "aarav.kulkarni@sknsits.edu.in", "dev_role": "STUDENT"},
        )
        assert r_stu.status_code == 200
        stu_data = r_stu.json()
        assert stu_data["user"]["smart_account_addr"].startswith("0x")
        stu_headers = {"Authorization": f"Bearer {stu_data['access_token']}"}

        r_creds = await client.get("/api/v1/student/credentials", headers=stu_headers)
        assert r_creds.status_code == 200
        creds = r_creds.json()
        assert len(creds) == 1
        assert creds[0]["status"] == "ACTIVE"
        assert len(creds[0]["claims"]) == 7

        # 5. Selective Disclosure: reveal ONLY full_name, degree, graduation_year (hide cgpa & prn)
        r_disc = await client.post(
            "/api/v1/student/disclosures",
            headers=stu_headers,
            json={
                "credential_id": cred_db_id,
                "disclosed_keys": ["full_name", "degree", "graduation_year"],
                "ttl_hours": 24,
            },
        )
        assert r_disc.status_code == 200
        disc = r_disc.json()
        vc = disc["vc_payload"]
        assert set(vc["credentialSubject"]["claims"].keys()) == {"full_name", "degree", "graduation_year"}
        assert "cgpa" not in str(vc)
        assert "72219042K" not in str(vc)

        # 6. Verifier verifies via share token AND raw W3C VC JSON
        r_v1 = await client.get(f"/api/v1/verify/session/{disc['share_token']}")
        assert r_v1.status_code == 200
        assert r_v1.json()["verified"] is True
        assert r_v1.json()["status_onchain"] == "ACTIVE"

        r_v2 = await client.post("/api/v1/verify/proof", json={"vc_payload": vc})
        assert r_v2.status_code == 200
        assert r_v2.json()["verified"] is True

        # 7. Tampered claim value in VC JSON must fail verification
        bad_vc = dict(vc)
        bad_vc["proof"] = dict(vc["proof"])
        bad_vc["proof"]["disclosures"] = [dict(d) for d in vc["proof"]["disclosures"]]
        bad_vc["proof"]["disclosures"][0]["claimValue"] = "Tampered Name"
        r_bad = await client.post("/api/v1/verify/proof", json={"vc_payload": bad_vc})
        assert r_bad.status_code == 200
        assert r_bad.json()["verified"] is False

        # 8. Admin revokes credential with GDPR Article 17 erasure -> 3 signers approve
        r_rev_prop = await client.post(
            f"/api/v1/admin/credentials/{cred_db_id}/revoke",
            headers=headers_a1,
            json={"reason": "Student erasure request", "erase_offchain_pii": True},
        )
        assert r_rev_prop.status_code == 200
        rev_prop_id = r_rev_prop.json()["id"]

        for signer_email in ("registrar@sknsits.edu.in", "dean@sknsits.edu.in", "coe@sknsits.edu.in"):
            r_s = await client.post(
                f"/api/v1/admin/proposals/{rev_prop_id}/sign",
                headers=headers_a1,
                json={"signer_email": signer_email},
            )
            assert r_s.status_code == 200

        # Old share token must now fail with REVOKED
        r_after_rev = await client.get(f"/api/v1/verify/session/{disc['share_token']}")
        assert r_after_rev.status_code == 200
        assert r_after_rev.json()["verified"] is False
        assert r_after_rev.json()["status_onchain"] == "REVOKED"

    # Confirm off-chain claim rows were hard-deleted under GDPR Art. 17 and verification logs exist
    async with get_session_factory()() as session:
        rem_claims = (await session.execute(select(CredentialClaim))).scalars().all()
        assert len(rem_claims) == 0
        logs = (await session.execute(select(VerificationLog))).scalars().all()
        assert len(logs) >= 3

    await engine.dispose()
    reset_engine()

