from __future__ import annotations

import hashlib
import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import (
    DEV_ADMIN_SIGNERS,
    create_access_token,
    ensure_default_institution,
    get_current_user,
)
from app.config import get_settings
from app.core.web3_client import derive_deterministic_sca
from app.database import get_db
from app.models.entities import User
from app.schemas.dtos import AuthLoginRequest, AuthLoginResponse, UserOut

router = APIRouter(prefix="/auth", tags=["Authentication & ERC-4337 AA"])


async def _verify_google_oauth(oauth_token: str) -> tuple[str, str, str]:
    settings = get_settings()
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"id_token": oauth_token},
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Google OAuth token")
        data = resp.json()
        if settings.GOOGLE_OAUTH_CLIENT_ID and data.get("aud") != settings.GOOGLE_OAUTH_CLIENT_ID:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OAuth audience mismatch")
        if data.get("email_verified") not in (True, "true"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Email is not verified")
        return data["email"], data["sub"], data.get("name", data["email"].split("@")[0])


@router.post("/oauth", response_model=AuthLoginResponse)
async def oauth_login(req: AuthLoginRequest, db: AsyncSession = Depends(get_db)) -> AuthLoginResponse:
    settings = get_settings()
    inst = await ensure_default_institution(db)

    email = req.email.strip().lower()
    oauth_sub = hashlib.sha256(email.encode()).hexdigest()[:24]
    display_name = req.display_name

    if not settings.DEV_AUTH_BYPASS:
        if not req.oauth_token:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="oauth_token is required")
        email, oauth_sub, google_name = await _verify_google_oauth(req.oauth_token)
        display_name = display_name or google_name

    res = await db.execute(select(User).where(User.email == email))
    user = res.scalar_one_or_none()

    if user is None:
        role = (req.dev_role or "STUDENT").upper() if settings.DEV_AUTH_BYPASS else "STUDENT"
        if role not in {"STUDENT", "ADMIN_SIGNER", "VERIFIER"}:
            raise HTTPException(status_code=400, detail="Invalid role")

        dev_signer_meta = next((s for s in DEV_ADMIN_SIGNERS if s["email"] == email), None)
        if dev_signer_meta and settings.DEV_AUTH_BYPASS:
            role = "ADMIN_SIGNER"

        smart_account_addr = derive_deterministic_sca(email, oauth_sub) if role == "STUDENT" else None
        signer_eoa_addr = dev_signer_meta["signer_eoa_addr"] if dev_signer_meta else None
        signer_title = dev_signer_meta["signer_title"] if dev_signer_meta else None
        resolved_name = display_name or (dev_signer_meta["display_name"] if dev_signer_meta else email.split("@")[0])

        user = User(
            institution_id=inst.id,
            email=email,
            oauth_sub=oauth_sub,
            role=role,
            smart_account_addr=smart_account_addr,
            signer_eoa_addr=signer_eoa_addr,
            prn_number=req.prn_number,
            display_name=resolved_name,
            signer_title=signer_title,
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)
    elif user.role == "STUDENT" and not user.smart_account_addr:
        user.smart_account_addr = derive_deterministic_sca(user.email, user.oauth_sub or oauth_sub)
        await db.commit()
        await db.refresh(user)

    token = create_access_token(user)
    return AuthLoginResponse(
        access_token=token,
        user=UserOut(
            id=user.id,
            institution_id=user.institution_id,
            email=user.email,
            role=user.role,
            smart_account_addr=user.smart_account_addr,
            signer_eoa_addr=user.signer_eoa_addr,
            prn_number=user.prn_number,
            display_name=user.display_name,
            signer_title=user.signer_title,
        ),
    )


@router.get("/me", response_model=UserOut)
async def get_me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(
        id=user.id,
        institution_id=user.institution_id,
        email=user.email,
        role=user.role,
        smart_account_addr=user.smart_account_addr,
        signer_eoa_addr=user.signer_eoa_addr,
        prn_number=user.prn_number,
        display_name=user.display_name,
        signer_title=user.signer_title,
    )


@router.get("/dev-personas")
async def list_dev_personas(db: AsyncSession = Depends(get_db)):
    """Convenience endpoint in DEV_AUTH_BYPASS mode listing Admin Signers 1-5 and seeded students."""
    settings = get_settings()
    if not settings.DEV_AUTH_BYPASS:
        raise HTTPException(status_code=403, detail="Disabled when DEV_AUTH_BYPASS=false")
    res = await db.execute(select(User).order_by(User.role, User.email))
    users = res.scalars().all()
    return {
        "dev_auth_bypass": True,
        "admin_signers": DEV_ADMIN_SIGNERS,
        "users": [
            {
                "email": u.email,
                "role": u.role,
                "display_name": u.display_name,
                "signer_title": u.signer_title,
                "smart_account_addr": u.smart_account_addr,
                "signer_eoa_addr": u.signer_eoa_addr,
            }
            for u in users
        ],
    }

