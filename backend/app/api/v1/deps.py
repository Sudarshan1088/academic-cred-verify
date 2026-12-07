from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.database import get_db
from app.models.entities import Institution, User

bearer_scheme = HTTPBearer(auto_error=False)

DEFAULT_INSTITUTION_NAME = "SKN Sinhgad Institute of Technology and Science"
DEFAULT_INSTITUTION_DID = "did:web:sknsits.edu.in"

# Deterministic Anvil accounts #0..#4 for the 5 institutional admin signers in LOCAL_DEV
DEV_ADMIN_SIGNERS = [
    {
        "email": "registrar@sknsits.edu.in",
        "display_name": "Dr. Rajesh Deshmukh",
        "signer_title": "Registrar",
        "signer_eoa_addr": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "dev_private_key": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    },
    {
        "email": "dean@sknsits.edu.in",
        "display_name": "Dr. Sunita Patil",
        "signer_title": "Dean Academics",
        "signer_eoa_addr": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "dev_private_key": "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    },
    {
        "email": "coe@sknsits.edu.in",
        "display_name": "Prof. Amit Kulkarni",
        "signer_title": "Controller of Exams",
        "signer_eoa_addr": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "dev_private_key": "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    },
    {
        "email": "principal@sknsits.edu.in",
        "display_name": "Dr. M. S. Rohokale",
        "signer_title": "Principal",
        "signer_eoa_addr": "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
        "dev_private_key": "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    },
    {
        "email": "compliance@sknsits.edu.in",
        "display_name": "Adv. Priya Joshi",
        "signer_title": "Compliance Officer",
        "signer_eoa_addr": "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
        "dev_private_key": "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    },
]


def get_dev_signer_key(email: str) -> Optional[str]:
    for item in DEV_ADMIN_SIGNERS:
        if item["email"].lower() == email.lower():
            return item["dev_private_key"]
    return None


def create_access_token(user: User) -> str:
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "institution_id": str(user.institution_id),
        "exp": expire,
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


async def ensure_default_institution(db: AsyncSession) -> Institution:
    res = await db.execute(select(Institution).limit(1))
    inst = res.scalar_one_or_none()
    if inst is not None:
        return inst

    settings = get_settings()
    inst = Institution(
        name=DEFAULT_INSTITUTION_NAME,
        did=DEFAULT_INSTITUTION_DID,
        safe_address=settings.SAFE_MULTISIG_ADDRESS or "0x0000000000000000000000000000000000000001",
        registry_contract=settings.CREDENTIAL_REGISTRY_ADDRESS or "0x0000000000000000000000000000000000000002",
        paymaster_address=settings.PAYMASTER_ADDRESS or "0x0000000000000000000000000000000000000003",
        chain_id=settings.CHAIN_ID,
    )
    db.add(inst)
    await db.commit()
    await db.refresh(inst)
    return inst


async def get_optional_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> Optional[User]:
    if creds is None:
        return None
    settings = get_settings()
    try:
        payload = jwt.decode(creds.credentials, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        user_id = uuid.UUID(payload["sub"])
    except (JWTError, KeyError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")

    res = await db.execute(select(User).where(User.id == user_id))
    user = res.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


async def get_current_user(user: Optional[User] = Depends(get_optional_user)) -> User:
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return user


def require_roles(*allowed_roles: str):
    async def _guard(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires role in {allowed_roles}, got {user.role}",
            )
        return user

    return _guard

