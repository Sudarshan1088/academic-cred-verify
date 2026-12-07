from __future__ import annotations

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import api_router
from app.config import get_settings
from app.database import Base, get_engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    # In SQLite / local dev quickstart, ensure tables exist if alembic wasn't run yet
    if settings.DATABASE_URL.startswith("sqlite") or settings.LOCAL_DEV:
        engine = get_engine()
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        except Exception:
            pass
    yield


app = FastAPI(
    title="Academic Credential Verification System",
    description="SKN Sinhgad Institute of Technology and Science — Zero-PII Salted Merkle Registry + 3-of-5 Safe Governance + Hybrid AI Forensics",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)


@app.get("/health")
async def health():
    settings = get_settings()
    return {
        "status": "ok",
        "chain_id": settings.CHAIN_ID,
        "local_dev": settings.LOCAL_DEV,
        "registry_contract": settings.CREDENTIAL_REGISTRY_ADDRESS or None,
        "safe_multisig": settings.SAFE_MULTISIG_ADDRESS or None,
    }

