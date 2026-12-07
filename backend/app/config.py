from functools import lru_cache
from pathlib import Path
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=[str(ROOT_DIR / ".env"), ".env"],
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_ENV: str = "development"
    LOCAL_DEV: bool = True
    DEV_AUTH_BYPASS: bool = True
    LOG_LEVEL: str = "INFO"

    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/academic_cred_verify"
    SYNC_DATABASE_URL: str = "postgresql://postgres:postgres@localhost:5432/academic_cred_verify"
    REDIS_URL: str = "redis://localhost:6379/0"

    AES_MASTER_KEY: str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    JWT_SECRET: str = "dev-super-secret-jwt-key-change-in-production-32bytes"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 1440

    GOOGLE_OAUTH_CLIENT_ID: str = ""
    GOOGLE_OAUTH_CLIENT_SECRET: str = ""
    GOOGLE_OAUTH_REDIRECT_URI: str = "http://localhost:3000/auth/callback"

    CHAIN_ID: int = 31337
    RPC_URL: str = "http://127.0.0.1:8545"
    AMOY_RPC_URL: str = "https://rpc-amoy.polygon.technology/"
    POLYGON_AMOY_RPC_URL: str = "https://rpc-amoy.polygon.technology/"

    SAFE_MULTISIG_ADDRESS: str = ""
    CREDENTIAL_REGISTRY_ADDRESS: str = ""
    PAYMASTER_ADDRESS: str = ""
    PRIVATE_KEY: str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    SAFE_TX_SERVICE_URL: str = "https://safe-transaction-amoy.safe.global"

    ENTRYPOINT_ADDRESS: str = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    SIMPLE_ACCOUNT_FACTORY_ADDRESS: str = "0x91E60e0613810449d098b0b5Ec8b51A0FE8c8985"
    BUNDLER_URL: str = ""
    PAYMASTER_URL: str = ""
    PIMLICO_API_KEY: str = ""

    FORENSICS_MAX_PDF_MB: int = 10
    ONNX_MODEL_PATH: str = str(ROOT_DIR / "backend" / "models" / "ela_tamper.onnx")

    PUBLIC_APP_URL: str = "http://localhost:3000"

    @field_validator("DATABASE_URL", mode="after")
    @classmethod
    def resolve_relative_sqlite(cls, v: str) -> str:
        prefix = "sqlite+aiosqlite:///./"
        if v.startswith(prefix):
            rel = v[len(prefix) :]
            return f"sqlite+aiosqlite:///{(ROOT_DIR / rel).as_posix()}"
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()

