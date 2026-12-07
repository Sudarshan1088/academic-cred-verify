import base64
import hashlib
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def parse_aes_key(raw_key: str) -> bytes:
    """Parse a 32-byte AES-256 key from hex (64 chars) or base64, with SHA-256 fallback for dev strings."""
    cleaned = raw_key.strip()
    if len(cleaned) == 64:
        try:
            key = bytes.fromhex(cleaned)
            if len(key) == 32:
                return key
        except ValueError:
            pass
    try:
        decoded = base64.b64decode(cleaned, validate=True)
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def generate_salt(length: int = 32) -> bytes:
    """Generate a cryptographically secure random 32-byte salt."""
    return os.urandom(length)


def encrypt_aes_gcm(plaintext: bytes, key: bytes, aad: bytes | None = None) -> bytes:
    """Encrypt bytes with AES-256-GCM. Returns nonce (12B) || ciphertext || tag (16B)."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce + ciphertext


def decrypt_aes_gcm(blob: bytes, key: bytes, aad: bytes | None = None) -> bytes:
    """Decrypt nonce (12B) || ciphertext || tag (16B) produced by encrypt_aes_gcm."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(blob) < 28:
        raise ValueError("Encrypted payload too short")
    nonce, ciphertext = blob[:12], blob[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

