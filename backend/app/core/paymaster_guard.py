from __future__ import annotations

import time
from collections import defaultdict
from typing import Dict, Set, Tuple

import redis.asyncio as aioredis

from app.config import get_settings


class PaymasterPolicyError(Exception):
    pass


class PaymasterGuard:
    """
    Enforces ERC-4337 Paymaster security policy:
    1. Target contract allowlisting (only CredentialRegistry, Safe, EntryPoint).
    2. Redis-backed per-SCA rate limiting (with in-memory fallback if Redis is down in dev/test).
    """

    def __init__(self, max_requests_per_hour: int = 20) -> None:
        self.max_requests_per_hour = max_requests_per_hour
        self._memory_buckets: Dict[str, Tuple[int, float]] = defaultdict(lambda: (0, 0.0))
        self._redis: aioredis.Redis | None = None

    def get_allowed_contracts(self) -> Set[str]:
        settings = get_settings()
        candidates = [
            settings.CREDENTIAL_REGISTRY_ADDRESS,
            settings.SAFE_MULTISIG_ADDRESS,
            settings.ENTRYPOINT_ADDRESS,
            settings.PAYMASTER_ADDRESS,
        ]
        return {addr.lower() for addr in candidates if addr}

    def check_allowlist(self, target_contract: str) -> None:
        allowed = self.get_allowed_contracts()
        if allowed and target_contract.lower() not in allowed:
            raise PaymasterPolicyError(
                f"Target contract {target_contract} is not on the University Paymaster allowlist"
            )

    async def check_rate_limit(self, smart_account_addr: str) -> int:
        settings = get_settings()
        key = f"paymaster:rl:{smart_account_addr.lower()}"

        try:
            if self._redis is None:
                self._redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
            count = await self._redis.incr(key)
            if count == 1:
                await self._redis.expire(key, 3600)
            if count > self.max_requests_per_hour:
                raise PaymasterPolicyError("Gas sponsorship hourly rate limit exceeded for this account")
            return int(count)
        except PaymasterPolicyError:
            raise
        except Exception:
            # In-memory fallback for standalone unit tests without Redis daemon
            now = time.time()
            count, window_start = self._memory_buckets[key]
            if now - window_start >= 3600:
                count = 0
                window_start = now
            count += 1
            self._memory_buckets[key] = (count, window_start)
            if count > self.max_requests_per_hour:
                raise PaymasterPolicyError("Gas sponsorship hourly rate limit exceeded for this account")
            return count


paymaster_guard = PaymasterGuard()

