"""In-memory sliding-window rate limiter per client IP and per external domain."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable


class RateLimitExceededError(Exception):
    """Raised when an IP or domain exceeds its configured request quota."""

    def __init__(self, detail: str, *, retry_after_seconds: int) -> None:
        super().__init__(detail)
        self.detail = detail
        self.retry_after_seconds = max(1, retry_after_seconds)


class SlidingWindowLimiter:
    """Thread/async-safe single-process sliding window counter."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = {}

    def check_and_record(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: float,
    ) -> tuple[bool, int]:
        """Check whether key is within quota; record attempt if allowed."""
        now = self._clock()
        cutoff = now - window_seconds

        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = deque()
            self._buckets[key] = bucket

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = int(max(1.0, (bucket[0] + window_seconds) - now))
            return False, retry_after

        bucket.append(now)

        # Opportunistically prune empty buckets to bound memory usage.
        if len(self._buckets) > 4096:
            stale_keys = [
                k
                for k, timestamps in self._buckets.items()
                if not timestamps or timestamps[-1] <= cutoff
            ]
            for stale_key in stale_keys:
                self._buckets.pop(stale_key, None)

        return True, 0

    def reset(self) -> None:
        """Clear all recorded rate-limit buckets."""
        self._buckets.clear()


class RateLimiter:
    """Enforces hourly per-IP and daily per-external-domain rate limits."""

    def __init__(
        self,
        *,
        max_requests_per_ip_per_hour: int,
        max_daily_scans_per_domain: int,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_requests_per_ip_per_hour = max_requests_per_ip_per_hour
        self._max_daily_scans_per_domain = max_daily_scans_per_domain
        self._ip_limiter = SlidingWindowLimiter(clock=clock)
        self._domain_limiter = SlidingWindowLimiter(clock=clock)

    def enforce_ip_limit(self, client_ip: str) -> None:
        """Raise RateLimitExceededError if client IP exceeded hourly quota."""
        normalized_ip = (client_ip or "unknown").strip().lower()
        allowed, retry_after = self._ip_limiter.check_and_record(
            normalized_ip,
            limit=self._max_requests_per_ip_per_hour,
            window_seconds=3600.0,
        )
        if not allowed:
            raise RateLimitExceededError(
                "Hourly request rate limit exceeded for this IP address. Please try again later.",
                retry_after_seconds=retry_after,
            )

    def enforce_domain_limit(self, domain: str) -> None:
        """Raise RateLimitExceededError if external domain exceeded daily scan cap."""
        normalized_domain = domain.strip().lower()
        allowed, retry_after = self._domain_limiter.check_and_record(
            normalized_domain,
            limit=self._max_daily_scans_per_domain,
            window_seconds=86_400.0,
        )
        if not allowed:
            raise RateLimitExceededError(
                f"Daily scan limit ({self._max_daily_scans_per_domain}) exceeded for domain "
                f"'{normalized_domain}'.",
                retry_after_seconds=retry_after,
            )

    def reset(self) -> None:
        """Clear all in-memory rate-limit counters."""
        self._ip_limiter.reset()
        self._domain_limiter.reset()
