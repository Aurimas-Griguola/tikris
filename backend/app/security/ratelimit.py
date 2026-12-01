"""In-memory sliding-window rate limiter, PDF limiter, and active-scan concurrency caps."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable


class RateLimitExceededError(Exception):
    """Raised when an IP, domain, PDF export, or concurrency quota is exceeded."""

    def __init__(self, detail: str, *, retry_after_seconds: int) -> None:
        super().__init__(detail)
        self.detail = detail
        self.retry_after_seconds = max(1, retry_after_seconds)


class SlidingWindowLimiter:
    """Single-process sliding-window counter with strict bounded key memory."""

    def __init__(
        self,
        *,
        max_keys: int = 4096,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_keys = max(16, max_keys)
        self._clock = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = {}

    def _prune_buckets(self, cutoff: float) -> None:
        """Remove stale/empty buckets and evict oldest entries if still over ``max_keys``."""
        stale_keys = [
            k
            for k, timestamps in self._buckets.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for stale_key in stale_keys:
            self._buckets.pop(stale_key, None)

        if len(self._buckets) >= self._max_keys:
            # Evict the oldest 10% (at least 1) by most-recent timestamp so memory stays bounded.
            evict_count = max(1, len(self._buckets) - self._max_keys + max(1, self._max_keys // 10))
            oldest_keys = sorted(
                self._buckets.keys(),
                key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0,
            )[:evict_count]
            for old_key in oldest_keys:
                self._buckets.pop(old_key, None)

    @property
    def tracked_keys(self) -> int:
        """Current number of tracked rate-limit keys."""
        return len(self._buckets)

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
            if len(self._buckets) >= self._max_keys:
                self._prune_buckets(cutoff)
            bucket = deque()
            self._buckets[key] = bucket

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = int(max(1.0, (bucket[0] + window_seconds) - now))
            return False, retry_after

        bucket.append(now)

        if len(self._buckets) > self._max_keys:
            self._prune_buckets(cutoff)

        return True, 0

    def reset(self) -> None:
        """Clear all recorded rate-limit buckets."""
        self._buckets.clear()


class RateLimiter:
    """Enforces IP hourly, external domain daily, PDF hourly, and active-scan concurrency caps."""

    def __init__(
        self,
        *,
        max_requests_per_ip_per_hour: int,
        max_daily_scans_per_domain: int,
        max_pdf_requests_per_ip_per_hour: int = 20,
        max_active_scans_global: int = 6,
        max_active_scans_per_ip: int = 2,
        max_tracked_keys: int = 4096,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_requests_per_ip_per_hour = max_requests_per_ip_per_hour
        self._max_daily_scans_per_domain = max_daily_scans_per_domain
        self._max_pdf_requests_per_ip_per_hour = max_pdf_requests_per_ip_per_hour
        self._max_active_scans_global = max(1, max_active_scans_global)
        self._max_active_scans_per_ip = max(1, max_active_scans_per_ip)

        self._ip_limiter = SlidingWindowLimiter(max_keys=max_tracked_keys, clock=clock)
        self._domain_limiter = SlidingWindowLimiter(max_keys=max_tracked_keys, clock=clock)
        self._pdf_limiter = SlidingWindowLimiter(max_keys=max_tracked_keys, clock=clock)

        self._active_scans_global = 0
        self._active_scans_by_ip: dict[str, int] = {}

    @staticmethod
    def _normalize_ip(client_ip: str) -> str:
        return (client_ip or "unknown").strip().lower()

    @property
    def active_scans_global(self) -> int:
        """Number of currently executing scans across all clients."""
        return self._active_scans_global

    def active_scans_for_ip(self, client_ip: str) -> int:
        """Number of currently executing scans for the given IP."""
        return self._active_scans_by_ip.get(self._normalize_ip(client_ip), 0)

    def enforce_ip_limit(self, client_ip: str) -> None:
        """Raise RateLimitExceededError if client IP exceeded hourly quota."""
        normalized_ip = self._normalize_ip(client_ip)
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

    def check_pdf_limit(self, client_ip: str) -> None:
        """Raise RateLimitExceededError if client IP exceeded hourly PDF export quota."""
        normalized_ip = self._normalize_ip(client_ip)
        allowed, retry_after = self._pdf_limiter.check_and_record(
            normalized_ip,
            limit=self._max_pdf_requests_per_ip_per_hour,
            window_seconds=3600.0,
        )
        if not allowed:
            raise RateLimitExceededError(
                "Hourly PDF generation limit exceeded for this IP address. "
                "Please wait before downloading another PDF or use HTML print.",
                retry_after_seconds=retry_after,
            )

    def acquire_scan_slot(self, client_ip: str) -> None:
        """Reserve an active-scan concurrency slot globally and per client IP."""
        normalized_ip = self._normalize_ip(client_ip)
        if self._active_scans_global >= self._max_active_scans_global:
            raise RateLimitExceededError(
                "Maximum global concurrent audits reached. Please retry in a few seconds.",
                retry_after_seconds=10,
            )
        current_for_ip = self._active_scans_by_ip.get(normalized_ip, 0)
        if current_for_ip >= self._max_active_scans_per_ip:
            raise RateLimitExceededError(
                f"Maximum concurrent audits ({self._max_active_scans_per_ip}) already running "
                "for your IP address. Please wait for an active scan to finish.",
                retry_after_seconds=10,
            )
        self._active_scans_global += 1
        self._active_scans_by_ip[normalized_ip] = current_for_ip + 1

    def release_scan_slot(self, client_ip: str) -> None:
        """Release a previously acquired active-scan concurrency slot."""
        normalized_ip = self._normalize_ip(client_ip)
        self._active_scans_global = max(0, self._active_scans_global - 1)
        remaining = self._active_scans_by_ip.get(normalized_ip, 0) - 1
        if remaining <= 0:
            self._active_scans_by_ip.pop(normalized_ip, None)
        else:
            self._active_scans_by_ip[normalized_ip] = remaining

    def reset(self) -> None:
        """Clear all in-memory rate-limit counters and active-scan slots."""
        self._ip_limiter.reset()
        self._domain_limiter.reset()
        self._pdf_limiter.reset()
        self._active_scans_global = 0
        self._active_scans_by_ip.clear()
