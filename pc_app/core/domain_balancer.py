from __future__ import annotations

import random
import threading
import time
from typing import Dict, List

from pc_app.logger import ProxyLogger


class _DomainBalancer:
    """Balances Cloudflare Edge domains with round-robin and failure cooldown."""

    DEFAULT_DOMAINS: List[str] = [
        "noskomnadzor.co.uk",
        "cakeisalie.co.uk",
        "pclead.co.uk",
        "offshor.co.uk",
        "lovetrue.co.uk",
        "sorokdva.co.uk",
        "pyatdesyatdva.co.uk",
        "kartoshka.co.uk",
        "sorokodin.co.uk",
        "pyatdesyatodin.co.uk",
        "notelega.co.uk",
        "ebally.co.uk",
        "nebally.co.uk",
        "havegreatday.co.uk",
        "pomogite.co.uk",
        "fixtelega.co.uk",
        "sadnews.co.uk",
        "onedaychamp.co.uk",
        "stopblocking.co.uk",
        "nothingthere.co.uk",
    ]

    FAILURE_COOLDOWN_SEC = 30.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._base_pool = list(self.DEFAULT_DOMAINS)
        random.shuffle(self._base_pool)
        self._round_robin_index = 0
        self._failed_domains: Dict[str, float] = {}

    def get_candidate_domains(self, dc_id: int) -> List[str]:
        now = time.monotonic()
        with self._lock:
            healthy = [
                d for d in self._base_pool
                if (now - self._failed_domains.get(d, -1e9)) > self.FAILURE_COOLDOWN_SEC
            ]
            pool = healthy if healthy else list(self._base_pool)
            shift = self._round_robin_index % len(pool)
            self._round_robin_index = (self._round_robin_index + 1) & 0x7FFFFFFF
            return pool[shift:] + pool[:shift]

    def mark_domain_success(self, dc_id: int, domain: str) -> None:
        with self._lock:
            self._failed_domains.pop(domain, None)

    def mark_domain_failure(self, dc_id: int, domain: str) -> None:
        with self._lock:
            self._failed_domains[domain] = time.monotonic()
        ProxyLogger.w(
            f"DC{dc_id} domain {domain} marked failed (cooldown {int(self.FAILURE_COOLDOWN_SEC)}s)"
        )


DomainBalancer = _DomainBalancer()
