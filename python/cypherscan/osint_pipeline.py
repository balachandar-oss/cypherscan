from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse, urlunparse

DEFAULT_OSINT_CACHE_DIR = Path.home() / ".cache" / "cypherscan" / "osint"

_EXPLICIT_USER_RE = re.compile(r"(?im)\bosint:user:([A-Za-z0-9_.-]{2,39})\b")
_LABELED_HANDLE_RE = re.compile(r"(?im)\b(?:handle|username)\s*:\s*@?([A-Za-z0-9][A-Za-z0-9_-]{1,38})\b")
_EXPLICIT_EMAIL_RE = re.compile(r"(?im)\bosint:email:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")
_AT_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@([A-Za-z0-9][A-Za-z0-9_-]{1,38})\b(?!\.[A-Za-z]{2,})")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,24}))\b")
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}$")
_DOMAIN_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_@.-])((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![A-Za-z0-9_.-])")
_IPV4_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Za-z:])(\[?[0-9A-Fa-f:]{2,45}\]?)(?![0-9A-Za-z:])")
_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})(?![0-9A-Fa-f])")

_PROFILE_URL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github", re.compile(r"^https?://(?:www\.)?github\.com/([A-Za-z0-9][A-Za-z0-9_-]{1,38})/?(?:[?#].*)?$", re.IGNORECASE)),
    ("gitlab", re.compile(r"^https?://(?:www\.)?gitlab\.com/([A-Za-z0-9_.-]{2,39})/?(?:[?#].*)?$", re.IGNORECASE)),
    ("reddit", re.compile(r"^https?://(?:www\.)?reddit\.com/u(?:ser)?/([A-Za-z0-9_-]{2,39})/?(?:about\.json)?(?:[?#].*)?$", re.IGNORECASE)),
    ("x", re.compile(r"^https?://(?:www\.)?(?:x\.com|twitter\.com)/([A-Za-z0-9_]{2,39})/?(?:[?#].*)?$", re.IGNORECASE)),
    ("linktree", re.compile(r"^https?://(?:www\.)?linktr\.ee/([A-Za-z0-9_.-]{2,39})/?(?:[?#].*)?$", re.IGNORECASE)),
    ("keybase", re.compile(r"^https?://(?:www\.)?keybase\.io/([A-Za-z0-9_]{2,39})/?(?:[?#].*)?$", re.IGNORECASE)),
    ("tryhackme", re.compile(r"^https?://(?:www\.)?tryhackme\.com/p/([A-Za-z0-9_.-]{2,39})/?(?:[?#].*)?$", re.IGNORECASE)),
)

_IGNORED_HANDLES = {
    "media", "import", "keyframes", "charset", "font-face",
    "property", "staticmethod", "classmethod", "dataclass", "pytest", "override",
    "users", "user", "login", "logout", "signup", "register", "explore",
    "search", "about", "settings", "home", "status", "orgs", "org", "api",
    "help", "support", "privacy", "terms", "pricing", "features", "admin",
}

_FILE_EXT_IGNORE = {
    "txt", "py", "js", "json", "xml", "html", "htm", "css", "md", "rs", "toml", "yaml", "yml",
    "png", "jpg", "jpeg", "gif", "bmp", "webp", "tif", "tiff", "svg", "ico",
    "pdf", "zip", "gz", "tar", "xz", "bz2", "7z", "rar",
    "elf", "bin", "out", "pem", "key", "crt", "so", "dll", "exe",
    "pcap", "pcapng", "cap", "db", "sqlite", "wav",
}

_IGNORED_DOMAIN_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".test",
    ".invalid",
    ".ctf",
    ".example",
)


def is_ignored_domain(host: str) -> bool:
    """Return True when a hostname is non-routable, placeholder, an IP, or a file extension."""
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return True
    if clean in {"localhost", "example.com", "example.org", "example.net"}:
        return True
    if clean.endswith(_IGNORED_DOMAIN_SUFFIXES) or clean.endswith(
        (".example.com", ".example.org", ".example.net")
    ):
        return True
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    tld = clean.rsplit(".", 1)[-1]
    if tld in _FILE_EXT_IGNORE:
        return True
    return False


@dataclass(frozen=True)
class OsintEntity:
    """Normalized high-signal OSINT entity extracted from artifact content."""

    entity_type: str  # email | handle | url | domain | ip | hash
    value: str
    source: str = field(default="", compare=False)


def _normalize_url(raw_url: str) -> str | None:
    cleaned = raw_url.strip().rstrip(".,;:!?'\"`)]}")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    normalized = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
    )
    return urlunparse(normalized)


def extract_entities(
    text: str,
    *,
    source: str = "text",
    include_ignored_domains: bool = False,
) -> list[OsintEntity]:
    """Extract, normalize, and deduplicate OSINT entities from arbitrary text."""
    if not text or not text.strip():
        return []

    entities: list[OsintEntity] = []
    seen: set[tuple[str, str]] = set()

    def _add(entity_type: str, value: str) -> None:
        key = (entity_type, value)
        if value and key not in seen:
            seen.add(key)
            entities.append(OsintEntity(entity_type=entity_type, value=value, source=source))

    # 1. URLs (+ hosts and recurring profile handles)
    for match in _URL_RE.finditer(text):
        norm_url = _normalize_url(match.group(0))
        if not norm_url:
            continue
        _add("url", norm_url)

        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if host:
            try:
                ip_obj = ipaddress.ip_address(host)
                _add("ip", ip_obj.compressed)
            except ValueError:
                if include_ignored_domains or not is_ignored_domain(host):
                    _add("domain", host)

        for _plat, pattern in _PROFILE_URL_PATTERNS:
            prof_match = pattern.match(norm_url)
            if prof_match:
                handle = prof_match.group(1).strip().lower()
                if handle not in _IGNORED_HANDLES:
                    _add("handle", handle)

    # 2. Emails (+ their domain)
    for regex in (_EXPLICIT_EMAIL_RE, _EMAIL_RE):
        for match in regex.finditer(text):
            email = match.group(1).strip().lower()
            if "@" not in email:
                continue
            _, domain = email.split("@", 1)
            domain = domain.rstrip(".")
            tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
            if tld in _FILE_EXT_IGNORE:
                continue
            if include_ignored_domains or not is_ignored_domain(domain):
                _add("email", email)
                _add("domain", domain)

    # 3. Handles (@handle, labeled handle:/username:, and explicit osint:user:...)
    for regex in (_EXPLICIT_USER_RE, _LABELED_HANDLE_RE, _AT_HANDLE_RE):
        for match in regex.finditer(text):
            handle = match.group(1).strip().lstrip("@").lower()
            if len(handle) >= 2 and handle not in _IGNORED_HANDLES:
                _add("handle", handle)

    # 4. IPv4 and IPv6 addresses
    for match in _IPV4_RE.finditer(text):
        try:
            ip_obj = ipaddress.ip_address(match.group(1))
            _add("ip", ip_obj.compressed)
        except ValueError:
            continue

    for match in _IPV6_CANDIDATE_RE.finditer(text):
        token = match.group(1).strip("[]")
        if token.count(":") < 2:
            continue
        try:
            ip_obj = ipaddress.ip_address(token)
            if ip_obj.version == 6:
                _add("ip", ip_obj.compressed)
        except ValueError:
            continue

    # 5. Standalone and embedded domains / subdomains
    for match in _DOMAIN_TOKEN_RE.finditer(text):
        dom = match.group(1).strip().lower().rstrip(".")
        if not _DOMAIN_RE.match(dom):
            continue
        if include_ignored_domains or not is_ignored_domain(dom):
            _add("domain", dom)

    # 6. Hashes (MD5=32, SHA1=40, SHA256=64 hex chars)
    for match in _HASH_RE.finditer(text):
        digest = match.group(1).lower()
        if len(set(digest)) <= 2 or digest.isdigit():
            continue
        _add("hash", digest)

    return entities


class OsintCache:
    """Thread-safe local SQLite cache with TTL expiration for OSINT network lookups."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        self.cache_dir = cache_dir or DEFAULT_OSINT_CACHE_DIR
        self.db_path = self.cache_dir / "cache.db"
        self._time = time_fn or time.time
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        if not self._initialized:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS osint_cache (
                    cache_key TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            conn.commit()
            self._initialized = True
        return conn

    @staticmethod
    def _make_key(source: str, key: str) -> str:
        return f"{source}:{key}"

    def get(self, source: str, key: str) -> tuple[bool, Any]:
        """Return `(hit, value)` for a cached lookup, honoring TTL expiration."""
        cache_key = self._make_key(source, key)
        now = self._time()
        with self._lock:
            try:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT payload, expires_at FROM osint_cache WHERE cache_key = ?",
                        (cache_key,),
                    ).fetchone()
                    if row is None:
                        return False, None
                    payload_raw, expires_at = row
                    if float(expires_at) <= now:
                        conn.execute("DELETE FROM osint_cache WHERE cache_key = ?", (cache_key,))
                        conn.commit()
                        return False, None
                    return True, json.loads(payload_raw)
            except (sqlite3.Error, ValueError, OSError):
                return False, None

    def set(self, source: str, key: str, value: Any, ttl_seconds: float = 3600.0) -> None:
        """Persist a JSON-serializable lookup result with a TTL."""
        cache_key = self._make_key(source, key)
        expires_at = self._time() + max(0.0, ttl_seconds)
        with self._lock:
            try:
                payload_raw = json.dumps(value)
                with self._connect() as conn:
                    conn.execute(
                        """
                        INSERT INTO osint_cache (cache_key, source, payload, expires_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(cache_key) DO UPDATE SET
                            source = excluded.source,
                            payload = excluded.payload,
                            expires_at = excluded.expires_at
                        """,
                        (cache_key, source, payload_raw, expires_at),
                    )
                    conn.commit()
            except (sqlite3.Error, TypeError, ValueError, OSError):
                pass


class HostRateLimiter:
    """Per-host/source pacing and HTTP 429/503 exponential backoff guardrails."""

    def __init__(
        self,
        *,
        min_interval: float = 0.15,
        base_backoff: float = 1.0,
        max_backoff: float = 30.0,
        monotonic_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self.min_interval = max(0.0, min_interval)
        self.base_backoff = max(0.05, base_backoff)
        self.max_backoff = max(self.base_backoff, max_backoff)
        self._monotonic = monotonic_fn or time.monotonic
        self._sleep = sleep_fn or time.sleep
        self._lock = threading.Lock()
        self._next_allowed: dict[str, float] = {}
        self._failures: dict[str, int] = {}

    def acquire(self, key: str) -> None:
        """Reserve the next request slot for `key`, sleeping if pacing or backoff is active."""
        wait_for = 0.0
        with self._lock:
            now = self._monotonic()
            allowed_at = self._next_allowed.get(key, now)
            slot = max(now, allowed_at)
            wait_for = max(0.0, slot - now)
            self._next_allowed[key] = slot + self.min_interval
        if wait_for > 0:
            self._sleep(wait_for)

    def record_success(self, key: str) -> None:
        """Reset failure backoff state after a successful response."""
        with self._lock:
            self._failures.pop(key, None)

    def record_rate_limit(self, key: str, retry_after: float | None = None) -> float:
        """Apply exponential or Retry-After backoff for HTTP 429/503 responses."""
        with self._lock:
            failures = self._failures.get(key, 0) + 1
            self._failures[key] = failures
            computed = min(self.max_backoff, self.base_backoff * (2 ** (failures - 1)))
            delay = max(computed, float(retry_after)) if retry_after is not None else computed
            now = self._monotonic()
            self._next_allowed[key] = max(self._next_allowed.get(key, now), now + delay)
            return delay

    def cooldown_remaining(self, key: str) -> float:
        """Return remaining backoff/cooldown seconds for `key`."""
        with self._lock:
            now = self._monotonic()
            return max(0.0, self._next_allowed.get(key, now) - now)
