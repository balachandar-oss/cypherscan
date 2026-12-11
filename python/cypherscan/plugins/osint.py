from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from ..osint_pipeline import (
    DEFAULT_OSINT_CACHE_DIR,
    HostRateLimiter,
    OsintCache,
    OsintEntity,
    extract_entities,
    is_ignored_domain as _is_ignored_domain,
)
from .base import BasePlugin, PluginOutput

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]

_IMAGE_SUBTYPES = {"PNG", "JPEG", "WEBP", "TIFF", "GIF", "BMP"}
_IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"}

_EXIF_TEXT_TAGS: dict[int, str] = {
    0x010E: "ImageDescription",
    0x0131: "Software",
    0x013B: "Artist",
    0x8298: "Copyright",
    0x9003: "DateTimeOriginal",
    0x9286: "UserComment",
}

_SKIP_INFO_KEYS = {
    "icc_profile",
    "exif",
    "xmp",
    "dpi",
    "jfif",
    "jfif_version",
    "jfif_unit",
    "jfif_density",
    "transparency",
    "gamma",
    "chromaticity",
    "srgb",
    "compression",
    "interlace",
    "loop",
    "duration",
}

_XMP_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>|<rdf:RDF\b.*?</rdf:RDF>", re.DOTALL)
_XML_TEXT_RE = re.compile(r">([^<]{3,512})<")

_INTERESTING_HTTP_HEADERS = (
    "server",
    "x-powered-by",
    "x-flag",
    "x-ctf-flag",
    "x-secret",
    "location",
    "via",
)


def _decode_exif_value(tag_name: str, val: Any) -> str:
    if isinstance(val, bytes):
        raw = val
        if tag_name == "UserComment" and len(raw) >= 8:
            prefix = raw[:8]
            body = raw[8:]
            if prefix.startswith(b"UNICODE"):
                for enc in ("utf-16-le", "utf-16-be", "utf-8"):
                    try:
                        return body.decode(enc).strip("\x00 \r\n\t")
                    except UnicodeDecodeError:
                        continue
            elif prefix.startswith((b"ASCII", b"JIS")) or prefix == b"\x00" * 8:
                raw = body
        return raw.decode("utf-8", errors="ignore").strip("\x00 \r\n\t")
    return str(val).strip("\x00 \r\n\t")


def _ratio_to_float(val: Any) -> float:
    if isinstance(val, tuple) and len(val) == 2:
        num, den = val
        return float(num) / float(den) if den else 0.0
    if hasattr(val, "numerator") and hasattr(val, "denominator"):
        return float(val.numerator) / float(val.denominator) if val.denominator else 0.0
    return float(val)


def _dms_to_decimal(dms: Any, ref: Any) -> float | None:
    if not isinstance(dms, (tuple, list)) or len(dms) < 3:
        return None
    try:
        deg = _ratio_to_float(dms[0])
        minutes = _ratio_to_float(dms[1])
        seconds = _ratio_to_float(dms[2])
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    decimal = deg + (minutes / 60.0) + (seconds / 3600.0)
    ref_str = (
        ref.decode("ascii", errors="ignore").strip()
        if isinstance(ref, bytes)
        else str(ref).strip()
    ).upper()
    if ref_str in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def _extract_jpeg_com_markers(raw: bytes) -> list[str]:
    comments: list[str] = []
    if not raw.startswith(b"\xff\xd8"):
        return comments
    pos = 2
    limit = min(len(raw), 524_288)
    while pos + 4 <= limit:
        if raw[pos] != 0xFF:
            break
        marker = raw[pos + 1]
        pos += 2
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xDA:  # Start of Scan
            break
        seg_len = int.from_bytes(raw[pos : pos + 2], "big")
        if seg_len < 2 or pos + seg_len > limit:
            break
        if marker == 0xFE:  # COM marker
            txt = raw[pos + 2 : pos + seg_len].decode("utf-8", errors="ignore").strip("\x00 \r\n\t")
            if txt:
                comments.append(txt)
        pos += seg_len
    return comments


def _is_printable_text(raw: bytes) -> str | None:
    if not raw or len(raw) > 65_536:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if decoded and (printable / len(decoded)) >= 0.85:
        return decoded
    return None


def _parse_retry_after(header_val: str | None) -> float | None:
    if not header_val:
        return None
    try:
        return max(0.0, float(header_val.strip()))
    except ValueError:
        return None


class OsintPlugin(BasePlugin):
    """Modular OSINT entity extractor, cache/rate-limit guard, and opt-in network enricher."""

    name = "osint"
    priority = 45

    def __init__(self) -> None:
        self._rate_limiter = HostRateLimiter()
        self._caches: dict[Path, OsintCache] = {}
        self._cache_lock = threading.Lock()

    def _get_cache(self, ctx: SolveContext) -> OsintCache:
        cache_dir = ctx.osint_cache_dir or DEFAULT_OSINT_CACHE_DIR
        with self._cache_lock:
            cache = self._caches.get(cache_dir)
            if cache is None:
                cache = OsintCache(cache_dir)
                self._caches[cache_dir] = cache
            return cache

    @staticmethod
    def _is_image_or_binary(artifact: Artifact, raw: bytes) -> bool:
        if artifact.subtype in _IMAGE_SUBTYPES or artifact.subtype == "BINARY":
            return True
        if artifact.source_path and artifact.source_path.suffix.lower() in _IMAGE_SUFFIXES:
            return True
        return any(
            raw.startswith(m)
            for m in (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF8", b"II*\x00", b"MM\x00*")
        ) or (raw[:4] == b"RIFF" and raw[8:12] == b"WEBP")

    def can_handle(self, artifact: Artifact) -> bool:
        osint_hops = sum(1 for s in artifact.trace if s.startswith("osint:"))
        if osint_hops >= 5:
            return False

        if artifact.kind in (ArtifactKind.FILE, ArtifactKind.BYTES):
            raw = artifact.data if isinstance(artifact.data, bytes) else b""
            if not raw:
                return False
            return self._is_image_or_binary(artifact, raw) or _is_printable_text(raw) is not None

        if artifact.kind == ArtifactKind.URL:
            return True

        if artifact.kind == ArtifactKind.TEXT and isinstance(artifact.data, str):
            return len(artifact.data) <= 65_536

        return False

    def _inspect_image_metadata(self, raw: bytes, out: PluginOutput) -> list[str]:
        emitted_texts: list[str] = []
        seen: set[str] = set()

        def _emit_meta(label: str, text: str) -> None:
            cleaned = text.strip()
            if not cleaned or cleaned in seen:
                return
            seen.add(cleaned)
            emitted_texts.append(cleaned)
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title=f"Metadata ({label})",
                    detail=cleaned[:200],
                    severity="info",
                )
            )
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=cleaned,
                    step="osint:exif_metadata",
                    label=f"exif:{label}",
                )
            )

        if Image is not None:
            try:
                with Image.open(io.BytesIO(raw)) as img:
                    for key, val in (img.info or {}).items():
                        if str(key).lower() in _SKIP_INFO_KEYS:
                            continue
                        if isinstance(val, (str, bytes)):
                            _emit_meta(str(key), _decode_exif_value(str(key), val))

                    exif_flat: dict[int, Any] = {}
                    gps_info: dict[int, Any] | None = None
                    getexif_fn = getattr(img, "getexif", None)
                    if callable(getexif_fn):
                        exif_obj = getexif_fn()
                        if exif_obj:
                            for k, v in exif_obj.items():
                                if k != 0x8825:
                                    exif_flat[k] = v
                            for ifd_id in (0x8769, 0x8825):
                                try:
                                    ifd = exif_obj.get_ifd(ifd_id)
                                    if ifd:
                                        if ifd_id == 0x8825:
                                            gps_info = dict(ifd)
                                            exif_flat[0x8825] = gps_info
                                        else:
                                            for k, v in ifd.items():
                                                exif_flat[k] = v
                                except Exception:
                                    pass

                    priv_getexif = getattr(img, "_getexif", None)
                    if callable(priv_getexif):
                        try:
                            legacy_exif = priv_getexif()
                            if isinstance(legacy_exif, dict):
                                for k, v in legacy_exif.items():
                                    if k == 0x8825 and isinstance(v, dict) and gps_info is None:
                                        gps_info = v
                                        exif_flat[0x8825] = v
                                    elif k != 0x8825:
                                        exif_flat.setdefault(k, v)
                        except Exception:
                            pass

                    for tag_id, tag_name in _EXIF_TEXT_TAGS.items():
                        if tag_id in exif_flat:
                            _emit_meta(tag_name, _decode_exif_value(tag_name, exif_flat[tag_id]))

                    if not isinstance(gps_info, dict):
                        gps_info = exif_flat.get(0x8825) if isinstance(exif_flat.get(0x8825), dict) else None
                    if isinstance(gps_info, dict) and 2 in gps_info and 4 in gps_info:
                        lat = _dms_to_decimal(gps_info.get(2), gps_info.get(1, "N"))
                        lon = _dms_to_decimal(gps_info.get(4), gps_info.get(3, "E"))
                        if lat is not None and lon is not None:
                            maps_url = f"https://maps.google.com/?q={lat:.6f},{lon:.6f}"
                            emitted_texts.append(maps_url)
                            out.findings.append(
                                Finding(
                                    plugin=self.name,
                                    title="EXIF GPS coordinates extracted",
                                    detail=f"({lat:.6f}, {lon:.6f}) — {maps_url}",
                                    severity="medium",
                                )
                            )
            except Exception:
                pass

        for com_txt in _extract_jpeg_com_markers(raw):
            _emit_meta("JPEG_COM", com_txt)

        for xmp_match in _XMP_RE.finditer(raw[:1_048_576]):
            xmp_str = xmp_match.group(0).decode("utf-8", errors="ignore")
            for inner in _XML_TEXT_RE.findall(xmp_str):
                cleaned = inner.strip()
                if cleaned:
                    _emit_meta("XMP", cleaned)

        return emitted_texts

    def _fetch_cached(
        self,
        *,
        cache: OsintCache,
        source: str,
        cache_key: str,
        method: str,
        url: str,
        timeout: float,
        expect: str = "json",
        headers: dict[str, str] | None = None,
        data: dict[str, Any] | None = None,
        ttl_seconds: float = 3600.0,
        warnings: list[str] | None = None,
    ) -> Any:
        hit, cached = cache.get(source, cache_key)
        if hit:
            return cached

        host = (urlparse(url).hostname or source).lower()
        self._rate_limiter.acquire(host)

        try:
            with httpx.Client(
                timeout=timeout,
                follow_redirects=True,
                headers=headers or {"User-Agent": "CypherScan/0.1"},
            ) as client:
                if method.upper() == "POST":
                    resp = client.post(url, data=data)
                else:
                    resp = client.get(url)

            if resp.status_code in (429, 503):
                delay = self._rate_limiter.record_rate_limit(
                    host,
                    _parse_retry_after(resp.headers.get("retry-after")),
                )
                if warnings is not None:
                    warnings.append(f"{source} rate-limited (HTTP {resp.status_code}, backoff {delay:.1f}s)")
                return None

            self._rate_limiter.record_success(host)
            if resp.status_code != 200:
                if expect == "http_meta":
                    result = {"status": resp.status_code, "headers": dict(resp.headers), "text": ""}
                    cache.set(source, cache_key, result, ttl_seconds=ttl_seconds)
                    return result
                return None

            if expect == "json":
                result: Any = resp.json()
            elif expect == "text":
                result = resp.text
            else:
                result = {
                    "status": resp.status_code,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "text": resp.text[:4096],
                }
            cache.set(source, cache_key, result, ttl_seconds=ttl_seconds)
            return result
        except httpx.TimeoutException:
            if warnings is not None:
                warnings.append(f"{source} timed out ({timeout:.1f}s)")
        except (httpx.HTTPError, ValueError, OSError) as exc:
            if warnings is not None:
                warnings.append(f"{source} lookup failed ({exc})")
        return None

    def _enrich_domain(
        self,
        domain: str,
        ctx: SolveContext,
        cache: OsintCache,
        out: PluginOutput,
        warnings: list[str],
    ) -> None:
        clean_domain = domain.strip().lower().rstrip(".")
        if _is_ignored_domain(clean_domain):
            return

        timeout = ctx.osint_timeout

        def _fetch_dns(rtype: str) -> list[str]:
            payload = self._fetch_cached(
                cache=cache,
                source=f"dns_{rtype.lower()}",
                cache_key=clean_domain,
                method="GET",
                url=f"https://dns.google/resolve?name={clean_domain}&type={rtype}",
                timeout=timeout,
                expect="json",
                warnings=warnings,
            )
            if not isinstance(payload, dict):
                return []
            type_codes = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16}
            expected_code = type_codes.get(rtype.upper())
            results: list[str] = []
            for ans in payload.get("Answer") or []:
                if not isinstance(ans, dict):
                    continue
                if expected_code is not None and ans.get("type") != expected_code:
                    continue
                val = str(ans.get("data", "")).strip().strip('"')
                if rtype == "MX" and " " in val:
                    val = val.split()[-1].rstrip(".")
                if val and val not in results:
                    results.append(val)
            return results

        def _fetch_crtsh() -> list[str]:
            rows = self._fetch_cached(
                cache=cache,
                source="crtsh",
                cache_key=clean_domain,
                method="GET",
                url=f"https://crt.sh/?q=%.{clean_domain}&output=json",
                timeout=timeout,
                expect="json",
                warnings=warnings,
            )
            if not isinstance(rows, list):
                return []
            subs: set[str] = set()
            for row in rows[:200]:
                nv = str(row.get("name_value", "")) if isinstance(row, dict) else ""
                for entry in nv.splitlines():
                    host = entry.strip().lstrip("*.").lower()
                    if host and not _is_ignored_domain(host):
                        subs.add(host)
            return sorted(subs)[:30]

        def _fetch_wayback() -> list[str]:
            rows = self._fetch_cached(
                cache=cache,
                source="wayback",
                cache_key=clean_domain,
                method="GET",
                url=(
                    f"https://web.archive.org/cdx/search/cdx"
                    f"?url={clean_domain}/*&output=json&limit=15&fl=original&collapse=urlkey"
                ),
                timeout=timeout,
                expect="json",
                warnings=warnings,
            )
            if isinstance(rows, list) and len(rows) > 1:
                return [str(r[0]) for r in rows[1:] if isinstance(r, list) and r][:15]
            return []

        with ThreadPoolExecutor(max_workers=max(1, min(ctx.osint_concurrency, 6))) as pool:
            futs = {
                "A": pool.submit(_fetch_dns, "A"),
                "AAAA": pool.submit(_fetch_dns, "AAAA"),
                "MX": pool.submit(_fetch_dns, "MX"),
                "TXT": pool.submit(_fetch_dns, "TXT"),
                "crt": pool.submit(_fetch_crtsh),
                "wb": pool.submit(_fetch_wayback),
            }

            a_recs = futs["A"].result()
            aaaa_recs = futs["AAAA"].result()
            ip_recs = a_recs + aaaa_recs
            if ip_recs:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"DNS A/AAAA records ({clean_domain})",
                        detail=", ".join(ip_recs[:8]),
                        severity="info",
                    )
                )
                for ip_val in ip_recs[:6]:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=ip_val, step="osint:dns_ip", label="dns_ip")
                    )

            mx_recs = futs["MX"].result()
            if mx_recs:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"DNS MX records ({clean_domain})",
                        detail=", ".join(mx_recs[:6]),
                        severity="info",
                    )
                )
                for mx_host in mx_recs[:4]:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=mx_host, step="osint:dns_mx", label="dns_mx")
                    )

            txt_recs = futs["TXT"].result()
            if txt_recs:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"DNS TXT records ({clean_domain})",
                        detail=" | ".join(txt_recs[:6]),
                        severity="medium",
                    )
                )
                for txt in txt_recs[:8]:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=txt, step="osint:dns_txt", label="dns_txt")
                    )

            subs = futs["crt"].result()
            if subs:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"crt.sh subdomains ({clean_domain})",
                        detail=", ".join(subs[:12]) + (" ..." if len(subs) > 12 else ""),
                        severity="info",
                    )
                )
                for sub in subs[:5]:
                    if sub != clean_domain:
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=sub, step="osint:crtsh", label="crtsh")
                        )

            archived = futs["wb"].result()
            if archived:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"Wayback archived endpoints ({clean_domain})",
                        detail=" | ".join(archived[:8]),
                        severity="info",
                    )
                )
                for arch_url in archived[:4]:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.URL, data=arch_url, step="osint:wayback", label="wayback")
                    )

    def _enrich_url_metadata(
        self,
        url: str,
        ctx: SolveContext,
        cache: OsintCache,
        out: PluginOutput,
        warnings: list[str],
    ) -> None:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not parsed.scheme.startswith("http") or not host or _is_ignored_domain(host):
            return

        base = f"{parsed.scheme}://{parsed.netloc}"
        timeout = ctx.osint_timeout

        def _fetch_target() -> Any:
            return self._fetch_cached(
                cache=cache,
                source="http_meta",
                cache_key=url,
                method="GET",
                url=url,
                timeout=timeout,
                expect="http_meta",
                warnings=warnings,
            )

        def _fetch_well_known(path: str) -> Any:
            full = f"{base}{path}"
            return self._fetch_cached(
                cache=cache,
                source=f"http_{path.strip('/').replace('/', '_')}",
                cache_key=full,
                method="GET",
                url=full,
                timeout=timeout,
                expect="text",
                warnings=warnings,
            )

        with ThreadPoolExecutor(max_workers=max(1, min(ctx.osint_concurrency, 3))) as pool:
            f_head = pool.submit(_fetch_target)
            f_robots = pool.submit(_fetch_well_known, "/robots.txt")
            f_sec = pool.submit(_fetch_well_known, "/.well-known/security.txt")

            meta = f_head.result()
            if isinstance(meta, dict) and isinstance(meta.get("headers"), dict):
                hdrs = meta["headers"]
                interesting = [
                    f"{k}={hdrs[k]}" for k in _INTERESTING_HTTP_HEADERS if k in hdrs and hdrs[k]
                ]
                if interesting:
                    detail = " | ".join(interesting)[:240]
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title=f"HTTP response headers ({parsed.netloc})",
                            detail=detail,
                            severity="info",
                        )
                    )
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=detail, step="osint:http_headers")
                    )

            for path_label, fut in (("robots.txt", f_robots), ("security.txt", f_sec)):
                body = fut.result()
                if isinstance(body, str) and body.strip() and "<html" not in body.lower()[:200]:
                    snippet = body.strip()[:600]
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title=f"Discovered {path_label} ({parsed.netloc})",
                            detail=snippet[:200],
                            severity="info",
                        )
                    )
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=snippet,
                            step=f"osint:{path_label.replace('.', '_')}",
                        )
                    )

    def _enrich_handle(
        self,
        handle: str,
        ctx: SolveContext,
        cache: OsintCache,
        out: PluginOutput,
        warnings: list[str],
    ) -> None:
        api_headers = {"User-Agent": "CypherScan/0.1", "Accept": "application/json"}
        timeout = ctx.osint_timeout

        def _gh_profile() -> Any:
            return self._fetch_cached(
                cache=cache,
                source="github_profile",
                cache_key=handle,
                method="GET",
                url=f"https://api.github.com/users/{handle}",
                timeout=timeout,
                expect="json",
                headers=api_headers,
                warnings=warnings,
            )

        def _gh_events() -> list[str]:
            events = self._fetch_cached(
                cache=cache,
                source="github_events",
                cache_key=handle,
                method="GET",
                url=f"https://api.github.com/users/{handle}/events/public",
                timeout=timeout,
                expect="json",
                headers=api_headers,
                warnings=warnings,
            )
            emails: list[str] = []
            if isinstance(events, list):
                for ev in events[:20]:
                    commits = (ev.get("payload") or {}).get("commits") or []
                    for commit in commits:
                        email = ((commit or {}).get("author") or {}).get("email")
                        if isinstance(email, str) and "@" in email and email.lower() not in emails:
                            emails.append(email.lower())
            return emails

        def _check_site(platform: str, url: str) -> str | None:
            meta = self._fetch_cached(
                cache=cache,
                source=f"profile_{platform.lower()}",
                cache_key=handle,
                method="GET",
                url=url,
                timeout=timeout,
                expect="http_meta",
                warnings=warnings,
            )
            if isinstance(meta, dict) and meta.get("status") == 200:
                return f"{platform}: {url}"
            return None

        sites = (
            ("GitHub", f"https://github.com/{handle}"),
            ("GitLab", f"https://gitlab.com/{handle}"),
            ("Reddit", f"https://www.reddit.com/user/{handle}/about.json"),
            ("Linktree", f"https://linktr.ee/{handle}"),
            ("Keybase", f"https://keybase.io/{handle}"),
            ("TryHackMe", f"https://tryhackme.com/p/{handle}"),
        )

        with ThreadPoolExecutor(max_workers=max(1, min(ctx.osint_concurrency, 6))) as pool:
            fut_prof = pool.submit(_gh_profile)
            fut_ev = pool.submit(_gh_events)
            site_futs = [pool.submit(_check_site, plat, u) for plat, u in sites]

            prof = fut_prof.result()
            if isinstance(prof, dict) and prof.get("login"):
                parts = [f"gists={prof.get('public_gists', 0)}"]
                for key in ("bio", "blog", "email", "location"):
                    val = prof.get(key)
                    if val:
                        parts.append(f"{key}={val}")
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=str(val), step=f"osint:github({key})")
                        )
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"GitHub profile (@{handle})",
                        detail=" | ".join(parts),
                        severity="info",
                    )
                )

            commit_emails = fut_ev.result()
            if commit_emails:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"GitHub commit emails (@{handle})",
                        detail=", ".join(commit_emails[:6]),
                        severity="medium",
                    )
                )
                for email in commit_emails[:6]:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=email, step="osint:github_email")
                    )

            found_sites = [hit for hit in (f.result() for f in as_completed(site_futs)) if hit]
            if found_sites:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"Username presence (@{handle})",
                        detail=" | ".join(sorted(found_sites)),
                        severity="info",
                    )
                )

    def _enrich_email(
        self,
        email: str,
        ctx: SolveContext,
        cache: OsintCache,
        out: PluginOutput,
        warnings: list[str],
    ) -> None:
        clean = email.strip().lower()
        if "@" not in clean:
            return
        _, domain = clean.split("@", 1)
        if _is_ignored_domain(domain):
            return

        md5_hex = hashlib.md5(clean.encode("utf-8")).hexdigest()
        data = self._fetch_cached(
            cache=cache,
            source="gravatar",
            cache_key=md5_hex,
            method="GET",
            url=f"https://en.gravatar.com/{md5_hex}.json",
            timeout=ctx.osint_timeout,
            expect="json",
            warnings=warnings,
        )
        if isinstance(data, dict):
            entries = data.get("entry") or []
            if isinstance(entries, list) and entries:
                entry = entries[0]
                disp = entry.get("displayName") or entry.get("preferredUsername") or ""
                about = entry.get("aboutMe") or ""
                accounts = [
                    f"{a.get('shortname')}:{a.get('url')}"
                    for a in (entry.get("accounts") or [])
                    if isinstance(a, dict)
                ]
                detail = " | ".join(x for x in (disp, about, ", ".join(accounts[:5])) if x)
                if detail:
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title=f"Gravatar profile ({clean})",
                            detail=detail[:200],
                            severity="info",
                        )
                    )
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=detail, step="osint:gravatar")
                    )

    def _enrich_ip(
        self,
        ip_str: str,
        ctx: SolveContext,
        cache: OsintCache,
        out: PluginOutput,
        warnings: list[str],
    ) -> None:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            return

        rdns_host: str | None = None
        warn_count_before = len(warnings)
        ptr_payload = self._fetch_cached(
            cache=cache,
            source="dns_ptr",
            cache_key=ip_str,
            method="GET",
            url=f"https://dns.google/resolve?name={ip_obj.reverse_pointer}&type=PTR",
            timeout=ctx.osint_timeout,
            expect="json",
            warnings=warnings,
        )
        if isinstance(ptr_payload, dict):
            for ans in ptr_payload.get("Answer") or []:
                if isinstance(ans, dict) and ans.get("type") == 12 and ans.get("data"):
                    rdns_host = str(ans["data"]).strip().rstrip(".")
                    break

        if not rdns_host and len(warnings) == warn_count_before:
            try:
                rdns_host = socket.gethostbyaddr(ip_str)[0].rstrip(".")
            except OSError:
                rdns_host = None

        asn_info: dict[str, Any] | None = None
        if not ip_obj.is_private:
            raw_ipinfo = self._fetch_cached(
                cache=cache,
                source="ipinfo",
                cache_key=ip_str,
                method="GET",
                url=f"https://ipinfo.io/{ip_str}/json",
                timeout=ctx.osint_timeout,
                expect="json",
                warnings=warnings,
            )
            if isinstance(raw_ipinfo, dict):
                asn_info = raw_ipinfo

        details: list[str] = []
        if rdns_host:
            details.append(f"rdns={rdns_host}")
            if not _is_ignored_domain(rdns_host):
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=rdns_host, step="osint:ip_rdns")
                )
        if isinstance(asn_info, dict):
            for key in ("hostname", "org", "country", "city"):
                val = asn_info.get(key)
                if val:
                    details.append(f"{key}={val}")
            asn_host = str(asn_info.get("hostname") or "").strip().rstrip(".")
            if asn_host and asn_host != rdns_host and not _is_ignored_domain(asn_host):
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=asn_host, step="osint:ip_host")
                )

        if details:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title=f"IP intelligence ({ip_str})",
                    detail=" | ".join(details)[:240],
                    severity="info",
                )
            )

    def _enrich_hash(
        self,
        digest: str,
        ctx: SolveContext,
        cache: OsintCache,
        out: PluginOutput,
        warnings: list[str],
    ) -> None:
        vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
        mb_key = (os.environ.get("MALWAREBAZAAR_API_KEY") or os.environ.get("MB_API_KEY") or "").strip()
        if not vt_key and not mb_key:
            return

        if vt_key:
            vt_data = self._fetch_cached(
                cache=cache,
                source="virustotal",
                cache_key=digest,
                method="GET",
                url=f"https://www.virustotal.com/api/v3/files/{digest}",
                timeout=ctx.osint_timeout,
                expect="json",
                headers={"x-apikey": vt_key, "User-Agent": "CypherScan/0.1"},
                warnings=warnings,
            )
            attrs = ((vt_data or {}).get("data") or {}).get("attributes") if isinstance(vt_data, dict) else None
            if isinstance(attrs, dict):
                stats = attrs.get("last_analysis_stats") or {}
                names = [str(n) for n in (attrs.get("names") or [])[:3]]
                mal = stats.get("malicious", 0)
                detail = f"malicious={mal} | names={', '.join(names)}" if names else f"malicious={mal}"
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"VirusTotal hash intelligence ({digest[:16]}...)",
                        detail=detail,
                        severity="medium" if mal else "info",
                    )
                )
                for n in names:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=n, step="osint:hash_vt")
                    )

        if mb_key:
            mb_data = self._fetch_cached(
                cache=cache,
                source="malwarebazaar",
                cache_key=digest,
                method="POST",
                url="https://mb-api.abuse.ch/api/v1/",
                timeout=ctx.osint_timeout,
                expect="json",
                headers={"Auth-Key": mb_key, "User-Agent": "CypherScan/0.1"},
                data={"query": "get_info", "hash": digest},
                warnings=warnings,
            )
            if isinstance(mb_data, dict) and mb_data.get("query_status") == "ok":
                items = mb_data.get("data") or []
                if isinstance(items, list) and items and isinstance(items[0], dict):
                    item = items[0]
                    sig = item.get("signature") or "unknown"
                    fname = item.get("file_name") or ""
                    detail = f"signature={sig}" + (f" | file={fname}" if fname else "")
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title=f"MalwareBazaar hash intelligence ({digest[:16]}...)",
                            detail=detail,
                            severity="medium",
                        )
                    )
                    if fname:
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=str(fname), step="osint:hash_mb")
                        )

    def _run_network_enrichment(
        self,
        entities: list[OsintEntity],
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        cache = self._get_cache(ctx)
        warnings: list[str] = []

        # Cap entities per artifact turn to keep scan fast and predictable
        counts: dict[str, int] = {}
        limits = {"domain": 3, "url": 2, "handle": 2, "email": 3, "ip": 3, "hash": 3}

        selected: list[OsintEntity] = []
        for ent in entities:
            cap = limits.get(ent.entity_type, 2)
            seen_count = counts.get(ent.entity_type, 0)
            if seen_count >= cap:
                continue
            counts[ent.entity_type] = seen_count + 1
            selected.append(ent)

        for ent in selected:
            if ent.entity_type == "domain":
                self._enrich_domain(ent.value, ctx, cache, out, warnings)
            elif ent.entity_type == "url":
                self._enrich_url_metadata(ent.value, ctx, cache, out, warnings)
            elif ent.entity_type == "handle":
                self._enrich_handle(ent.value, ctx, cache, out, warnings)
            elif ent.entity_type == "email":
                self._enrich_email(ent.value, ctx, cache, out, warnings)
            elif ent.entity_type == "ip":
                self._enrich_ip(ent.value, ctx, cache, out, warnings)
            elif ent.entity_type == "hash":
                self._enrich_hash(ent.value, ctx, cache, out, warnings)

        if warnings:
            unique_warnings: list[str] = []
            for w in warnings:
                if w not in unique_warnings:
                    unique_warnings.append(w)
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="OSINT network warnings",
                    detail=" | ".join(unique_warnings[:5])[:240],
                    severity="info",
                )
            )

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        text_chunks: list[str] = []

        if artifact.kind in (ArtifactKind.FILE, ArtifactKind.BYTES):
            raw = artifact.data if isinstance(artifact.data, bytes) else b""
            if raw:
                if self._is_image_or_binary(artifact, raw):
                    text_chunks.extend(self._inspect_image_metadata(raw, out))
                printable = _is_printable_text(raw)
                if printable:
                    text_chunks.append(printable)
        elif artifact.kind == ArtifactKind.URL:
            url_str = str(artifact.data).strip()
            if url_str:
                text_chunks.append(url_str)
        elif artifact.kind == ArtifactKind.TEXT and isinstance(artifact.data, str):
            stripped = artifact.data.strip()
            if stripped:
                text_chunks.append(stripped)

        if not text_chunks:
            return out

        extracted: list[OsintEntity] = []
        for chunk in text_chunks:
            for ent in extract_entities(chunk):
                key = (ent.entity_type, ent.value)
                if key not in ctx.osint_seen_entities:
                    ctx.osint_seen_entities.add(key)
                    extracted.append(ent)

        if not extracted:
            return out

        grouped: dict[str, list[str]] = {}
        for ent in extracted:
            grouped.setdefault(ent.entity_type, []).append(ent.value)
        summary_parts = [f"{etype}: {', '.join(vals[:4])}" for etype, vals in grouped.items()]
        out.findings.append(
            Finding(
                plugin=self.name,
                title="OSINT entities extracted",
                detail=" | ".join(summary_parts)[:240],
                severity="info",
            )
        )

        osint_hops = sum(1 for step in artifact.trace if step.startswith("osint:"))
        if not ctx.osint_enabled:
            return out
        if osint_hops >= ctx.osint_max_depth:
            return out

        self._run_network_enrichment(extracted, ctx, out)
        return out
