from __future__ import annotations

import base64
import json
import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup, Comment

from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from .base import BasePlugin, PluginOutput

_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*)\b")
_SECRET_RE = re.compile(
    r"""(?:api[_-]?key|secret|token|password|passwd|auth|flag|endpoint)\s*[:=]\s*["']([^"']{4,256})["']""",
    re.IGNORECASE,
)
_ENDPOINT_RE = re.compile(r"""["'](/[a-zA-Z0-9_./-]{2,120})["']""")
_GIT_HEAD_RE = re.compile(r"^(?:ref:\s*refs/|[0-9a-f]{40}\b)", re.IGNORECASE)


def _decode_jwt(token: str) -> tuple[dict | None, dict | None]:
    parts = token.split(".")
    if len(parts) < 2:
        return None, None
    decoded: list[dict | None] = []
    for part in parts[:2]:
        padded = part + "=" * (-len(part) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded).decode("utf-8")
            obj = json.loads(raw)
            decoded.append(obj if isinstance(obj, dict) else None)
        except Exception:
            decoded.append(None)
    return decoded[0], decoded[1]


class WebPlugin(BasePlugin):
    name = "web"

    def can_handle(self, artifact: Artifact) -> bool:
        return artifact.kind == ArtifactKind.URL

    def _inspect_jwts(self, text: str, source: str, out: PluginOutput) -> None:
        for token in set(_JWT_RE.findall(text)):
            hdr, payload = _decode_jwt(token)
            if hdr is None and payload is None:
                continue
            alg = str((hdr or {}).get("alg", "unknown"))
            severity = "high" if alg.lower() == "none" else "info"
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title=f"JWT discovered in {source} (alg={alg})",
                    detail=f"header={json.dumps(hdr)} payload={json.dumps(payload)}",
                    severity=severity,
                )
            )
            if payload is not None:
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=json.dumps(payload),
                        step=f"web:jwt_decode({source})",
                    )
                )

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        target_url = str(artifact.data).strip()
        parsed = urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        headers = {"User-Agent": "CypherScan/0.1"}
        with httpx.Client(timeout=5.0, follow_redirects=True, headers=headers) as client:
            try:
                resp = client.get(target_url)
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="HTTP request failed/timed out",
                        detail=f"{target_url}: {exc}",
                        severity="info",
                    )
                )
                return out

            # 1. Response headers & cookies
            interesting_headers: list[str] = []
            for h_name, h_val in resp.headers.items():
                lower = h_name.lower()
                if lower.startswith("x-") or lower in (
                    "server",
                    "set-cookie",
                    "authorization",
                    "www-authenticate",
                    "location",
                ):
                    interesting_headers.append(f"{h_name}: {h_val}")
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=h_val,
                            step=f"web:header({h_name})",
                        )
                    )
                    self._inspect_jwts(h_val, f"header:{h_name}", out)

            for c_name, c_val in resp.cookies.items():
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=c_val,
                        step=f"web:cookie({c_name})",
                    )
                )
                self._inspect_jwts(c_val, f"cookie:{c_name}", out)

            if interesting_headers:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"HTTP {resp.status_code} response headers",
                        detail=" | ".join(interesting_headers[:8]),
                        severity="info",
                    )
                )

            body = resp.text or ""
            self._inspect_jwts(body, "body", out)
            out.artifacts.append(
                NewArtifact(kind=ArtifactKind.TEXT, data=body, step="web:body")
            )

            # 2. HTML comments & linked JS files
            soup = BeautifulSoup(body, "html.parser")
            comments = [str(c).strip() for c in soup.find_all(string=lambda t: isinstance(t, Comment)) if str(c).strip()]
            if comments:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"HTML comments ({len(comments)})",
                        detail=" | ".join(comments[:5]),
                        severity="info",
                    )
                )
                for c in comments[:20]:
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=c, step="web:html_comment")
                    )
                    for tok in re.findall(r"[A-Za-z0-9+/=_-]{12,}", c):
                        if tok != c:
                            out.artifacts.append(
                                NewArtifact(kind=ArtifactKind.TEXT, data=tok, step="web:html_comment_token")
                            )

            script_srcs: list[str] = []
            for tag in soup.find_all("script", src=True):
                abs_src = urljoin(str(resp.url), str(tag["src"]))
                if urlparse(abs_src).netloc == parsed.netloc and abs_src not in script_srcs:
                    script_srcs.append(abs_src)

            for js_url in script_srcs[:10]:
                try:
                    js_resp = client.get(js_url)
                    if js_resp.status_code >= 400:
                        continue
                    js_text = js_resp.text
                    js_name = urlparse(js_url).path.rsplit("/", 1)[-1] or "script.js"

                    secrets = _SECRET_RE.findall(js_text)
                    endpoints = _ENDPOINT_RE.findall(js_text)
                    self._inspect_jwts(js_text, f"js:{js_name}", out)

                    if secrets or endpoints:
                        out.findings.append(
                            Finding(
                                plugin=self.name,
                                title=f"JS analysis ({js_name})",
                                detail=f"secrets={len(secrets)}, endpoints={endpoints[:6]}",
                                severity="medium" if secrets else "info",
                            )
                        )
                    for secret_val in secrets[:15]:
                        out.artifacts.append(
                            NewArtifact(
                                kind=ArtifactKind.TEXT,
                                data=secret_val,
                                step=f"web:js_secret({js_name})",
                            )
                        )

                    seen_endpoints: set[str] = set()
                    emitted_endpoints = 0
                    for ep in endpoints:
                        if ep.startswith("//"):
                            continue
                        ep_url = urljoin(origin, ep)
                        ep_parsed = urlparse(ep_url)
                        if ep_parsed.scheme != parsed.scheme or ep_parsed.netloc != parsed.netloc:
                            continue
                        if ep_url in seen_endpoints:
                            continue
                        seen_endpoints.add(ep_url)
                        out.artifacts.append(
                            NewArtifact(
                                kind=ArtifactKind.URL,
                                data=ep_url,
                                step=f"web:js_endpoint({ep})",
                            )
                        )
                        emitted_endpoints += 1
                        if emitted_endpoints >= 10:
                            break

                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=js_text,
                            step=f"web:js({js_name})",
                        )
                    )
                except httpx.HTTPError:
                    continue

            is_crawled_subpath = any(
                s.startswith(("web:robots_path(", "web:sitemap_loc", "web:js_endpoint("))
                for s in artifact.trace
            )

            # 3. robots.txt
            if not is_crawled_subpath and not parsed.path.endswith("/robots.txt"):
                try:
                    rob = client.get(f"{origin}/robots.txt")
                    if rob.status_code == 200 and "<html" not in rob.text[:200].lower() and rob.text.strip():
                        out.findings.append(
                            Finding(
                                plugin=self.name,
                                title="robots.txt discovered",
                                detail=" | ".join(rob.text.strip().splitlines()[:8]),
                                severity="info",
                            )
                        )
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=rob.text, step="web:robots.txt")
                        )

                        seen_routes: set[str] = set()
                        emitted_routes = 0
                        for raw_line in rob.text.splitlines():
                            line = raw_line.split("#", 1)[0].strip()
                            m = re.match(r"^(?:Disallow|Allow)\s*:\s*(\S+)", line, re.IGNORECASE)
                            if not m:
                                continue
                            route = m.group(1).rstrip("*")
                            if not route.startswith("/"):
                                continue
                            if route == "/" and parsed.path in ("", "/"):
                                continue
                            if route in seen_routes:
                                continue
                            seen_routes.add(route)
                            out.artifacts.append(
                                NewArtifact(
                                    kind=ArtifactKind.URL,
                                    data=urljoin(origin, route),
                                    step=f"web:robots_path({route})",
                                )
                            )
                            emitted_routes += 1
                            if emitted_routes >= 15:
                                break
                except httpx.HTTPError:
                    pass

            # 4. sitemap.xml
            if not is_crawled_subpath and not parsed.path.endswith("/sitemap.xml"):
                try:
                    smap = client.get(f"{origin}/sitemap.xml")
                    if smap.status_code == 200 and ("<urlset" in smap.text or "<sitemap" in smap.text):
                        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", smap.text)
                        out.findings.append(
                            Finding(
                                plugin=self.name,
                                title="sitemap.xml discovered",
                                detail=f"entries={len(locs)}: {locs[:5]}",
                                severity="info",
                            )
                        )
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=smap.text, step="web:sitemap.xml")
                        )

                        seen_locs: set[str] = set()
                        emitted_locs = 0
                        for loc in locs:
                            abs_loc = urljoin(origin, loc)
                            loc_parsed = urlparse(abs_loc)
                            if loc_parsed.scheme != parsed.scheme or loc_parsed.netloc != parsed.netloc:
                                continue
                            if abs_loc in seen_locs:
                                continue
                            seen_locs.add(abs_loc)
                            out.artifacts.append(
                                NewArtifact(
                                    kind=ArtifactKind.URL,
                                    data=abs_loc,
                                    step="web:sitemap_loc",
                                )
                            )
                            emitted_locs += 1
                            if emitted_locs >= 15:
                                break
                except httpx.HTTPError:
                    pass

            # 5. /.git/HEAD exposure check
            if not is_crawled_subpath and not parsed.path.endswith("/.git/HEAD"):
                try:
                    git_head = client.get(f"{origin}/.git/HEAD")
                    head_txt = git_head.text.strip()
                    if git_head.status_code == 200 and _GIT_HEAD_RE.match(head_txt):
                        out.findings.append(
                            Finding(
                                plugin=self.name,
                                title="Exposed /.git/HEAD",
                                detail=head_txt,
                                severity="high",
                            )
                        )
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=head_txt, step="web:git_head")
                        )
                except httpx.HTTPError:
                    pass

        out.summary = f"Web triage completed for {target_url} ({len(out.findings)} findings)"
        return out
