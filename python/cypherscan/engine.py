from __future__ import annotations

import re
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Sequence

from .classifier import classify_target, detect_magic_subtype
from .models import (
    Artifact,
    ArtifactKind,
    Finding,
    SolveContext,
    SolveResult,
    compute_sha256,
)
from .plugins import default_plugins
from .plugins.base import BasePlugin


_STANDARD_FLAG_PREFIXES = (
    "picoCTF{",
    "flag{",
    "FLAG{",
    "CTF{",
    "BOOT0{",
    "HTB{",
    "THM{",
    "DUCTF{",
    "CSAW{",
    "UIUCTF{",
    "bi0sCTF{",
    "inctf{",
    "SECCON{",
    "corctf{",
    "dice{",
    "lactf{",
    "amateursCTF{",
    "buckeye{",
    "idek{",
    "BCACTF{",
)

_IGNORED_GENERIC_PREFIXES = frozenset({
    "printf",
    "scanf",
    "format",
    "return",
    "struct",
    "class",
    "function",
    "import",
    "from",
    "def",
    "int",
    "str",
    "bytes",
    "dict",
    "set",
    "list",
    "tuple",
    "type",
    "var",
    "let",
    "const",
})

_PLACEHOLDER_BODIES = frozenset({
    "example",
    "placeholder",
    "redacted",
    "your_flag_here",
    "id",
    "<id>",
    "<record_id>",
    "<payload>",
    "<label>",
    "seam_<label>",
    "<scope>_scope",
    "<alpha>_<beta>",
    "id-id-id-id-id-id-id-id",
    "...",
})

_GENERIC_FLAG_RE = re.compile(
    r"\b(?!(?i:"
    + "|".join(sorted(_IGNORED_GENERIC_PREFIXES))
    + r")\{)[A-Za-z][A-Za-z0-9_-]{1,18}\{(?!(?i:"
    + "|".join(sorted(_PLACEHOLDER_BODIES))
    + r")\})[A-Za-z0-9_@!?$+-]{4,100}\}"
)


_ENGLISH_CHAR_WEIGHTS: dict[str, float] = {
    "e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
    "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "c": 2.8,
    "u": 2.8, "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0,
    "p": 1.9, "b": 1.5, "v": 1.0, "k": 0.8, "j": 0.3, "x": 0.3,
    "q": 0.3, "z": 0.3, "_": 2.0,
}


def _flag_english_score(candidate: str) -> float:
    body = candidate.split("{", 1)[-1].rstrip("}")
    if not body:
        return 0.0
    total = sum(_ENGLISH_CHAR_WEIGHTS.get(ch.lower(), 0.5) for ch in body)
    return total / len(body)


def _score_decoded_candidate(text: str, trace: tuple[str, ...]) -> float | None:
    stripped = text.strip()
    if not stripped or len(stripped) < 3 or len(stripped) > 120 or "\n" in stripped:
        return None
    low = stripped.lower()
    if low.startswith(("http://", "https://", "<!doctype", "<html", "<?xml", "{", "[")):
        return None
    if not all(32 <= ord(ch) <= 126 for ch in stripped):
        return None
    alnum_count = sum(1 for ch in stripped if ch.isalnum())
    if alnum_count < 3 or (alnum_count / len(stripped)) < 0.65:
        return None

    last_step = trace[-1] if trace else ""
    if last_step.startswith(("stego:", "z3:", "rsa:")):
        priority = 100.0
    elif last_step.startswith(("rust:xor(", "rust:repeating_xor(", "pcap:dns_exfil", "osint:exif_metadata", "osint:dns_txt")):
        priority = 80.0
    elif last_step in ("base64", "base64url", "base32", "base58", "hex", "morse", "binary", "rot13"):
        priority = 60.0
    elif last_step.startswith(("rust:caesar(", "zip:extract(", "gzip:decompress(")):
        priority = 40.0
    else:
        return None

    # Prefer uppercase/original non-duplicate strings slightly over lowercased duplicates
    case_bonus = 0.5 if any(ch.isupper() for ch in stripped) else 0.0
    return priority + _flag_english_score(stripped) + case_bonus


def _format_candidate_flag(answer: str, flag_prefix: str) -> str:
    prefix = flag_prefix if flag_prefix.endswith("{") else f"{flag_prefix}{{"
    body = re.sub(r"\s+", "_", answer.strip().lower())
    return f"{prefix}{body}}}"


def _is_valid_generic_flag(candidate: str) -> bool:
    if "{" not in candidate or not candidate.endswith("}"):
        return False
    prefix, rest = candidate.split("{", 1)
    body = rest[:-1]
    if prefix.lower() in _IGNORED_GENERIC_PREFIXES:
        return False
    if body.lower() in _PLACEHOLDER_BODIES:
        return False
    return True


def build_flag_patterns(flag_prefix: str = "flag{") -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    seen_exprs: set[str] = set()

    def _add(expr: str) -> None:
        if expr not in seen_exprs:
            seen_exprs.add(expr)
            patterns.append(re.compile(expr))

    if flag_prefix:
        escaped = re.escape(flag_prefix)
        if flag_prefix.endswith("{"):
            _add(rf"{escaped}[^}}\s\x00-\x1f]{{1,256}}\}}")
        else:
            _add(rf"{escaped}\{{[^}}\s\x00-\x1f]{{1,256}}\}}")

    for standard in _STANDARD_FLAG_PREFIXES:
        _add(rf"\b{re.escape(standard)}[^}}\s\x00-\x1f]{{1,256}}\}}")

    patterns.append(_GENERIC_FLAG_RE)
    return patterns


def match_flag(
    payload: bytes | str,
    patterns: Sequence[re.Pattern[str]],
    *,
    allow_generic: bool = True,
) -> str | None:
    text = payload.decode("utf-8", errors="ignore") if isinstance(payload, bytes) else payload
    for pattern in patterns:
        is_generic = pattern is _GENERIC_FLAG_RE
        if is_generic and not allow_generic:
            continue
        for match in pattern.finditer(text):
            candidate = match.group(0)
            body = candidate.split("{", 1)[-1].rstrip("}").lower()
            if body in _PLACEHOLDER_BODIES or (body.startswith("<") and body.endswith(">")):
                continue
            if is_generic and not _is_valid_generic_flag(candidate):
                continue
            return candidate
    return None


class SolverEngine:
    """Breadth-first recursive CTF artifact solver and triage orchestrator."""

    def __init__(
        self,
        flag_prefix: str = "flag{",
        max_depth: int = 7,
        plugins: Sequence[BasePlugin] | None = None,
        on_event: Callable[[str, Any], None] | None = None,
        verbose: bool = False,
        osint_enabled: bool = False,
        osint_timeout: float = 5.0,
        osint_concurrency: int = 4,
        osint_max_depth: int = 2,
        osint_cache_dir: Path | None = None,
    ) -> None:
        self.flag_prefix = flag_prefix
        self.max_depth = max_depth
        self.flag_patterns = build_flag_patterns(flag_prefix)
        self._custom_plugins = plugins is not None
        self.plugins: list[BasePlugin] = list(plugins) if plugins is not None else default_plugins()
        self.on_event = on_event
        self.verbose = verbose
        self.osint_enabled = osint_enabled
        self.osint_timeout = osint_timeout
        self.osint_concurrency = osint_concurrency
        self.osint_max_depth = osint_max_depth
        self.osint_cache_dir = osint_cache_dir

    def _extract_flag(self, text: bytes | str, *, allow_generic: bool = True) -> str | None:
        return match_flag(text, self.flag_patterns, allow_generic=allow_generic)

    def _emit(self, event_type: str, payload: Any) -> None:
        if self.on_event is not None:
            self.on_event(event_type, payload)

    def _initial_artifact(self, target: str | bytes) -> tuple[Artifact, str]:
        if isinstance(target, bytes):
            subtype, desc = detect_magic_subtype(target[:4096])
            return (
                Artifact(
                    kind=ArtifactKind.BYTES,
                    data=target,
                    depth=0,
                    trace=(),
                    label="raw_bytes",
                    subtype=subtype,
                ),
                f"Raw bytes ({desc})",
            )

        classification = classify_target(target)
        if classification.kind == ArtifactKind.FILE:
            path = Path(classification.normalized_target)
            if path.is_dir():
                return (
                    Artifact(
                        kind=ArtifactKind.FILE,
                        data=b"",
                        depth=0,
                        trace=(),
                        source_path=path,
                        label=path.name,
                        subtype="DIRECTORY",
                    ),
                    classification.description,
                )
            raw = path.read_bytes()
            return (
                Artifact(
                    kind=ArtifactKind.FILE,
                    data=raw,
                    depth=0,
                    trace=(),
                    source_path=path,
                    label=path.name,
                    subtype=classification.subtype,
                ),
                classification.description,
            )

        return (
            Artifact(
                kind=classification.kind,
                data=classification.normalized_target,
                depth=0,
                trace=(),
                label=classification.normalized_target[:64],
                subtype=classification.subtype,
            ),
            classification.description,
        )

    def _ordered_plugins(self, target: str | bytes) -> list[BasePlugin]:
        if self._custom_plugins or isinstance(target, bytes):
            return self.plugins
        try:
            cls = classify_target(target)
        except OSError:
            return self.plugins
        rec = cls.recommended_plugins
        if not rec:
            return self.plugins
        rank = {name: idx for idx, name in enumerate(rec)}
        if cls.subtype != "DIRECTORY" and cls.subtype in ("JPEG", "TIFF", "GIF") and "osint" in rank and "forensics" in rank and rank["osint"] > rank["forensics"]:
            rank["osint"], rank["forensics"] = rank["forensics"], rank["osint"]
        return sorted(
            self.plugins,
            key=lambda p: rank.get(p.name, len(rec) + self.plugins.index(p)),
        )

    def solve(self, target: str | bytes) -> SolveResult:
        started = time.perf_counter()
        findings: list[Finding] = []
        triage_summaries: list[str] = []
        artifacts_processed = 0
        run_plugins = self._ordered_plugins(target)

        with tempfile.TemporaryDirectory(prefix="cypherscan_") as tmp_name:
            ctx = SolveContext(
                flag_prefix=self.flag_prefix,
                flag_patterns=self.flag_patterns,
                temp_dir=Path(tmp_name),
                max_depth=self.max_depth,
                verbose=self.verbose,
                osint_enabled=self.osint_enabled,
                osint_timeout=self.osint_timeout,
                osint_concurrency=self.osint_concurrency,
                osint_max_depth=self.osint_max_depth,
                osint_cache_dir=self.osint_cache_dir,
            )

            initial_artifact, initial_desc = self._initial_artifact(target)
            self._emit("classified", initial_desc)

            fallback_flag: tuple[float, str, list[str], str] | None = None
            best_decoded: tuple[float, str, list[str]] | None = None

            # Check initial input for a direct flag match before running plugins
            if initial_artifact.kind in (ArtifactKind.TEXT, ArtifactKind.BYTES):
                direct_hit = self._extract_flag(initial_artifact.data, allow_generic=False)
                if direct_hit:
                    flag_finding = Finding(
                        plugin="engine",
                        title="Flag Captured",
                        detail=direct_hit,
                        severity="flag",
                        trace=("direct",),
                    )
                    findings.append(flag_finding)
                    self._emit("finding", flag_finding)
                    return SolveResult(
                        found_flag=direct_hit,
                        trace=["direct"],
                        findings=findings,
                        triage_summaries=triage_summaries,
                        artifacts_processed=1,
                        elapsed_seconds=time.perf_counter() - started,
                        initial_classification=initial_desc,
                    )
                generic_direct = self._extract_flag(initial_artifact.data, allow_generic=True)
                if generic_direct:
                    fallback_flag = (
                        _flag_english_score(generic_direct),
                        generic_direct,
                        ["direct"],
                        "engine",
                    )

            initial_artifacts: list[Artifact] = []
            if initial_artifact.subtype == "DIRECTORY" and initial_artifact.source_path is not None:
                for p in sorted(initial_artifact.source_path.rglob("*")):
                    if not p.is_file():
                        continue
                    low_name = p.name.lower()
                    if low_name.startswith("readme") or low_name in ("brief.md", "sha256sums"):
                        continue
                    try:
                        if p.stat().st_size > 16 * 1024 * 1024:
                            continue
                        raw = p.read_bytes()
                    except OSError:
                        continue
                    sub, _ = detect_magic_subtype(raw[:4096])
                    initial_artifacts.append(
                        Artifact(
                            kind=ArtifactKind.FILE,
                            data=raw,
                            depth=0,
                            trace=(),
                            source_path=p,
                            label=p.name,
                            subtype=sub,
                        )
                    )
            else:
                initial_artifacts.append(initial_artifact)

            queue: deque[Artifact] = deque(initial_artifacts)
            seen_hashes: set[str] = {a.sha256 for a in initial_artifacts}

            while queue:
                current = queue.popleft()
                artifacts_processed += 1
                self._emit("processing", current)

                for plugin in run_plugins:
                    if not plugin.can_handle(current):
                        continue

                    try:
                        output = plugin.run(current, ctx)
                    except Exception as exc:
                        err_finding = Finding(
                            plugin=plugin.name,
                            title=f"{plugin.name} error",
                            detail=str(exc),
                            severity="info",
                            trace=current.trace,
                        )
                        findings.append(err_finding)
                        self._emit("finding", err_finding)
                        continue

                    if output.summary:
                        triage_summaries.append(output.summary)
                        self._emit("summary", output.summary)

                    for finding in output.findings:
                        if not finding.trace:
                            finding.trace = current.trace
                        findings.append(finding)
                        self._emit("finding", finding)

                    for new_art in output.artifacts:
                        child_trace = (*current.trace, new_art.step)
                        is_post_cipher = any(
                            s.startswith((
                                "rust:", "rsa:", "z3:", "stego:", "pcap:", "osint:",
                                "zip:", "gzip:", "rol_", "ror_", "logic_audit:",
                                "vm:", "elf:", "lcg:", "nbx2:", "parity:",
                            ))
                            for s in child_trace
                        )

                        # Check explicit/standard flag prefixes immediately
                        flag_hit = self._extract_flag(new_art.data, allow_generic=False)
                        if not flag_hit and is_post_cipher and fallback_flag is None:
                            flag_hit = self._extract_flag(new_art.data, allow_generic=True)

                        if flag_hit:
                            flag_finding = Finding(
                                plugin=plugin.name,
                                title="Flag Captured",
                                detail=flag_hit,
                                severity="flag",
                                trace=child_trace,
                            )
                            findings.append(flag_finding)
                            self._emit("finding", flag_finding)
                            return SolveResult(
                                found_flag=flag_hit,
                                trace=list(child_trace),
                                findings=findings,
                                triage_summaries=triage_summaries,
                                artifacts_processed=artifacts_processed,
                                elapsed_seconds=time.perf_counter() - started,
                                initial_classification=initial_desc,
                            )

                        generic_hit = self._extract_flag(new_art.data, allow_generic=True)
                        if generic_hit:
                            cand_score = _flag_english_score(generic_hit)
                            if fallback_flag is None or (is_post_cipher and cand_score > fallback_flag[0]):
                                fallback_flag = (
                                    cand_score,
                                    generic_hit,
                                    list(child_trace),
                                    plugin.name,
                                )

                        if isinstance(new_art.data, str):
                            cand_rank = _score_decoded_candidate(new_art.data, child_trace)
                            if cand_rank is not None and (best_decoded is None or cand_rank > best_decoded[0]):
                                best_decoded = (cand_rank, new_art.data.strip(), list(child_trace))

                        if current.depth + 1 > self.max_depth:
                            continue

                        child_hash = compute_sha256(new_art.data)
                        if child_hash in seen_hashes:
                            continue
                        seen_hashes.add(child_hash)

                        child = Artifact(
                            kind=new_art.kind,
                            data=new_art.data,
                            depth=current.depth + 1,
                            trace=child_trace,
                            source_path=new_art.source_path,
                            label=new_art.label or new_art.step,
                            subtype=new_art.subtype,
                            sha256=child_hash,
                        )
                        queue.append(child)
                        self._emit("artifact", child)

        if fallback_flag is not None:
            _, fb_flag, fb_trace, fb_plugin = fallback_flag
            flag_finding = Finding(
                plugin=fb_plugin,
                title="Flag Captured",
                detail=fb_flag,
                severity="flag",
                trace=tuple(fb_trace),
            )
            findings.append(flag_finding)
            self._emit("finding", flag_finding)
            return SolveResult(
                found_flag=fb_flag,
                trace=fb_trace,
                findings=findings,
                triage_summaries=triage_summaries,
                artifacts_processed=artifacts_processed,
                elapsed_seconds=time.perf_counter() - started,
                initial_classification=initial_desc,
            )

        decoded_ans = best_decoded[1] if best_decoded is not None else None
        cand_flag = _format_candidate_flag(decoded_ans, self.flag_prefix) if decoded_ans else None
        cand_trace = best_decoded[2] if best_decoded is not None else []

        return SolveResult(
            found_flag=None,
            trace=[],
            findings=findings,
            triage_summaries=triage_summaries,
            artifacts_processed=artifacts_processed,
            elapsed_seconds=time.perf_counter() - started,
            initial_classification=initial_desc,
            decoded_answer=decoded_ans,
            candidate_flag=cand_flag,
            candidate_trace=cand_trace,
        )
