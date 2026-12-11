from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import re


class ArtifactKind(str, Enum):
    TEXT = "text"
    BYTES = "bytes"
    FILE = "file"
    URL = "url"


def compute_sha256(data: bytes | str) -> str:
    raw = data.encode("utf-8", errors="surrogateescape") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


@dataclass
class Artifact:
    kind: ArtifactKind
    data: bytes | str
    depth: int = 0
    trace: tuple[str, ...] = ()
    source_path: Path | None = None
    label: str = ""
    subtype: str = ""
    sha256: str = ""

    def __post_init__(self) -> None:
        if not self.sha256:
            self.sha256 = compute_sha256(self.data)


@dataclass
class NewArtifact:
    kind: ArtifactKind
    data: bytes | str
    step: str
    source_path: Path | None = None
    label: str = ""
    subtype: str = ""


@dataclass
class Finding:
    plugin: str
    title: str
    detail: str
    severity: str = "info"
    trace: tuple[str, ...] = ()


@dataclass
class SolveContext:
    flag_prefix: str
    flag_patterns: list[re.Pattern[str]]
    temp_dir: Path
    max_depth: int = 7
    verbose: bool = False
    osint_enabled: bool = False
    osint_timeout: float = 5.0
    osint_concurrency: int = 4
    osint_max_depth: int = 2
    osint_cache_dir: Path | None = None
    osint_seen_entities: set[tuple[str, str]] = field(default_factory=set)
    analyzed_scopes: set[str] = field(default_factory=set)


@dataclass
class SolveResult:
    found_flag: str | None
    trace: list[str]
    findings: list[Finding] = field(default_factory=list)
    triage_summaries: list[str] = field(default_factory=list)
    artifacts_processed: int = 0
    elapsed_seconds: float = 0.0
    initial_classification: str = ""
    decoded_answer: str | None = None
    candidate_flag: str | None = None
    candidate_trace: list[str] = field(default_factory=list)
