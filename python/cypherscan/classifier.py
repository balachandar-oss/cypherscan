from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .models import ArtifactKind

_URL_RE = re.compile(r"^https?://[^\s]+$", re.IGNORECASE)
_HOST_PORT_RE = re.compile(
    r"^(?:localhost|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3}):\d{1,5}(?:/.*)?$"
)
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_HEX_RE = re.compile(r"^(?:0x)?(?:[0-9a-fA-F]{2}[\s:]*){2,}$")
_BIN_RE = re.compile(r"^(?:[01]{8}[\s]*){2,}$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{4,}$")
_MORSE_RE = re.compile(r"^[.\-/\s]{5,}$")
_EXPLICIT_PATH_PREFIXES = (
    "/mnt/",
    "/home/",
    "/tmp/",
    "/root/",
    "/var/",
    "/etc/",
    "/opt/",
    "/usr/",
    "./",
    "../",
    "~/",
    ".\\",
    "..\\",
    "~\\",
)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_POSIX_PATH_RE = re.compile(r"^/(?!/)[^\s]+$")

MAGIC_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x7fELF", "ELF", "ELF executable/shared object"),
    (b"\x89PNG\r\n\x1a\n", "PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG", "JPEG image"),
    (b"GIF87a", "GIF", "GIF image"),
    (b"GIF89a", "GIF", "GIF image"),
    (b"PK\x03\x04", "ZIP", "ZIP archive"),
    (b"\x1f\x8b", "GZIP", "GZIP compressed data"),
    (b"%PDF", "PDF", "PDF document"),
    (b"\xd4\xc3\xb2\xa1", "PCAP", "PCAP capture (LE)"),
    (b"\xa1\xb2\xc3\xd4", "PCAP", "PCAP capture (BE)"),
    (b"\x4d\x3c\xb2\xa1", "PCAP", "PCAP capture (ns LE)"),
    (b"\xa1\xb2\x3c\x4d", "PCAP", "PCAP capture (ns BE)"),
    (b"\x0a\x0d\x0d\x0a", "PCAP", "PCAPNG capture"),
    (b"BM", "BMP", "BMP image"),
    (b"SQLite format 3\x00", "SQLITE", "SQLite 3 database"),
]

_BRIEF_KEYWORD_RULES: dict[str, tuple[tuple[re.Pattern[str], float], ...]] = {
    "pcap_stego": (
        (re.compile(r"\b(?:lsb|least[- ]significant|steganograph\w*|colour plane|color plane|pixel|pcap|packet)\b", re.I), 4.0),
        (re.compile(r"\b(?:png|wav|morse|audio|repetition code|calibration|majority vote|scan order|carrier)\b", re.I), 2.5),
    ),
    "forensics": (
        (re.compile(r"\b(?:sqlite|wal|write[- ]ahead|nand|flash|inode|journal|block address|carv\w*|crc-?32|nbx2)\b", re.I), 4.0),
        (re.compile(r"\b(?:jpeg|exif|deleted|archive|footer|chunk|webp|mp4|rekey|fragment|snapshot|sealed)\b", re.I), 2.5),
    ),
    "logic_audit": (
        (re.compile(r"\b(?:ledger|balance_after|debit|credit|precedence|revision|prerequisite|withdraw\w*|revoke|delegated authority)\b", re.I), 4.0),
        (re.compile(r"\b(?:receipt|causal|history|state transition|retention|deadline|policy snapshot|audit id|effective time)\b", re.I), 3.0),
        (re.compile(r"\b(?:walk|seam|flip bit|orientation|utterance|narrator|speaker|survey|plate|scheduling|three readers)\b", re.I), 2.5),
    ),
    "binary": (
        (re.compile(r"\b(?:elf|stripped|opcode|bytecode|register vm|disassembl\w*|rotl8|boot rom|rollback|emulator|obfuscated)\b", re.I), 4.0),
        (re.compile(r"\b(?:halt|instruction|registers?\s+r0|memory|executable|decoy check)\b", re.I), 2.5),
    ),
    "crypto": (
        (re.compile(r"\b(?:lcg|linear congruential|modulus|repeating key|gunzip|base64|caesar|rot13|rsa|cipher)\b", re.I), 3.5),
        (re.compile(r"\b(?:xor|hex|sha-?256|key)\b", re.I), 1.5),
    ),
    "rsa_z3": (
        (re.compile(r"\b(?:row_parity|col_parity|diag_parity|anti-diagonal|erasure|erased|corrupted cell|parity)\b", re.I), 4.0),
        (re.compile(r"\b(?:constraint|z3|correlation|classical bound|measurement bas[ei]s|quantum|basis)\b", re.I), 3.0),
    ),
    "osint": (
        (re.compile(r"\b(?:exif|gps|osint|email|domain|handle|username)\b", re.I), 2.0),
    ),
}

_VM_OPCODE_BYTES = {0x10, 0x20, 0x21, 0x30, 0x31, 0x40, 0x50, 0x60, 0x61, 0x70}


def looks_like_file_path(target: str) -> bool:
    stripped = target.strip()
    if not stripped or "\n" in stripped or _URL_RE.match(stripped):
        return False
    if stripped.startswith(_EXPLICIT_PATH_PREFIXES) or _WIN_DRIVE_RE.match(stripped):
        return True
    if _POSIX_PATH_RE.match(stripped) and not _MORSE_RE.match(stripped):
        return "/" in stripped[1:] or "." in stripped[1:]
    return False


@dataclass
class ClassificationResult:
    kind: ArtifactKind
    subtype: str
    normalized_target: str
    description: str
    recommended_plugins: list[str] = field(default_factory=list)
    scores: dict[str, float] = field(default_factory=dict)
    challenge_class: str = ""


def _is_ip_address(value: str) -> bool:
    host = value.split("/", 1)[0].split(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_utf8_text(header: bytes) -> bool:
    if not header or b"\x00" in header:
        return False
    decoded: str | None = None
    for trim in range(min(4, len(header))):
        chunk = header[: len(header) - trim] if trim else header
        try:
            decoded = chunk.decode("utf-8")
            break
        except UnicodeDecodeError as err:
            if err.end < len(chunk):
                return False
    if not decoded:
        return False
    disallowed = sum(
        1
        for ch in decoded
        if ch not in "\t\r\n"
        and unicodedata.category(ch).startswith("C")
        and unicodedata.category(ch) != "Cf"
    )
    return (disallowed / len(decoded)) < 0.02


def detect_magic_subtype(header: bytes) -> tuple[str, str]:
    for magic, subtype, desc in MAGIC_SIGNATURES:
        if header.startswith(magic):
            return subtype, desc
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE":
        return "WAV", "WAV audio"
    if len(header) >= 4 and header[:4] == b"NBX2":
        return "CUSTOM_CONTAINER", "NBX2 custom container"
    if len(header) >= 4 and header[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
        return "SQLITE_WAL", "SQLite Write-Ahead Log"
    if not header:
        return "EMPTY", "Empty file"
    printable = sum(1 for b in header if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable / len(header) >= 0.90 or _is_utf8_text(header):
        return "TEXT", "ASCII/UTF-8 text file"
    return "BINARY", "Raw binary blob"


def classify_text_subtype(text: str) -> tuple[str, str]:
    stripped = text.strip()
    if _JWT_RE.match(stripped):
        return "JWT", "JSON Web Token"
    if _BIN_RE.match(stripped):
        return "BINARY_BITS", "Binary bitstring"
    if _MORSE_RE.match(stripped) and ("." in stripped or "-" in stripped):
        return "MORSE", "Morse code"
    if _HEX_RE.match(stripped):
        return "HEX", "Hexadecimal encoded string"
    if "%" in stripped and re.search(r"%[0-9a-fA-F]{2}", stripped):
        return "URL_ENCODED", "URL-encoded string"
    if _B64_RE.match(stripped) and len(stripped) % 4 == 0:
        return "BASE64", "Base64-like encoded string"
    return "RAW_TEXT", "Plain/encoded text"


def _add_score(scores: dict[str, float], plugin: str, weight: float) -> None:
    scores[plugin] = round(scores.get(plugin, 0.0) + weight, 3)


def _score_brief_text(brief: str | None, scores: dict[str, float]) -> None:
    if not brief:
        return
    for plugin, patterns in _BRIEF_KEYWORD_RULES.items():
        for pat, weight in patterns:
            if pat.search(brief):
                _add_score(scores, plugin, weight)


def _score_text_content(sample: str, filename_low: str, scores: dict[str, float]) -> None:
    low = sample[:4096].lower()
    first_line = low.splitlines()[0] if low.splitlines() else ""

    if filename_low.endswith(".csv") or "," in first_line:
        if all(col in first_line for col in ("debit", "credit", "balance_after")) or (
            "sig" in first_line and "balance" in first_line
        ):
            _add_score(scores, "logic_audit", 9.0)
        elif any(col in first_line for col in ("policy_snapshot", "approver", "authority_note", "decision")) or (
            "time" in first_line and "group" in first_line
        ):
            _add_score(scores, "logic_audit", 8.0)
        elif ("r,c,value" in first_line or "r,parity" in first_line or "c,parity" in first_line or "d,parity" in first_line):
            if "d,parity" in low or "c,parity" in low or "-1" in low:
                _add_score(scores, "rsa_z3", 8.5)
            else:
                _add_score(scores, "rsa_z3", 6.5)
            _add_score(scores, "crypto", 5.0)
        elif any(col in first_line for col in ("opcode", "low2", "witness")) or (
            "bank" in first_line and "operand" in first_line
        ):
            _add_score(scores, "logic_audit", 8.0)
            _add_score(scores, "binary", 4.0)
        elif any(col in first_line for col in ("east_test_x", "north_test_x", "amplitude", "voter")):
            _add_score(scores, "logic_audit", 8.0)
        elif any(tok in filename_low for tok in ("receipt", "receiver", "session", "survey", "register", "ack", "message", "seal", "remnant", "block", "journal", "inode", "checkpoint", "directory")):
            _add_score(scores, "logic_audit", 6.5)
            _add_score(scores, "forensics", 4.5)

    if "rollback_slot_hex=" in low or ("request |" in low and "ack |" in low):
        _add_score(scores, "logic_audit", 8.5)

    if filename_low.endswith((".json", ".jsonl")) or low.lstrip().startswith(("{", "[")):
        if any(k in low for k in ('"requires"', '"withdraws"', '"effective"', '"rules"')):
            _add_score(scores, "logic_audit", 9.0)
        if any(k in low for k in ('"histories"', '"transitions"', '"receipts"')):
            _add_score(scores, "logic_audit", 9.0)
        if any(k in low for k in ('"deadline"', '"decryptable_after"', '"deletion_receipt"')):
            _add_score(scores, "logic_audit", 9.0)
        if any(k in low for k in ('"walks"', '"seams"', '"utterances"', '"basis"', '"outcomes"', '"trials"')):
            _add_score(scores, "logic_audit", 8.5)
        if any(k in low for k in ('"quorum"', '"replacement_journal"', '"dispatch"', '"captures"', '"target_incident"', '"firmware_rev"', '"quorum_round"', '"superseded_rec_commit"', '"ticket"')):
            _add_score(scores, "forensics", 14.0)
            _add_score(scores, "logic_audit", 4.0)

    if "modulus" in low and "x0" in low and "x1" in low:
        _add_score(scores, "crypto", 9.0)
        _add_score(scores, "rsa_z3", 5.0)
    if filename_low.endswith(".b64") or ("xor key" in low and "hex" in low):
        _add_score(scores, "crypto", 6.0)


def _score_file_telemetry(path: Path, header: bytes, scores: dict[str, float]) -> str:
    subtype, _ = detect_magic_subtype(header)
    name_low = path.name.lower()

    if subtype == "ELF":
        _add_score(scores, "binary", 10.0)
        _add_score(scores, "rsa_z3", 3.0)
    elif subtype in ("PNG", "WAV"):
        _add_score(scores, "pcap_stego", 8.5)
        _add_score(scores, "forensics", 4.5)
    elif subtype == "JPEG":
        _add_score(scores, "osint", 8.0)
        _add_score(scores, "forensics", 6.5)
        _add_score(scores, "pcap_stego", 4.0)
    elif subtype in ("PCAP",):
        _add_score(scores, "pcap_stego", 10.0)
        _add_score(scores, "forensics", 4.0)
    elif subtype in ("SQLITE", "SQLITE_WAL", "ZIP", "GZIP", "PDF"):
        _add_score(scores, "forensics", 9.0)
    elif subtype == "CUSTOM_CONTAINER":
        _add_score(scores, "forensics", 9.5)
    elif subtype == "BINARY":
        # Check for small bytecode VM buffers
        if 8 <= len(header) <= 4096 and header[0] in _VM_OPCODE_BYTES and ".bin" in name_low:
            _add_score(scores, "binary", 8.5)
            _add_score(scores, "rsa_z3", 8.0)
        else:
            _add_score(scores, "forensics", 6.5)
            _add_score(scores, "binary", 4.0)
    elif subtype == "TEXT":
        try:
            text_sample = path.read_text(encoding="utf-8", errors="ignore")[:4096]
        except OSError:
            text_sample = header.decode("utf-8", errors="ignore")
        _score_text_content(text_sample, name_low, scores)

    if any(name_low.endswith(ext) for ext in (".raw", ".sqlite", ".acquired", ".wal")) or any(
        tok in name_low for tok in ("eeprom", "page_pool", "nand_chip", "application_transactions")
    ):
        _add_score(scores, "forensics", 12.0)
    if name_low == "boot.txt":
        _add_score(scores, "logic_audit", 6.0)
        _add_score(scores, "binary", 4.5)

    return subtype


def _finalize_routing(
    scores: dict[str, float],
    detected_subtypes: set[str],
    default_class: str,
) -> tuple[list[str], dict[str, float], str]:
    ordered = sorted(
        ((k, round(v, 2)) for k, v in scores.items() if v > 0.0),
        key=lambda kv: (-kv[1], kv[0]),
    )
    recommended = [k for k, _ in ordered]
    clean_scores = {k: v for k, v in ordered}

    top = recommended[0] if recommended else ""
    if "CUSTOM_CONTAINER" in detected_subtypes:
        challenge_class = "CUSTOM_FORMAT"
    elif "ELF" in detected_subtypes:
        challenge_class = "ELF_BINARY"
    elif top == "pcap_stego" and "PNG" in detected_subtypes:
        challenge_class = "PNG_STEGO"
    elif top == "logic_audit":
        challenge_class = "LOGIC_AUDIT"
    elif top == "rsa_z3":
        challenge_class = "CONSTRAINT_PARITY"
    elif top == "binary":
        challenge_class = "VM_REVERSING"
    elif top == "forensics" or (top == "osint" and "forensics" in scores and default_class == "DIRECTORY"):
        challenge_class = "FORENSICS"
    elif top == "crypto":
        challenge_class = "CRYPTO"
    else:
        challenge_class = default_class

    return recommended, clean_scores, challenge_class


def classify_bundle(path: str | Path, brief: str | None = None) -> ClassificationResult:
    """Classify a single file or unpacked challenge directory using telemetry and brief hints."""
    dir_path = Path(path).expanduser()
    scores: dict[str, float] = {}
    detected_subtypes: set[str] = set()

    if dir_path.is_file():
        with dir_path.open("rb") as fh:
            header = fh.read(4096)
        subtype, desc = detect_magic_subtype(header)
        detected_subtypes.add(subtype)
        _score_file_telemetry(dir_path, header, scores)
        _score_brief_text(brief, scores)
        recommended, clean_scores, challenge_class = _finalize_routing(scores, detected_subtypes, subtype)
        return ClassificationResult(
            kind=ArtifactKind.FILE,
            subtype=subtype,
            normalized_target=str(dir_path.resolve()),
            description=f"Local file ({desc})",
            recommended_plugins=recommended,
            scores=clean_scores,
            challenge_class=challenge_class,
        )

    files = sorted(p for p in dir_path.rglob("*") if p.is_file())
    for fp in files[:64]:
        if fp.name.lower().startswith("readme"):
            # README is challenge instructions; score via brief signal at slightly lower weight
            try:
                readme_txt = fp.read_text(encoding="utf-8", errors="ignore")[:4096]
                readme_scores: dict[str, float] = {}
                _score_brief_text(readme_txt, readme_scores)
                for k, v in readme_scores.items():
                    _add_score(scores, k, v * 0.5)
            except OSError:
                pass
            continue
        try:
            with fp.open("rb") as fh:
                header = fh.read(4096)
        except OSError:
            continue
        sub = _score_file_telemetry(fp, header, scores)
        detected_subtypes.add(sub)

    _score_brief_text(brief, scores)
    recommended, clean_scores, challenge_class = _finalize_routing(
        scores, detected_subtypes, "DIRECTORY"
    )
    return ClassificationResult(
        kind=ArtifactKind.FILE,
        subtype="DIRECTORY",
        normalized_target=str(dir_path.resolve()),
        description=f"Challenge directory ({len(files)} files, {challenge_class})",
        recommended_plugins=recommended,
        scores=clean_scores,
        challenge_class=challenge_class,
    )


def classify_target(
    target: str,
    brief: str | None = None,
    *,
    allow_directory: bool = True,
) -> ClassificationResult:
    stripped = target.strip()

    if _URL_RE.match(stripped):
        return ClassificationResult(
            kind=ArtifactKind.URL,
            subtype="HTTP_URL",
            normalized_target=stripped,
            description=f"Web target ({stripped})",
            recommended_plugins=["web", "osint", "crypto"],
            scores={"web": 10.0, "osint": 5.0},
            challenge_class="WEB",
        )

    candidate_path = Path(stripped).expanduser()
    try:
        if candidate_path.is_file():
            return classify_bundle(candidate_path, brief=brief)
        if candidate_path.is_dir():
            if not allow_directory:
                raise IsADirectoryError(f"Target path is not a regular file: {candidate_path}")
            return classify_bundle(candidate_path, brief=brief)
        if candidate_path.exists():
            raise IsADirectoryError(f"Target path is not a regular file: {candidate_path}")
    except OSError as exc:
        if isinstance(exc, IsADirectoryError):
            raise

    if looks_like_file_path(stripped):
        raise FileNotFoundError(f"Input file not found: {candidate_path}")

    if _is_ip_address(stripped) or _HOST_PORT_RE.match(stripped):
        url = f"http://{stripped}"
        return ClassificationResult(
            kind=ArtifactKind.URL,
            subtype="HTTP_URL",
            normalized_target=url,
            description=f"Web/IP target ({url})",
            recommended_plugins=["web", "osint"],
            scores={"web": 9.0, "osint": 5.0},
            challenge_class="WEB",
        )

    subtype, desc = classify_text_subtype(stripped)
    text_scores: dict[str, float] = {"crypto": 5.0}
    _score_text_content(stripped, "", text_scores)
    _score_brief_text(brief, text_scores)
    recommended, clean_scores, challenge_class = _finalize_routing(text_scores, {subtype}, subtype)
    return ClassificationResult(
        kind=ArtifactKind.TEXT,
        subtype=subtype,
        normalized_target=stripped,
        description=f"Text input ({desc})",
        recommended_plugins=recommended,
        scores=clean_scores,
        challenge_class=challenge_class,
    )
