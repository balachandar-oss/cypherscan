#!/usr/bin/env python3
"""Unpack Ctf-Ques-Zipped.zip, parse CTF-Ques.txt, and build bench_data/manifest.json."""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

FILENAME_OVERRIDES: dict[str, str] = {
    "bloodred-png-cascade.zip": "bloodred-black-png-cascade.zip",
    "unpaid-carrier.zip": "unpaired-carrier.zip",
    "harvest at end of time.zip": "harvest-at-the-end-of-time.zip",
    "last-good-bots.zip": "last-good-boot.zip",
    "bloodred-elf-guard.zip": "bloodred-black-elf-guard.zip",
    "bloodred-decoy-that-scored.zip": "bloodred-the-decoy-that-scored.zip",
}

_BLOCK_NUM_RE = re.compile(r"^(\d+)\.\s*$")
_SOLVES_RE = re.compile(r"^\d+\s+teams?\s+have\s+solved\s+this$", re.IGNORECASE)
_PAREN_ZIP_RE = re.compile(r"\(([^()]+\.zip)\)", re.IGNORECASE)
_ZIP_LINE_RE = re.compile(r"^([^\s()]+(?:\s+[^\s()]+)*\.zip)$", re.IGNORECASE)
_NOISE_LINES = {
    "·",
    "solved by your team",
    "write it up",
    "brief",
    "attachments",
}


def _resolve_zip_path(repo_root: Path, explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Benchmark zip not found: {path}")
        return path
    for candidate in (
        repo_root / "Ctf-Ques-Zipped.zip",
        repo_root.parent / "Ctf-Ques-Zipped.zip",
    ):
        if candidate.is_file():
            return candidate.resolve()
    raise FileNotFoundError(
        f"Ctf-Ques-Zipped.zip not found in {repo_root} or {repo_root.parent}"
    )


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> list[str]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted_files: list[str] = []
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = PurePosixPath(info.filename.replace("\\", "/"))
            clean_parts = [p for p in rel.parts if p not in ("", ".", "..")]
            if not clean_parts:
                continue
            target = (dest_dir / Path(*clean_parts)).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            extracted_files.append("/".join(clean_parts))
    return sorted(extracted_files)


def _extract_archive_ref(lines: list[str]) -> tuple[str | None, list[str]]:
    if not lines:
        return None, lines
    for idx in range(len(lines) - 1, -1, -1):
        line = lines[idx].strip()
        if not line:
            continue
        paren = _PAREN_ZIP_RE.search(line)
        if paren:
            return paren.group(1).strip(), lines[:idx]
        plain = _ZIP_LINE_RE.match(line)
        if plain:
            return plain.group(1).strip(), lines[:idx]
        break
    return None, lines


def parse_ctf_ques(text: str) -> list[dict[str, Any]]:
    """Parse structured challenge entries from CTF-Ques.txt."""
    sections: list[tuple[int, list[str]]] = []
    current_id: int | None = None
    current_lines: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        m = _BLOCK_NUM_RE.match(line)
        if m:
            if current_id is not None and any(x for x in current_lines):
                sections.append((current_id, current_lines))
            current_id = int(m.group(1))
            current_lines = []
        elif current_id is not None:
            current_lines.append(line)

    if current_id is not None and any(x for x in current_lines):
        sections.append((current_id, current_lines))

    parsed: list[dict[str, Any]] = []
    for cid, lines in sections:
        non_empty = [ln for ln in lines if ln]
        if len(non_empty) < 2:
            continue
        category = non_empty[0]
        title = non_empty[1]
        body_lines = non_empty[2:]
        raw_archive_ref, body_lines = _extract_archive_ref(body_lines)

        brief_lines: list[str] = []
        for ln in body_lines:
            low = ln.lower()
            if low in _NOISE_LINES or _SOLVES_RE.match(ln):
                continue
            brief_lines.append(ln)

        parsed.append(
            {
                "id": cid,
                "category": category,
                "title": title,
                "brief": "\n".join(brief_lines),
                "raw_archive_ref": raw_archive_ref,
            }
        )
    return parsed


def build_benchmark_dataset(zip_path: Path, out_dir: Path) -> dict[str, Any]:
    """Unpack outer archive and nested challenge zips and write manifest.json."""
    archives_dir = out_dir / "archives"
    challenges_dir = out_dir / "challenges"
    archives_dir.mkdir(parents=True, exist_ok=True)
    challenges_dir.mkdir(parents=True, exist_ok=True)

    txt_path = out_dir / "CTF-Ques.txt"
    extracted_archives: dict[str, Path] = {}

    with zipfile.ZipFile(zip_path, "r") as outer:
        for info in outer.infolist():
            if info.is_dir():
                continue
            base = Path(info.filename.replace("\\", "/")).name
            if base.lower() == "ctf-ques.txt":
                txt_path.write_bytes(outer.read(info))
            elif base.lower().endswith(".zip"):
                target = archives_dir / base
                target.write_bytes(outer.read(info))
                extracted_archives[base] = target

    if not txt_path.is_file():
        raise FileNotFoundError(f"CTF-Ques.txt not found inside {zip_path}")

    entries = parse_ctf_ques(txt_path.read_text(encoding="utf-8", errors="replace"))
    used_archives: set[str] = set()
    manifest_challenges: list[dict[str, Any]] = []

    for entry in entries:
        raw_ref = entry["raw_archive_ref"]
        mapped_name = FILENAME_OVERRIDES.get(raw_ref, raw_ref) if raw_ref else None
        archive_path = extracted_archives.get(mapped_name) if mapped_name else None

        extracted_dir: str | None = None
        files: list[str] = []
        if archive_path is not None:
            used_archives.add(archive_path.name)
            slug = archive_path.stem
            chal_dir = challenges_dir / slug
            files = _safe_extract_zip(archive_path, chal_dir)
            extracted_dir = str(chal_dir)

        manifest_challenges.append(
            {
                **entry,
                "archive_name": mapped_name,
                "archive_path": str(archive_path) if archive_path else None,
                "extracted_dir": extracted_dir,
                "files": files,
            }
        )

    unmatched: list[dict[str, Any]] = []
    for name, archive_path in sorted(extracted_archives.items()):
        if name in used_archives:
            continue
        chal_dir = challenges_dir / archive_path.stem
        files = _safe_extract_zip(archive_path, chal_dir)
        unmatched.append(
            {
                "archive_name": name,
                "archive_path": str(archive_path),
                "extracted_dir": str(chal_dir),
                "files": files,
            }
        )

    manifest = {
        "source_zip": str(zip_path),
        "brief_count": len(manifest_challenges),
        "archive_count": len(extracted_archives),
        "challenges": manifest_challenges,
        "unmatched_archives": unmatched,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare CypherScan CTF benchmark dataset.")
    parser.add_argument("--zip", default=None, help="Path to Ctf-Ques-Zipped.zip")
    parser.add_argument("--out", default=None, help="Output directory (default: bench_data)")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    zip_path = _resolve_zip_path(repo_root, args.zip)
    out_dir = Path(args.out).resolve() if args.out else (repo_root / "bench_data")
    manifest = build_benchmark_dataset(zip_path, out_dir)
    solved_links = sum(1 for c in manifest["challenges"] if c["extracted_dir"] is not None)
    print(
        f"Generated {out_dir / 'manifest.json'}: "
        f"{manifest['brief_count']} briefs, {manifest['archive_count']} archives "
        f"({solved_links} linked, {len(manifest['unmatched_archives'])} unmatched)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
