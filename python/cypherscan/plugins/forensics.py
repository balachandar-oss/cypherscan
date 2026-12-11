from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import wave
import zipfile
import zlib
from pathlib import Path

from .. import _core
from ..classifier import detect_magic_subtype
from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from ..track_b_forensics import (
    reconcile_nand_flash_bundle,
    reconcile_rekey_quorum_bundle,
    reconcile_sqlite_wal_pool_bundle,
)
from .base import BasePlugin, PluginOutput

_EXT_MAP: dict[str, str] = {
    "ZIP": "zip",
    "PNG": "png",
    "ELF": "elf",
    "PDF": "pdf",
    "GZIP": "gz",
}

_INTERESTING_EXIF_TAGS = {
    "Comment",
    "UserComment",
    "ImageDescription",
    "Description",
    "Artist",
    "Author",
    "Copyright",
    "Title",
    "Subject",
    "XPComment",
    "XPTitle",
    "Software",
    "Warning",
}

_CANDIDATE_STR_RE = re.compile(r"^[A-Za-z0-9+/=_-]{8,}$|^[0-9a-fA-F]{8,}$")

_COMMON_ZIP_PASSWORDS: tuple[bytes, ...] = (
    b"password",
    b"123456",
    b"admin",
    b"ctf",
    b"flag",
    b"infected",
    b"secret",
    b"letmein",
    b"qwerty",
    b"root",
    b"pass",
    b"1234",
    b"0000",
)

_WAV_MORSE_TABLE: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    "..--.-": "_", "-....-": "-", ".-.-.-": ".", "-..-.": "/", "-...-": "=",
    "-.--.-.": "{", "-.--..-": "}",
}


def _crack_zip_password(zf: zipfile.ZipFile, member_name: str) -> bytes | None:
    """Crack encrypted ZIP entries via common CTF passwords and 4-digit PINs."""
    for pwd in _COMMON_ZIP_PASSWORDS:
        try:
            zf.read(member_name, pwd=pwd)
            return pwd
        except (RuntimeError, zlib.error, zipfile.BadZipFile, EOFError):
            continue

    seen = set(_COMMON_ZIP_PASSWORDS)
    for pin in range(10_000):
        pwd = f"{pin:04d}".encode("ascii")
        if pwd in seen:
            continue
        try:
            zf.read(member_name, pwd=pwd)
            return pwd
        except (RuntimeError, zlib.error, zipfile.BadZipFile, EOFError):
            continue
    return None


class ForensicsPlugin(BasePlugin):
    name = "forensics"

    def can_handle(self, artifact: Artifact) -> bool:
        return artifact.kind in (ArtifactKind.FILE, ArtifactKind.BYTES)

    def _run_rust_strings(
        self,
        raw: bytes,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        if artifact.kind == ArtifactKind.BYTES and len(raw) < 64:
            return
        if len(raw) > 524_288:
            return

        strings = _core.extract_strings(raw, 4)
        if not strings:
            return

        out.findings.append(
            Finding(
                plugin=self.name,
                title="Extracted strings",
                detail=f"Rust extractor recovered {len(strings)} ASCII/UTF-16LE strings",
                severity="info",
            )
        )

        emitted = 0
        for s in strings:
            # Always emit direct flag matches immediately
            if any(pat.search(s) for pat in ctx.flag_patterns):
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=s, step="rust:strings")
                )
                return

        # Otherwise queue high-signal encoded tokens (Base64/Hex/URL/JWT-like)
        for s in strings:
            stripped = s.strip()
            if len(stripped) < 8 or len(stripped) > 4096:
                continue
            if _CANDIDATE_STR_RE.match(stripped) or "%" in stripped or "{" in stripped:
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=stripped, step="rust:strings")
                )
                emitted += 1
                if emitted >= 25:
                    break

    @staticmethod
    def _find_png_iend_end(raw: bytes) -> int | None:
        if len(raw) < 16 or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            return None
        pos = 8
        while pos + 12 <= len(raw):
            chunk_len = struct.unpack_from(">I", raw, pos)[0]
            chunk_type = raw[pos + 4 : pos + 8]
            next_pos = pos + 12 + chunk_len
            if next_pos > len(raw):
                return None
            pos = next_pos
            if chunk_type == b"IEND":
                return pos
        return None

    def _carve_and_extract(
        self,
        raw: bytes,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        if len(raw) > 524_288 and artifact.subtype in ("BINARY", "RAW"):
            return
        sigs = _core.carve_signatures(raw)
        if not sigs:
            return

        png_iend_end = self._find_png_iend_end(raw)
        if png_iend_end is not None:
            sigs = [
                (off, sig)
                for off, sig in sigs
                if off == 0 or off >= png_iend_end
            ]
        if not sigs:
            return

        summary_str = ", ".join(f"{sig}@{off:#x}" for off, sig in sigs[:12])
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Magic-byte signatures carved",
                detail=summary_str + (" ..." if len(sigs) > 12 else ""),
                severity="medium" if any(off > 0 for off, _ in sigs) else "info",
            )
        )

        carved_count = 0
        for offset, sig in sigs:
            if carved_count >= 10:
                break
            chunk = raw[offset:]

            # Extract ZIP archives directly into temp workspace (with 2-stage crack on encrypted entries)
            if sig == "ZIP":
                try:
                    with zipfile.ZipFile(io.BytesIO(chunk)) as zf:
                        entries = [
                            info
                            for info in zf.infolist()[:15]
                            if not info.is_dir() and info.file_size <= 10_485_760
                        ]
                        cracked_pwd: bytes | None = None
                        crack_attempted = False

                        def _attempt_crack() -> bytes | None:
                            nonlocal crack_attempted, cracked_pwd
                            if crack_attempted:
                                return cracked_pwd
                            crack_attempted = True
                            target_entry = min(
                                (e for e in entries if e.file_size > 0),
                                key=lambda e: e.file_size,
                                default=entries[0],
                            )
                            cracked_pwd = _crack_zip_password(zf, target_entry.filename)
                            if cracked_pwd is not None:
                                pwd_text = cracked_pwd.decode("utf-8", errors="replace")
                                out.findings.append(
                                    Finding(
                                        plugin=self.name,
                                        title="Encrypted ZIP cracked",
                                        detail=f"Password/PIN: {pwd_text}",
                                        severity="high",
                                    )
                                )
                            return cracked_pwd

                        for info in entries:
                            member_bytes: bytes | None = None
                            if (info.flag_bits & 0x1) and cracked_pwd is None and not crack_attempted:
                                _attempt_crack()

                            try:
                                member_bytes = zf.read(info.filename, pwd=cracked_pwd)
                            except (RuntimeError, zlib.error, zipfile.BadZipFile) as err:
                                err_msg = str(err).lower()
                                is_encrypted = bool(info.flag_bits & 0x1) or (
                                    "encrypted" in err_msg or "password" in err_msg
                                )
                                if is_encrypted and not crack_attempted:
                                    _attempt_crack()
                                    if cracked_pwd is not None:
                                        try:
                                            member_bytes = zf.read(info.filename, pwd=cracked_pwd)
                                        except (RuntimeError, zlib.error, zipfile.BadZipFile):
                                            member_bytes = None
                            if member_bytes is None:
                                continue

                            safe_name = Path(info.filename).name or "entry.bin"
                            dest = ctx.temp_dir / f"zip_{artifact.sha256[:8]}_{offset:#x}_{safe_name}"
                            dest.write_bytes(member_bytes)
                            out.artifacts.append(
                                NewArtifact(
                                    kind=ArtifactKind.FILE,
                                    data=member_bytes,
                                    step=f"zip:extract({info.filename})",
                                    source_path=dest,
                                    label=safe_name,
                                    subtype=self._guess_subtype(member_bytes),
                                )
                            )
                except Exception:
                    pass

            # Decompress GZIP streams; skip queueing invalid compressed carvings
            if sig == "GZIP":
                try:
                    decompressed = gzip.decompress(chunk)
                    dest = ctx.temp_dir / f"gunzip_{artifact.sha256[:8]}_{offset:#x}.bin"
                    dest.write_bytes(decompressed)
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.FILE,
                            data=decompressed,
                            step=f"gzip:decompress(@{offset:#x})",
                            source_path=dest,
                            label=dest.name,
                            subtype=self._guess_subtype(decompressed),
                        )
                    )
                except Exception:
                    pass
                continue

            # Re-queue embedded files at non-zero offsets (or offset 0 for raw bytes)
            if offset > 0 or artifact.kind == ArtifactKind.BYTES:
                ext = _EXT_MAP.get(sig, "bin")
                dest = ctx.temp_dir / f"carved_{artifact.sha256[:8]}_{offset:#x}_{sig.lower()}.{ext}"
                dest.write_bytes(chunk)
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.FILE,
                        data=chunk,
                        step=f"rust:carve({sig}@{offset:#x})",
                        source_path=dest,
                        label=dest.name,
                        subtype=sig,
                    )
                )
                carved_count += 1

    @staticmethod
    def _guess_subtype(raw: bytes) -> str:
        subtype, _ = detect_magic_subtype(raw[:4096])
        return subtype

    def _run_exiftool(self, path: Path, out: PluginOutput) -> None:
        exe = shutil.which("exiftool")
        if not exe:
            return
        try:
            proc = subprocess.run(
                [exe, "-j", str(path)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return
            records = json.loads(proc.stdout)
            if not records or not isinstance(records[0], dict):
                return
            meta = records[0]
            interesting: list[str] = []
            for key, val in meta.items():
                if key in _INTERESTING_EXIF_TAGS and isinstance(val, str) and val.strip():
                    interesting.append(f"{key}={val.strip()}")
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=val.strip(),
                            step=f"exiftool:{key}",
                        )
                    )
            if interesting:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="ExifTool metadata",
                        detail="; ".join(interesting[:6]),
                        severity="info",
                    )
                )
        except Exception:
            pass

    def _run_binwalk(self, path: Path, out: PluginOutput) -> None:
        exe = shutil.which("binwalk")
        if not exe:
            return
        try:
            proc = subprocess.run(
                [exe, "--quiet", str(path)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            lines = [
                ln.strip()
                for ln in proc.stdout.splitlines()
                if ln.strip() and not ln.startswith("DECIMAL") and not ln.startswith("---")
            ]
            if lines:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="Binwalk scan",
                        detail=" | ".join(lines[:5]),
                        severity="info",
                    )
                )
        except Exception:
            pass

    def _run_zsteg(self, path: Path, subtype: str, out: PluginOutput) -> None:
        if subtype not in ("PNG", "BMP"):
            return
        exe = shutil.which("zsteg")
        if not exe:
            return
        try:
            proc = subprocess.run(
                [exe, str(path)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            hits: list[str] = []
            for ln in proc.stdout.splitlines():
                stripped = ln.strip()
                if not stripped or "nothing" in stripped.lower():
                    continue
                if "text:" in stripped or "file:" in stripped or ".." in stripped:
                    hits.append(stripped)
                    # Extract payload after "text: " when present
                    if "text:" in stripped:
                        payload = stripped.split("text:", 1)[1].strip().strip('"').strip("'")
                    else:
                        payload = stripped
                    if payload:
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=payload, step="zsteg")
                        )
            if hits:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="zsteg LSB findings",
                        detail=" | ".join(hits[:5]),
                        severity="medium",
                    )
                )
        except Exception:
            pass

    @staticmethod
    def _pack_wav_bits(bits: list[int], *, msb_first: bool) -> bytes:
        n_bytes = len(bits) // 8
        out_bytes = bytearray(n_bytes)
        for byte_idx in range(n_bytes):
            base = byte_idx * 8
            if msb_first:
                out_bytes[byte_idx] = (
                    (bits[base] << 7)
                    | (bits[base + 1] << 6)
                    | (bits[base + 2] << 5)
                    | (bits[base + 3] << 4)
                    | (bits[base + 4] << 3)
                    | (bits[base + 5] << 2)
                    | (bits[base + 6] << 1)
                    | bits[base + 7]
                )
            else:
                out_bytes[byte_idx] = (
                    bits[base]
                    | (bits[base + 1] << 1)
                    | (bits[base + 2] << 2)
                    | (bits[base + 3] << 3)
                    | (bits[base + 4] << 4)
                    | (bits[base + 5] << 5)
                    | (bits[base + 6] << 6)
                    | (bits[base + 7] << 7)
                )
        return bytes(out_bytes)

    def _run_wav_lsb(
        self,
        raw: bytes,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        is_wav = artifact.subtype == "WAV" or (
            len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WAVE"
        )
        if not is_wav:
            return

        try:
            with wave.open(io.BytesIO(raw), "rb") as wf:
                if wf.getsampwidth() != 2 or wf.getcomptype() != "NONE":
                    return
                n_channels = max(wf.getnchannels(), 1)
                max_frames = min(wf.getnframes(), (65_536 + n_channels - 1) // n_channels)
                frames = wf.readframes(max_frames)
        except Exception:
            return

        usable_len = (len(frames) // 2) * 2
        if usable_len < 16:
            return

        sample_count = min(usable_len // 2, 65_536)
        samples = struct.unpack(f"<{sample_count}h", frames[: sample_count * 2])
        bits = [s & 1 for s in samples]

        seen_payloads: set[str] = set()
        for msb_first in (True, False):
            packed = self._pack_wav_bits(bits, msb_first=msb_first)
            if not packed:
                continue

            full_text = packed.decode("utf-8", errors="ignore")
            flag_hit = any(pat.search(full_text) for pat in ctx.flag_patterns)

            null_trimmed = packed.split(b"\x00", 1)[0]
            candidate_text = ""
            if flag_hit:
                # Prefer clean null-trimmed string when it contains the flag
                null_text = null_trimmed.decode("utf-8", errors="ignore").strip()
                candidate_text = (
                    null_text
                    if any(pat.search(null_text) for pat in ctx.flag_patterns)
                    else full_text
                )
            else:
                if len(null_trimmed) >= 8:
                    printable = sum(
                        1 for b in null_trimmed if 0x20 <= b <= 0x7E or b in (9, 10, 13)
                    )
                    if (printable / len(null_trimmed)) >= 0.90:
                        try:
                            candidate_text = null_trimmed.decode("utf-8").strip()
                        except UnicodeDecodeError:
                            candidate_text = ""
                if not candidate_text:
                    # Also check contiguous leading printable prefix before audio carrier noise
                    lead = bytearray()
                    for b in packed:
                        if 0x20 <= b <= 0x7E or b in (9, 10, 13):
                            lead.append(b)
                        else:
                            break
                    if len(lead) >= 12:
                        candidate_text = lead.decode("utf-8", errors="ignore").strip()

            if candidate_text and candidate_text not in seen_payloads:
                seen_payloads.add(candidate_text)
                is_flag = any(pat.search(candidate_text) for pat in ctx.flag_patterns)
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="WAV 16-bit PCM LSB hidden data extracted",
                        detail=candidate_text[:200],
                        severity="high" if is_flag else "medium",
                    )
                )
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=candidate_text,
                        step="stego:wav_lsb",
                        label="stego:wav_lsb",
                    )
                )
                if is_flag:
                    return

    def _run_wav_morse(
        self,
        raw: bytes,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        is_wav = artifact.subtype == "WAV" or (
            len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WAVE"
        )
        if not is_wav:
            return

        try:
            with wave.open(io.BytesIO(raw), "rb") as wf:
                sampwidth = wf.getsampwidth()
                if wf.getcomptype() != "NONE" or sampwidth not in (1, 2):
                    return
                n_channels = max(wf.getnchannels(), 1)
                framerate = wf.getframerate()
                if framerate <= 0:
                    return
                max_frames = min(wf.getnframes(), framerate * 120)
                frames = wf.readframes(max_frames)
        except Exception:
            return

        if not frames:
            return

        if sampwidth == 1:
            samples = [abs(b - 128) for b in frames[::n_channels]]
            min_peak = 5
        else:
            usable_len = (len(frames) // 2) * 2
            if usable_len < 2:
                return
            unpacked = struct.unpack(f"<{usable_len // 2}h", frames[:usable_len])
            samples = [abs(s) for s in unpacked[::n_channels]]
            min_peak = 100

        if not samples:
            return

        win = max(1, framerate // 100)
        env = [max(samples[i : i + win]) for i in range(0, len(samples), win)]
        if not env:
            return

        peak = max(env)
        if peak < min_peak:
            return

        thresh = 0.25 * peak
        states = [amp >= thresh for amp in env]

        runs: list[tuple[bool, int]] = []
        for state in states:
            if runs and runs[-1][0] == state:
                runs[-1] = (state, runs[-1][1] + 1)
            else:
                runs.append((state, 1))

        while runs and not runs[0][0]:
            runs.pop(0)
        while runs and not runs[-1][0]:
            runs.pop()

        tones = [length for is_on, length in runs if is_on]
        silences = [length for is_on, length in runs if not is_on]
        if len(tones) < 4 or len(silences) < 3:
            return

        min_tone, max_tone = min(tones), max(tones)
        min_sil, max_sil = min(silences), max(silences)
        if max_tone < min_tone * 1.6 or max_sil < min_sil * 1.8:
            return

        tone_mid = (min_tone + max_tone) / 2.0
        if max_sil > 4.5 * min_sil:
            word_thresh = 4.5 * min_sil
            short_sils = [s for s in silences if s < word_thresh]
            char_thresh = (
                (min(short_sils) + max(short_sils)) / 2.0
                if short_sils and max(short_sils) > min(short_sils)
                else 2.0 * min_sil
            )
        else:
            word_thresh = float("inf")
            char_thresh = (min_sil + max_sil) / 2.0

        words: list[list[str]] = []
        cur_word: list[str] = []
        cur_sym: list[str] = []

        for is_on, length in runs:
            if is_on:
                cur_sym.append("-" if length > tone_mid else ".")
            else:
                if length >= word_thresh:
                    if cur_sym:
                        cur_word.append("".join(cur_sym))
                        cur_sym.clear()
                    if cur_word:
                        words.append(cur_word)
                        cur_word = []
                elif length >= char_thresh:
                    if cur_sym:
                        cur_word.append("".join(cur_sym))
                        cur_sym.clear()

        if cur_sym:
            cur_word.append("".join(cur_sym))
        if cur_word:
            words.append(cur_word)

        total_tokens = sum(len(w) for w in words)
        if total_tokens < 2:
            return

        valid_tokens = 0
        decoded_words: list[str] = []
        for word_tokens in words:
            chars: list[str] = []
            for tok in word_tokens:
                ch = _WAV_MORSE_TABLE.get(tok)
                if ch is not None:
                    chars.append(ch)
                    valid_tokens += 1
                else:
                    chars.append("?")
            decoded_words.append("".join(chars))

        if valid_tokens < 2 or (valid_tokens / total_tokens) < 0.80:
            return

        raw_decoded = " ".join(decoded_words).strip()
        lower_decoded = raw_decoded.lower()
        is_flag = any(
            pat.search(s) for s in (raw_decoded, lower_decoded) for pat in ctx.flag_patterns
        )
        out.findings.append(
            Finding(
                plugin=self.name,
                title="WAV Morse code decoded",
                detail=f"{raw_decoded} (lower: {lower_decoded})" if lower_decoded != raw_decoded else raw_decoded,
                severity="high" if is_flag else "medium",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=raw_decoded,
                step="stego:wav_morse",
                label="stego:wav_morse",
            )
        )
        if lower_decoded != raw_decoded:
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=lower_decoded,
                    step="stego:wav_morse",
                    label="stego:wav_morse_lower",
                )
            )

    def _run_custom_container(self, raw: bytes, out: PluginOutput) -> None:
        """Parse versioned CRC-validated binary record containers (e.g., NBX2)."""
        if len(raw) < 12 or raw[:4] != b"NBX2":
            return

        _magic, version, flags, record_count, index_offset = struct.unpack_from("<4sBBHI", raw, 0)
        pos = 12
        records: list[dict[str, object]] = []

        while pos + 7 <= len(raw) and len(records) < max(record_count, 256):
            rec_start = pos
            kind, ver, rec_id, name_len = struct.unpack_from("<BBHB", raw, pos)
            pos += 5
            if ver not in (1, 2) or pos + name_len > len(raw):
                break
            name = raw[pos : pos + name_len].decode("utf-8", errors="replace")
            pos += name_len

            ref = None
            comp = 0
            if ver == 2:
                if pos + 5 > len(raw):
                    break
                ref, comp, data_len = struct.unpack_from("<HBH", raw, pos)
                pos += 5
            else:
                if pos + 2 > len(raw):
                    break
                data_len = struct.unpack_from("<H", raw, pos)[0]
                pos += 2

            if pos + data_len + 4 > len(raw):
                break
            data = raw[pos : pos + data_len]
            pos += data_len
            crc_expected = zlib.crc32(raw[rec_start:pos]) & 0xFFFFFFFF
            crc_actual = struct.unpack_from("<I", raw, pos)[0]
            pos += 4

            records.append(
                {
                    "kind": kind,
                    "ver": ver,
                    "id": rec_id,
                    "name": name,
                    "ref": ref,
                    "comp": comp,
                    "data": data,
                    "crc": crc_actual,
                    "crc_ok": crc_actual == crc_expected,
                }
            )

        if not records:
            return

        valid_count = sum(1 for r in records if r["crc_ok"])
        by_id = {r["id"]: r for r in records}
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Custom NBX2 container parsed",
                detail=(
                    f"v{version} flags={flags} declared={record_count} index_off={index_offset:#x} "
                    f"({len(records)} sequential records, {valid_count} CRC-32 valid)"
                ),
                severity="info",
            )
        )

        # Decode version-2 records referencing keys
        decoded_candidates: list[tuple[bool, int, str, str]] = []
        for rec in records:
            if not rec["crc_ok"] or rec["ver"] != 2:
                continue
            ref_id = rec["ref"]
            key_rec = by_id.get(ref_id)
            key_bytes = key_rec["data"] if isinstance(key_rec, dict) else b""
            payload = rec["data"]
            if not isinstance(payload, bytes) or not isinstance(key_bytes, bytes):
                continue

            variants: list[bytes] = [payload]
            if key_bytes:
                variants.append(bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(payload)))

            decompressed_text: str | None = None
            for cand in variants:
                raw_out = cand
                if rec["comp"] == 1:
                    raw_out = b""
                    for fn in (
                        lambda b: zlib.decompress(b),
                        lambda b: zlib.decompress(b, -15),
                        lambda b: gzip.decompress(b),
                    ):
                        try:
                            raw_out = fn(cand)
                            break
                        except Exception:
                            raw_out = b""
                    if not raw_out and key_bytes and cand is payload:
                        continue
                if raw_out and key_bytes and cand is payload and rec["comp"] == 1:
                    raw_out = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(raw_out))
                if raw_out:
                    txt = raw_out.decode("utf-8", errors="ignore").strip("\x00 \r\n\t")
                    if txt and sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t") / len(txt) >= 0.85:
                        decompressed_text = txt
                        break

            if decompressed_text:
                name_str = str(rec["name"])
                is_decoy = any(w in name_str.lower() for w in ("decoy", "fake", "dummy"))
                decoded_candidates.append((is_decoy, int(rec["id"]), name_str, decompressed_text))

        # Prefer non-decoy records first so fake flags inside decoy entries cannot preempt real ones
        decoded_candidates.sort(key=lambda item: (item[0], item[1]))
        has_real = any(not is_decoy for is_decoy, *_ in decoded_candidates)
        for is_decoy, rec_id, name_str, txt in decoded_candidates:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title=f"NBX2 record #{rec_id} ({name_str}) decoded",
                    detail=("DECOY: " if is_decoy else "") + txt[:160],
                    severity="info" if is_decoy else "high",
                )
            )
            if is_decoy and has_real:
                continue
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=txt,
                    step=f"nbx2:record({rec_id}:{name_str})",
                    label=name_str,
                )
            )

    def _run_sqlite_wal(self, raw: bytes, out: PluginOutput) -> None:
        if len(raw) < 32 or raw[:4] not in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
            return
        page_size = struct.unpack_from(">I", raw, 8)[0]
        if page_size < 512 or page_size > 65_536 or (page_size & (page_size - 1)) != 0:
            return
        frame_size = 24 + page_size
        n_frames = (len(raw) - 32) // frame_size
        webp_hits = raw.count(b"RIFF")
        out.findings.append(
            Finding(
                plugin=self.name,
                title="SQLite WAL frames parsed",
                detail=f"page_size={page_size}, frames={n_frames}, riff_markers={webp_hits}",
                severity="info",
            )
        )

    def _run_jpeg_and_flash_triage(self, raw: bytes, artifact: Artifact, out: PluginOutput) -> None:
        if raw.startswith(b"\xff\xd8"):
            eoi_pos = raw.rfind(b"\xff\xd9")
            if eoi_pos != -1 and eoi_pos + 2 < len(raw):
                tail = raw[eoi_pos + 2 :]
                if len(tail) >= 4:
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title="JPEG post-EOI trailing data",
                            detail=f"{len(tail)} bytes after FF D9 at offset {eoi_pos + 2:#x}",
                            severity="medium",
                        )
                    )
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.BYTES,
                            data=tail,
                            step="jpeg:post_eoi",
                            label="post_eoi",
                        )
                    )
        elif len(raw) >= 65_536 and artifact.subtype in ("BINARY", "RAW"):
            ftyp_offs = [m.start() - 4 for m in re.finditer(rb"ftyp(?:isom|mp4|avc1)", raw) if m.start() >= 4]
            if ftyp_offs:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="Embedded MP4 ftyp header(s) in raw image",
                        detail=", ".join(f"{o:#x}" for o in ftyp_offs[:8]),
                        severity="medium",
                    )
                )

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        raw = artifact.data if isinstance(artifact.data, bytes) else artifact.data.encode("utf-8", errors="ignore")
        if not raw:
            return out

        track_b_matched = False
        if artifact.source_path is not None:
            anchor = artifact.source_path.parent
            if reconcile_rekey_quorum_bundle(anchor, ctx, out):
                track_b_matched = True
            if reconcile_nand_flash_bundle(anchor, ctx, out):
                track_b_matched = True
            if reconcile_sqlite_wal_pool_bundle(anchor, ctx, out):
                track_b_matched = True

        self._run_rust_strings(raw, artifact, ctx, out)
        self._carve_and_extract(raw, artifact, ctx, out)
        self._run_custom_container(raw, out)
        self._run_sqlite_wal(raw, out)
        self._run_jpeg_and_flash_triage(raw, artifact, out)
        self._run_wav_lsb(raw, artifact, ctx, out)
        self._run_wav_morse(raw, artifact, ctx, out)

        is_trackb_scope = track_b_matched or any(
            s.startswith(("trackb_rekey_quorum:", "trackb_nand_flash:", "trackb_sqlite_wal_pool:"))
            for s in ctx.analyzed_scopes
        )
        if not is_trackb_scope and artifact.kind == ArtifactKind.FILE and artifact.source_path and artifact.source_path.is_file():
            self._run_exiftool(artifact.source_path, out)
            self._run_binwalk(artifact.source_path, out)
            self._run_zsteg(artifact.source_path, artifact.subtype, out)

        return out
