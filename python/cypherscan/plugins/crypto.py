from __future__ import annotations

import base64
import binascii
import codecs
import csv
import gzip
import hashlib
import io
import json
import math
import re
import urllib.parse
from pathlib import Path

from .. import _core
from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from .base import BasePlugin, PluginOutput

try:
    import base58 as _base58_lib
except ImportError:  # pragma: no cover
    _base58_lib = None

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

_JWT_RE = re.compile(r"^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)$")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_B32_CHARS_RE = re.compile(r"^[A-Z2-7=]+$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")

_MORSE_TABLE: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", ".----.": "'", "-.-.--": "!",
    "-..-.": "/", "-.--.": "(", "-.--.-": ")", ".-...": "&", "---...": ":",
    "-.-.-.": ";", "-...-": "=", ".-.-.": "+", "-....-": "-", "..--.-": "_",
    ".-..-.": '"', "...-..-": "$", ".--.-.": "@",
    "-.--.-.": "{", "-.--..-": "}",
}


def recover_lcg_params(text: str) -> tuple[int, int, int, int] | None:
    """Recover `(a, c, m, next_x)` using exact integer arithmetic from modulus + x0..xk text."""
    mod_match = re.search(r"(?im)^\s*(?:modulus|m)\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
    if not mod_match:
        return None
    m = int(mod_match.group(1), 0)
    if m < 2:
        return None

    indexed_vals: dict[int, int] = {}
    for idx_str, val_str in re.findall(r"(?im)^\s*x_?(\d+)\s*=\s*(0x[0-9a-fA-F]+|-?\d+)", text):
        indexed_vals[int(idx_str)] = int(val_str, 0) % m

    if len(indexed_vals) < 3:
        return None
    keys = sorted(indexed_vals)
    # Require consecutive indices from keys[0]
    xs = [indexed_vals[k] for k in range(keys[0], keys[-1] + 1) if k in indexed_vals]
    if len(xs) < 3 or len(xs) != (keys[-1] - keys[0] + 1):
        return None

    diffs = [(xs[i + 1] - xs[i]) % m for i in range(len(xs) - 1)]
    if len(diffs) < 2:
        return None

    # Solve system of congruences: a * diffs[i] === diffs[i + 1] (mod m)
    a_mod = 1
    a_val = 0
    for i in range(len(diffs) - 1):
        d0, d1 = diffs[i], diffs[i + 1]
        coeff = (a_mod * d0) % m
        rhs = (d1 - a_val * d0) % m
        g = math.gcd(coeff, m)
        if rhs % g != 0:
            return None
        step_mod = m // g
        if step_mod == 1:
            continue
        k = ((rhs // g) * pow(coeff // g, -1, step_mod)) % step_mod
        a_val = (a_val + k * a_mod) % m
        a_mod = a_mod * step_mod

    rem_candidates = m // a_mod
    if rem_candidates > 65_536:
        return None

    valid_nexts: list[tuple[int, int, int]] = []
    for k in range(rem_candidates):
        cand_a = (a_val + k * a_mod) % m
        cand_c = (xs[1] - cand_a * xs[0]) % m
        if all((cand_a * xs[i] + cand_c) % m == xs[i + 1] for i in range(len(xs) - 1)):
            next_val = (cand_a * xs[-1] + cand_c) % m
            valid_nexts.append((cand_a, cand_c, next_val))

    if not valid_nexts:
        return None
    a_best, c_best, next_best = valid_nexts[0]
    return a_best, c_best, m, next_best


def _find_single_row_parity_mismatch(grid_csv: str, parity_csv: str) -> str | None:
    """Find the single row index whose XOR parity differs from the recorded row parity."""
    row_xors: dict[int, int] = {}
    for row in csv.DictReader(io.StringIO(grid_csv)):
        try:
            r = int(row["r"])
            val = int(row["value"])
        except (KeyError, ValueError):
            return None
        row_xors[r] = row_xors.get(r, 0) ^ (val & 0xFF)

    for row in csv.DictReader(io.StringIO(parity_csv)):
        try:
            r = int(row["r"])
            expected = int(row["parity"]) & 0xFF
        except (KeyError, ValueError):
            return None
        if row_xors.get(r, 0) != expected:
            return str(r)
    return None


def _decode_b64_gzip_text(raw_b64: str) -> str | None:
    cleaned = "".join(raw_b64.strip().split())
    if not cleaned:
        return None
    try:
        decoded = base64.b64decode(cleaned, validate=False)
        plain = gzip.decompress(decoded).decode("utf-8", errors="ignore").strip()
        return plain or None
    except Exception:
        return None


def _is_mostly_printable(raw: bytes, threshold: float = 0.90) -> bool:
    if not raw:
        return False
    printable = sum(1 for b in raw if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    return (printable / len(raw)) >= threshold


def _has_known_magic(raw: bytes) -> bool:
    return any(
        raw.startswith(m)
        for m in (b"PK\x03\x04", b"\x89PNG", b"\x7fELF", b"%PDF", b"\x1f\x8b", b"\xff\xd8\xff", b"GIF8")
    )


def _b58decode(text: str) -> bytes:
    if _base58_lib is not None:
        return _base58_lib.b58decode(text)
    num = 0
    for ch in text:
        num = num * 58 + _BASE58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return (b"\x00" * pad) + raw


def _rot47(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 33 <= code <= 126:
            out.append(chr(33 + ((code - 33 + 47) % 94)))
        else:
            out.append(ch)
    return "".join(out)


def _decode_morse(text: str) -> str | None:
    stripped = text.strip()
    if not stripped or not all(c in ".-/ \t\r\n" for c in stripped):
        return None
    if "." not in stripped and "-" not in stripped:
        return None

    words: list[str] = []
    for raw_word in re.split(r"\s*/\s*|\s{3,}", stripped):
        letters: list[str] = []
        for token in raw_word.strip().split():
            ch = _MORSE_TABLE.get(token)
            if ch is None:
                return None
            letters.append(ch)
        if letters:
            words.append("".join(letters))
    result = " ".join(words)
    return result if len(result) >= 2 else None


def _looks_english_or_flag(text: str, ctx: SolveContext) -> bool:
    for pat in ctx.flag_patterns:
        if pat.search(text):
            return True
    if not text:
        return False
    printable = sum(1 for c in text if 32 <= ord(c) <= 126 or c in "\r\n\t")
    if printable / len(text) < 0.95:
        return False
    alpha_or_space = sum(1 for c in text if c.isalpha() or c in " {}_-0123456789.,:!?'\"")
    return (alpha_or_space / len(text)) >= 0.85


_ENGLISH_WEIGHTS: dict[str, float] = {
    " ": 13.0, "e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
    "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "c": 2.8, "u": 2.8,
    "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5,
    "v": 1.0, "k": 0.8, "j": 0.3, "x": 0.3, "q": 0.3, "z": 0.3,
}


def _english_text_score(text: str) -> float:
    if not text:
        return float("-inf")
    total = 0.0
    for ch in text:
        low = ch.lower()
        if low in _ENGLISH_WEIGHTS:
            total += _ENGLISH_WEIGHTS[low]
        elif ch.isdigit() or ch in "{}_-.,:/!?\"'":
            total += 0.8
        elif 32 <= ord(ch) <= 126 or ch in "\r\n\t":
            total += 0.1
        else:
            total -= 50.0
    return total / len(text)


def _decode_zw_bitstream(bitstr: str) -> str | None:
    usable_len = (len(bitstr) // 8) * 8
    if usable_len < 16:
        return None
    raw = bytes(int(bitstr[i : i + 8], 2) for i in range(0, usable_len, 8))
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(decoded) < 2:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if (printable / len(decoded)) >= 0.90:
        return decoded
    return None


class CryptoPlugin(BasePlugin):
    name = "crypto"

    def can_handle(self, artifact: Artifact) -> bool:
        if artifact.kind in (ArtifactKind.TEXT, ArtifactKind.BYTES):
            return True
        if artifact.kind == ArtifactKind.FILE and artifact.subtype == "TEXT":
            return isinstance(artifact.data, bytes) and len(artifact.data) <= 1_048_576
        return False

    def _emit_bytes_or_text(
        self,
        raw: bytes,
        step: str,
        original: bytes | str,
        out: PluginOutput,
    ) -> None:
        if not raw:
            return
        if isinstance(original, bytes) and raw == original:
            return
        if isinstance(original, str) and raw == original.encode("utf-8", errors="ignore"):
            return

        if _is_mostly_printable(raw, threshold=0.92):
            try:
                text = raw.decode("utf-8")
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=text, step=step, label=step)
                )
                return
            except UnicodeDecodeError:
                pass

        out.artifacts.append(
            NewArtifact(kind=ArtifactKind.BYTES, data=raw, step=step, label=step)
        )

    def _decode_zero_width(self, text: str, out: PluginOutput) -> None:
        if not any(ch in text for ch in ("\u200b", "\u200c", "\u200d", "\ufeff")):
            return

        pairs: list[tuple[str, str]] = [("\u200b", "\u200c")]
        zw_bc = [ch for ch in text if ch in ("\u200b", "\u200c")]
        if len(zw_bc) < 16:
            pairs.append(("\u200c", "\u200d"))

        seen_decoded: set[str] = set()
        for zero_ch, one_ch in pairs:
            filtered = [ch for ch in text if ch in (zero_ch, one_ch)]
            if len(filtered) < 16:
                continue
            for z_bit, o_bit in (("0", "1"), ("1", "0")):
                bitstr = "".join(z_bit if ch == zero_ch else o_bit for ch in filtered)
                decoded = _decode_zw_bitstream(bitstr)
                if decoded and decoded not in seen_decoded:
                    seen_decoded.add(decoded)
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title="Zero-width steganography decoded",
                            detail=decoded[:200],
                            severity="medium",
                        )
                    )
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=decoded,
                            step="stego:zero_width",
                            label="stego:zero_width",
                        )
                    )

    def _run_text_peelers(
        self,
        text: str,
        ctx: SolveContext,
        out: PluginOutput,
        last_step: str = "",
    ) -> None:
        if not text:
            return
        self._decode_zero_width(text, out)

        stripped = text.strip()
        if not stripped:
            return

        # 0. JWT inspection if raw JWT passed directly
        jwt_match = _JWT_RE.match(stripped)
        if jwt_match:
            for idx, label in enumerate(("header", "payload"), start=1):
                part = jwt_match.group(idx)
                padded = part + "=" * (-len(part) % 4)
                try:
                    decoded = base64.urlsafe_b64decode(padded).decode("utf-8")
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=decoded,
                            step=f"jwt:{label}",
                            label=f"jwt:{label}",
                        )
                    )
                    if label == "header":
                        hdr = json.loads(decoded)
                        if isinstance(hdr, dict) and str(hdr.get("alg", "")).lower() == "none":
                            out.findings.append(
                                Finding(
                                    plugin=self.name,
                                    title="JWT alg:none detected",
                                    detail=f"JWT header specifies insecure algorithm: {decoded}",
                                    severity="high",
                                )
                            )
                except Exception:
                    pass

        # 1. URL-decoding
        if "%" in stripped and re.search(r"%[0-9a-fA-F]{2}", stripped):
            unquoted = urllib.parse.unquote(stripped)
            if unquoted != stripped:
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=unquoted, step="url_decode")
                )

        # 2. Hex decoding
        compact_hex = re.sub(r"[\s:]+", "", stripped)
        if compact_hex.lower().startswith("0x"):
            compact_hex = compact_hex[2:]
        if (
            len(compact_hex) >= 4
            and len(compact_hex) % 2 == 0
            and _HEX_RE.match(compact_hex)
        ):
            try:
                raw_hex = bytes.fromhex(compact_hex)
                self._emit_bytes_or_text(raw_hex, "hex", stripped, out)
            except ValueError:
                pass

        # 3. Binary bitstring decoding
        compact_bits = re.sub(r"\s+", "", stripped)
        if (
            len(compact_bits) >= 16
            and len(compact_bits) % 8 == 0
            and set(compact_bits) <= {"0", "1"}
        ):
            raw_bits = bytes(
                int(compact_bits[i : i + 8], 2) for i in range(0, len(compact_bits), 8)
            )
            self._emit_bytes_or_text(raw_bits, "binary", stripped, out)

        # 4. Morse code decoding
        morse_decoded = _decode_morse(stripped)
        if morse_decoded:
            out.artifacts.append(
                NewArtifact(kind=ArtifactKind.TEXT, data=morse_decoded, step="morse")
            )

        # 5. Base64 (standard & URL-safe)
        compact_b64 = re.sub(r"\s+", "", stripped)
        if (
            len(compact_b64) >= 4
            and len(compact_b64) % 4 != 1
            and _B64_CHARS_RE.match(compact_b64)
        ):
            padded_b64 = compact_b64 + "=" * (-len(compact_b64) % 4)
            decoded_variants: list[tuple[str, bytes]] = []
            try:
                if "-" in padded_b64 or "_" in padded_b64:
                    decoded_variants.append(("base64url", base64.urlsafe_b64decode(padded_b64)))
                else:
                    decoded_variants.append(
                        ("base64", base64.b64decode(padded_b64, validate=True))
                    )
            except (binascii.Error, ValueError):
                pass

            for step_name, raw_b64 in decoded_variants:
                if raw_b64 and (
                    "=" in compact_b64
                    or len(compact_b64) >= 8
                    or _is_mostly_printable(raw_b64, 0.95)
                    or _has_known_magic(raw_b64)
                ):
                    self._emit_bytes_or_text(raw_b64, step_name, stripped, out)

        # 6. Base32
        compact_b32 = re.sub(r"\s+", "", stripped)
        if (
            len(compact_b32) >= 8
            and len(compact_b32) % 8 == 0
            and _B32_CHARS_RE.match(compact_b32)
        ):
            try:
                raw_b32 = base64.b32decode(compact_b32, casefold=False)
                if raw_b32 and (_is_mostly_printable(raw_b32, 0.85) or _has_known_magic(raw_b32)):
                    self._emit_bytes_or_text(raw_b32, "base32", stripped, out)
            except (binascii.Error, ValueError):
                pass

        # 7. Base58
        if (
            len(stripped) >= 6
            and all(ch in _BASE58_MAP for ch in stripped)
            and not stripped.isdigit()
        ):
            try:
                raw_b58 = _b58decode(stripped)
                if raw_b58 and (
                    (_is_mostly_printable(raw_b58, 0.95) and len(raw_b58) >= 4)
                    or _has_known_magic(raw_b58)
                ):
                    self._emit_bytes_or_text(raw_b58, "base58", stripped, out)
            except Exception:
                pass

        # 8. Base85 (Ascii85 / RFC1924)
        if len(stripped) >= 5 and "\n" not in stripped:
            for fn_name, decoder in (("ascii85", base64.a85decode), ("base85", base64.b85decode)):
                try:
                    raw_b85 = decoder(stripped.encode("ascii"))
                    if raw_b85 and (
                        (_is_mostly_printable(raw_b85, 0.95) and len(raw_b85) >= 4)
                        or _has_known_magic(raw_b85)
                    ):
                        self._emit_bytes_or_text(raw_b85, fn_name, stripped, out)
                except Exception:
                    pass

        is_rot_or_caesar_prev = last_step.startswith(("rot13", "rot47", "rust:caesar("))

        # 9. ROT13 / ROT47
        if not is_rot_or_caesar_prev and any(c.isalpha() for c in stripped):
            r13 = codecs.decode(stripped, "rot_13")
            if r13 != stripped and _looks_english_or_flag(r13, ctx):
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=r13, step="rot13")
                )

        if not is_rot_or_caesar_prev and len(stripped) >= 6:
            r47 = _rot47(stripped)
            if r47 != stripped and _looks_english_or_flag(r47, ctx):
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=r47, step="rot47")
                )

        # 10. Rust Caesar cracker (all 25 shifts)
        if not is_rot_or_caesar_prev and sum(1 for c in stripped if c.isalpha()) >= 4 and len(stripped) <= 32_768:
            for shift, candidate in _core.crack_caesar(stripped, ctx.flag_prefix):
                if shift == 13:
                    continue  # already handled by rot13 if valid
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=candidate,
                        step=f"rust:caesar(shift={shift})",
                    )
                )

    def _run_xor_crackers(self, raw: bytes, ctx: SolveContext, out: PluginOutput, *, is_raw_text: bool = False) -> None:
        if not raw or len(raw) > 1_048_576:
            return
        if is_raw_text and all(32 <= b <= 126 or b in (9, 10, 13) for b in raw):
            return

        # Single-byte XOR brute-force via Rust (emit flag hits + top 3 English results)
        flag_hits: list[tuple[int, str]] = []
        non_flag_hits: list[tuple[float, int, str]] = []
        for key, decoded_text in _core.crack_single_byte_xor(raw, ctx.flag_prefix):
            if any(pat.search(decoded_text) for pat in ctx.flag_patterns):
                flag_hits.append((key, decoded_text))
            else:
                non_flag_hits.append((_english_text_score(decoded_text), key, decoded_text))

        for key, decoded_text in flag_hits:
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=decoded_text,
                    step=f"rust:xor(0x{key:02x})",
                )
            )

        non_flag_hits.sort(key=lambda item: item[0], reverse=True)
        for _, key, decoded_text in non_flag_hits[:3]:
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=decoded_text,
                    step=f"rust:xor(0x{key:02x})",
                )
            )

        # Repeating-key XOR cracker via multi-core Rust
        if len(raw) >= 12:
            max_ks = min(40, len(raw) // 2)
            rep_hits = _core.crack_repeating_xor(raw, max_ks, ctx.flag_prefix)
            flag_matches = [
                (kb, txt) for kb, txt in rep_hits
                if any(pat.search(txt) for pat in ctx.flag_patterns)
            ]
            selected = flag_matches if flag_matches else rep_hits[:1]
            for key_bytes, decoded_text in selected:
                key_hex = bytes(key_bytes).hex()
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=decoded_text,
                        step=f"rust:repeating_xor(key={key_hex})",
                    )
                )

    def _run_bit_rotations(self, raw: bytes, out: PluginOutput) -> None:
        if not raw or len(raw) >= 65_536:
            return
        seen: set[bytes] = {raw}
        for k in range(1, 8):
            ror_bytes = bytes(((b >> k) | (b << (8 - k))) & 0xFF for b in raw)
            if ror_bytes not in seen:
                seen.add(ror_bytes)
                self._emit_bytes_or_text(ror_bytes, f"ror_{k}", raw, out)
        for k in range(1, 8):
            rol_bytes = bytes(((b << k) | (b >> (8 - k))) & 0xFF for b in raw)
            if rol_bytes not in seen:
                seen.add(rol_bytes)
                self._emit_bytes_or_text(rol_bytes, f"rol_{k}", raw, out)

    def _run_lcg_and_bundle(
        self,
        text: str,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        lcg = recover_lcg_params(text)
        if lcg is not None:
            a, c, m, next_val = lcg
            lcg_scope = f"lcg:{artifact.sha256}"
            if lcg_scope not in ctx.analyzed_scopes:
                ctx.analyzed_scopes.add(lcg_scope)
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="LCG parameters recovered",
                        detail=f"a={a}, c={c}, m={m} -> next={next_val}",
                        severity="high",
                    )
                )
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=str(next_val),
                        step="lcg:predict",
                        label=f"x_next={next_val}",
                    )
                )

        parent_dir = artifact.source_path.parent if artifact.source_path else None
        if parent_dir is None or not parent_dir.is_dir():
            return
        bundle_scope = f"multistage_parity_lcg:{parent_dir}"
        if bundle_scope in ctx.analyzed_scopes:
            return

        # Look generically by content structure across sibling files in directory
        grid_text: str | None = None
        parity_text: str | None = None
        lcg_text: str | None = None
        b64_text: str | None = None
        for fp in sorted(parent_dir.iterdir()):
            if not fp.is_file() or fp.name.lower().startswith("readme") or fp.stat().st_size > 2_000_000:
                continue
            try:
                content = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            first_line = content.splitlines()[0].strip().lower() if content.splitlines() else ""
            if first_line == "r,c,value":
                grid_text = content
            elif first_line == "r,parity":
                parity_text = content
            elif "modulus" in content.lower() and "x0" in content.lower():
                lcg_text = content
            elif fp.suffix.lower() == ".b64" or (len(content.strip()) >= 12 and content.strip().startswith("H4s")):
                b64_text = content

        if not (grid_text and parity_text and lcg_text and b64_text):
            return

        ctx.analyzed_scopes.add(bundle_scope)
        tok_a = _find_single_row_parity_mismatch(grid_text, parity_text)
        lcg_res = recover_lcg_params(lcg_text)
        tok_c = _decode_b64_gzip_text(b64_text)
        if tok_a is None or lcg_res is None or tok_c is None:
            return

        tok_b = str(lcg_res[3])
        canonical = f"{tok_a}|{tok_b}|{tok_c}"
        digest32 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
        prefix = ctx.flag_prefix if ctx.flag_prefix.endswith("{") else f"{ctx.flag_prefix}{{"
        flag_str = f"{prefix}{digest32}}}"
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Multi-stage parity + LCG + compressed blob solved",
                detail=f"A={tok_a}, B={tok_b}, C={tok_c} -> {flag_str}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="crypto:multistage_sha256",
                label="multistage",
            )
        )

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        last_step = artifact.trace[-1] if artifact.trace else ""
        is_xor_prev = last_step.startswith(("rust:xor(", "rust:repeating_xor("))
        is_rot_prev = last_step.startswith(("rol_", "ror_"))

        if artifact.kind == ArtifactKind.TEXT and isinstance(artifact.data, str):
            self._run_lcg_and_bundle(artifact.data, artifact, ctx, out)
            self._run_text_peelers(artifact.data, ctx, out, last_step=last_step)
            stripped = artifact.data.strip()
            decoded_cipher_text = (
                (last_step in ("hex", "binary") or is_rot_prev)
                and not _HEX_RE.match(stripped)
            ) or (
                last_step in ("base64", "base64url", "base32", "base58", "ascii85", "base85")
                and not _HEX_RE.match(stripped)
                and not _B64_CHARS_RE.match(stripped)
            )
            if not is_xor_prev and len(artifact.data) <= 65_536:
                self._run_xor_crackers(
                    artifact.data.encode("latin-1", errors="ignore"),
                    ctx,
                    out,
                    is_raw_text=not decoded_cipher_text,
                )
        elif artifact.kind == ArtifactKind.FILE and artifact.subtype == "TEXT":
            if isinstance(artifact.data, bytes):
                text = artifact.data.decode("utf-8", errors="ignore")
                self._run_lcg_and_bundle(text, artifact, ctx, out)
                self._run_text_peelers(text, ctx, out, last_step=last_step)
                if not is_xor_prev:
                    self._run_xor_crackers(artifact.data, ctx, out, is_raw_text=(artifact.kind != ArtifactKind.BYTES))
        elif artifact.kind == ArtifactKind.BYTES and isinstance(artifact.data, bytes):
            if not is_xor_prev:
                self._run_xor_crackers(artifact.data, ctx, out, is_raw_text=(artifact.kind != ArtifactKind.BYTES))
            if not is_rot_prev:
                self._run_bit_rotations(artifact.data, out)

        return out
