from __future__ import annotations

import base64
import binascii
import gzip
import io
import re
import zlib
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus, urlsplit

from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from .base import BasePlugin, PluginOutput

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]

try:
    from scapy.all import rdpcap  # type: ignore[attr-defined]
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
except ImportError:  # pragma: no cover
    rdpcap = None  # type: ignore[assignment]

_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)
_PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}

_KNOWN_FILE_MAGICS = (
    b"PK\x03\x04",
    b"\x89PNG",
    b"\x7fELF",
    b"%PDF",
    b"\x1f\x8b",
)

_MAX_STREAMS = 40
_MAX_STREAM_BYTES = 256 * 1024
_MAX_IMAGE_DIM = 2048
_LSB_INSPECT_BYTES = 4096

_BASIC_AUTH_RE = re.compile(rb"(?im)^Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)")
_HTTP_REQ_RE = re.compile(rb"(?m)^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+([^\s]+)\s+HTTP/1\.[01]")
_HTTP_RESP_RE = re.compile(rb"HTTP/1\.[01]\s+\d{3}[^\r\n]*\r\n")


def _is_printable_byte(b: int) -> bool:
    return 0x20 <= b <= 0x7E or b in (9, 10, 13)


def _decode_chunked_http(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(body):
        crlf = body.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = body[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return body
        pos = crlf + 2
        if chunk_size == 0:
            break
        if pos + chunk_size > len(body):
            out.extend(body[pos:])
            break
        out.extend(body[pos : pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out) if out else body


def _pack_lsb_bits(samples: bytes, *, msb_first: bool = True, max_bytes: int = _LSB_INSPECT_BYTES) -> bytes:
    limit = min(len(samples) // 8, max_bytes)
    if limit <= 0:
        return b""
    out = bytearray(limit)
    shifts = (7, 6, 5, 4, 3, 2, 1, 0) if msb_first else (0, 1, 2, 3, 4, 5, 6, 7)
    s0, s1, s2, s3, s4, s5, s6, s7 = shifts
    for idx in range(limit):
        base = idx * 8
        out[idx] = (
            ((samples[base] & 1) << s0)
            | ((samples[base + 1] & 1) << s1)
            | ((samples[base + 2] & 1) << s2)
            | ((samples[base + 3] & 1) << s3)
            | ((samples[base + 4] & 1) << s4)
            | ((samples[base + 5] & 1) << s5)
            | ((samples[base + 6] & 1) << s6)
            | ((samples[base + 7] & 1) << s7)
        )
    return bytes(out)


def _pack_lsb_msb_first(samples: bytes, max_bytes: int = _LSB_INSPECT_BYTES) -> bytes:
    return _pack_lsb_bits(samples, msb_first=True, max_bytes=max_bytes)


def _majority_vote_rep3(samples: bytes, *, start_bit: int, pack_msb: bool = True) -> bytes:
    """Decode rate-3 repetition coded LSB stream into bytes via majority vote."""
    usable = (len(samples) - start_bit) // 24 * 24
    if usable <= 0:
        return b""
    n_bytes = usable // 24
    out = bytearray(n_bytes)
    shifts = (7, 6, 5, 4, 3, 2, 1, 0) if pack_msb else (0, 1, 2, 3, 4, 5, 6, 7)
    for byte_idx in range(n_bytes):
        val = 0
        bit_base = start_bit + byte_idx * 24
        for bit_pos, shift in enumerate(shifts):
            off = bit_base + bit_pos * 3
            ones = (samples[off] & 1) + (samples[off + 1] & 1) + (samples[off + 2] & 1)
            if ones >= 2:
                val |= 1 << shift
        out[byte_idx] = val
    return bytes(out)


def _load_sibling_xor_keys(source_path: Path | None) -> list[bytes]:
    if source_path is None:
        return [b""]
    keys: list[bytes] = [b""]
    for p in sorted(source_path.parent.glob("*key*")):
        if not p.is_file() or p.stat().st_size > 4096:
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            continue
        for match in re.findall(r"\b([0-9a-fA-F]{2,128})\b", txt):
            if len(match) % 2 == 0:
                try:
                    k = bytes.fromhex(match)
                    if k and k not in keys:
                        keys.append(k)
                except ValueError:
                    pass
    return keys


def _try_decompress_payload(blob: bytes) -> bytes | None:
    if len(blob) < 4:
        return None
    if blob.startswith(b"\x1f\x8b"):
        try:
            # Use decompressobj with wbits=31 (16+15) so trailing LSB pixel padding is ignored cleanly.
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = dec.decompress(blob) + dec.flush()
            if dec.eof and out:
                return out
        except Exception:
            pass
    if blob[0] == 0x78 and blob[1] in (0x01, 0x5E, 0x9C, 0xDA):
        for wbits in (15, -15):
            try:
                dec = zlib.decompressobj(wbits)
                out = dec.decompress(blob) + dec.flush()
                if dec.eof and out:
                    return out
            except Exception:
                pass
    return None


def _leading_printable_run(raw: bytes) -> bytes:
    end = 0
    for b in raw:
        if _is_printable_byte(b):
            end += 1
        else:
            break
    return raw[:end]


class PcapStegoPlugin(BasePlugin):
    name = "pcap_stego"

    @staticmethod
    def _is_pcap(artifact: Artifact, raw: bytes) -> bool:
        if artifact.subtype in ("PCAP", "PCAPNG"):
            return True
        if artifact.source_path and artifact.source_path.suffix.lower() in _PCAP_SUFFIXES:
            return True
        return raw[:4] in _PCAP_MAGICS

    @staticmethod
    def _is_image(artifact: Artifact, raw: bytes) -> bool:
        if artifact.subtype in ("PNG", "BMP"):
            return True
        return raw.startswith(b"\x89PNG\r\n\x1a\n") or raw.startswith(b"BM")

    def can_handle(self, artifact: Artifact) -> bool:
        if artifact.kind not in (ArtifactKind.FILE, ArtifactKind.BYTES):
            return False
        raw = artifact.data if isinstance(artifact.data, bytes) else b""
        return self._is_pcap(artifact, raw) or self._is_image(artifact, raw)

    def _emit_text_or_bytes(
        self,
        raw: bytes,
        step: str,
        out: PluginOutput,
        prefer_text: bool = True,
    ) -> None:
        if not raw:
            return
        if prefer_text:
            printable = sum(1 for b in raw[:256] if _is_printable_byte(b))
            sample_len = min(len(raw), 256)
            if sample_len > 0 and (printable / sample_len) >= 0.85:
                try:
                    text = raw.decode("utf-8", errors="ignore")
                    if text.strip():
                        out.artifacts.append(
                            NewArtifact(kind=ArtifactKind.TEXT, data=text, step=step, label=step)
                        )
                        return
                except Exception:
                    pass
        out.artifacts.append(
            NewArtifact(kind=ArtifactKind.BYTES, data=raw, step=step, label=step)
        )

    def _extract_http_from_stream(
        self,
        stream_bytes: bytes,
        out: PluginOutput,
    ) -> None:
        # 1. Authorization: Basic credentials
        for m in _BASIC_AUTH_RE.finditer(stream_bytes):
            token = m.group(1).decode("ascii", errors="ignore")
            try:
                cred = base64.b64decode(token).decode("utf-8", errors="replace")
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="HTTP Basic Auth credential in PCAP",
                        detail=cred[:120],
                        severity="medium",
                    )
                )
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=cred,
                        step="pcap:http_body",
                        label="http_basic_auth",
                    )
                )
            except (binascii.Error, ValueError):
                pass

        # 2. HTTP URL query parameters
        for m in _HTTP_REQ_RE.finditer(stream_bytes):
            raw_target = m.group(1).decode("utf-8", errors="ignore")
            split = urlsplit(raw_target)
            if not split.query:
                continue
            decoded_query = unquote_plus(split.query)
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=decoded_query,
                    step="pcap:http_body",
                    label="http_query",
                )
            )
            params = parse_qs(split.query, keep_blank_values=False)
            for values in params.values():
                for val in values[:10]:
                    if val.strip():
                        out.artifacts.append(
                            NewArtifact(
                                kind=ArtifactKind.TEXT,
                                data=val.strip(),
                                step="pcap:http_body",
                                label="http_query_param",
                            )
                        )

        # 3. HTTP response bodies
        resp_matches = list(_HTTP_RESP_RE.finditer(stream_bytes))
        for idx, resp_match in enumerate(resp_matches[:10]):
            hdr_start = resp_match.start()
            hdr_end = stream_bytes.find(b"\r\n\r\n", hdr_start)
            if hdr_end == -1:
                continue
            headers_raw = stream_bytes[hdr_start:hdr_end].decode("latin-1", errors="ignore")
            body_start = hdr_end + 4
            next_start = resp_matches[idx + 1].start() if idx + 1 < len(resp_matches) else len(stream_bytes)
            body = stream_bytes[body_start:next_start]

            cl_match = re.search(r"(?im)^Content-Length:\s*(\d+)", headers_raw)
            if cl_match:
                cl_len = int(cl_match.group(1))
                body = body[:cl_len]
            elif re.search(r"(?im)^Transfer-Encoding:\s*chunked", headers_raw):
                body = _decode_chunked_http(body)

            if not body:
                continue

            if re.search(r"(?im)^Content-Encoding:\s*gzip", headers_raw) or body.startswith(b"\x1f\x8b"):
                try:
                    body = gzip.decompress(body)
                except Exception:
                    pass

            self._emit_text_or_bytes(body, "pcap:http_body", out)

    def _run_pcap(
        self,
        artifact: Artifact,
        raw: bytes,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        if rdpcap is None:
            return

        pcap_path: Path | None = artifact.source_path
        if pcap_path is None or not pcap_path.is_file():
            pcap_path = ctx.temp_dir / f"capture_{artifact.sha256[:8]}.pcap"
            pcap_path.write_bytes(raw)

        try:
            packets = rdpcap(str(pcap_path))
        except Exception as exc:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="PCAP parse warning",
                    detail=str(exc),
                    severity="info",
                )
            )
            return

        streams: dict[tuple[str, int, str, int, str], bytearray] = {}
        last_tcp_seq: dict[tuple[str, int, str, int, str], tuple[int, bytes]] = {}
        dns_subdomains: list[str] = []
        last_qname = ""

        for pkt in packets:
            src_ip = "0.0.0.0"
            dst_ip = "0.0.0.0"
            if pkt.haslayer(IP):
                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
            elif pkt.haslayer(IPv6):
                src_ip = str(pkt[IPv6].src)
                dst_ip = str(pkt[IPv6].dst)

            # TCP stream reassembly
            if pkt.haslayer(TCP):
                sport = int(pkt[TCP].sport)
                dport = int(pkt[TCP].dport)
                payload = bytes(pkt[TCP].payload)
                if payload:
                    key = (src_ip, sport, dst_ip, dport, "TCP")
                    seq = int(pkt[TCP].seq)
                    if last_tcp_seq.get(key) != (seq, payload):
                        last_tcp_seq[key] = (seq, payload)
                        if key in streams or len(streams) < _MAX_STREAMS:
                            buf = streams.setdefault(key, bytearray())
                            remaining = _MAX_STREAM_BYTES - len(buf)
                            if remaining > 0:
                                buf.extend(payload[:remaining])

            # UDP stream reassembly
            elif pkt.haslayer(UDP):
                sport = int(pkt[UDP].sport)
                dport = int(pkt[UDP].dport)
                payload = bytes(pkt[UDP].payload)
                if payload:
                    key = (src_ip, sport, dst_ip, dport, "UDP")
                    if key in streams or len(streams) < _MAX_STREAMS:
                        buf = streams.setdefault(key, bytearray())
                        remaining = _MAX_STREAM_BYTES - len(buf)
                        if remaining > 0:
                            buf.extend(payload[:remaining])

            # DNS exfiltration collection
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                qr = pkt[DNSQR]
                raw_qname = getattr(qr, "qname", b"")
                qname = (
                    raw_qname.decode("utf-8", errors="ignore")
                    if isinstance(raw_qname, bytes)
                    else str(raw_qname)
                ).rstrip(".")
                if qname and qname != last_qname:
                    last_qname = qname
                    labels = [lbl for lbl in qname.split(".") if lbl]
                    if len(labels) >= 3:
                        sub_labels = labels[:-2]
                        dns_subdomains.append("".join(sub_labels))

        if streams:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="PCAP streams reassembled",
                    detail=f"Reassembled {len(streams)} TCP/UDP stream(s) from {len(packets)} packets",
                    severity="info",
                )
            )

        for (src_ip, sport, dst_ip, dport, proto), buf in streams.items():
            stream_bytes = bytes(buf)
            if not stream_bytes:
                continue
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.BYTES,
                    data=stream_bytes,
                    step=f"pcap:stream({proto}:{sport}->{dport})",
                    label=f"{proto} {src_ip}:{sport}->{dst_ip}:{dport}",
                )
            )
            if proto == "TCP":
                self._extract_http_from_stream(stream_bytes, out)

        if dns_subdomains:
            joined_dns = "".join(dns_subdomains)
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="DNS exfiltration subdomains reconstructed",
                    detail=f"{len(dns_subdomains)} query chunk(s): {joined_dns[:120]}",
                    severity="medium",
                )
            )
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=joined_dns,
                    step="pcap:dns_exfil",
                    label="dns_exfil",
                )
            )
            # Also try immediate Base64 / Hex decode on joined DNS payload
            compact = joined_dns.strip()
            for decoder_name, fn in (
                ("b64", lambda s: base64.b64decode(s + "=" * (-len(s) % 4))),
                ("b64url", lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))),
                ("hex", bytes.fromhex),
            ):
                try:
                    decoded = fn(compact)
                    if decoded:
                        self._emit_text_or_bytes(decoded, f"pcap:dns_exfil({decoder_name})", out)
                except Exception:
                    pass

    def _run_lsb_stego(
        self,
        raw: bytes,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> None:
        if Image is None:
            return

        try:
            with Image.open(io.BytesIO(raw)) as img:
                if img.width > _MAX_IMAGE_DIM or img.height > _MAX_IMAGE_DIM:
                    return
                bands = img.getbands()
                has_alpha = "A" in bands
                img_row = img.convert("RGBA" if has_alpha else "RGB")
                row_bytes = img_row.tobytes()
                col_bytes = img_row.transpose(Image.Transpose.TRANSPOSE).tobytes()
                stride = 4 if has_alpha else 3
                plane_names = ("R", "G", "B", "A") if has_alpha else ("R", "G", "B")

                channels: list[tuple[str, str, bytes]] = []
                for idx, pname in enumerate(plane_names):
                    channels.append((pname, "row", row_bytes[idx::stride]))
                    if pname in ("R", "G", "B"):
                        channels.append((pname, "col", col_bytes[idx::stride]))
                channels.append(("RGB", "row", row_bytes[: _LSB_INSPECT_BYTES * 8] if not has_alpha else img_row.convert("RGB").tobytes()[: _LSB_INSPECT_BYTES * 8]))
        except Exception:
            return

        xor_keys = _load_sibling_xor_keys(artifact.source_path)

        # 1. Standard (row, msb) quick inspection (preserves all existing stego behaviors)
        for channel_name, scan_order, samples in channels:
            if scan_order != "row":
                continue
            extracted = _pack_lsb_bits(samples, msb_first=True, max_bytes=_LSB_INSPECT_BYTES)
            if not extracted:
                continue

            step = f"stego:lsb({channel_name})"
            decoded_utf8 = extracted.decode("utf-8", errors="ignore")
            flag_hit = any(pat.search(decoded_utf8) for pat in ctx.flag_patterns)
            magic_hit = any(extracted.startswith(m) for m in _KNOWN_FILE_MAGICS)

            head64 = extracted[:64].rstrip(b"\x00")
            printable_ratio_64 = (
                sum(1 for b in head64 if _is_printable_byte(b)) / len(head64)
                if head64
                else 0.0
            )
            leading_run = _leading_printable_run(extracted)

            if flag_hit:
                clean_text = leading_run.decode("utf-8", errors="ignore") if len(leading_run) >= 6 else decoded_utf8
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"Flag pattern in {channel_name}-channel LSB",
                        detail=clean_text[:120],
                        severity="high",
                    )
                )
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.TEXT, data=clean_text, step=step, label=step)
                )
            elif magic_hit:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title=f"Embedded file header in {channel_name}-channel LSB",
                        detail=f"Magic bytes: {extracted[:8].hex()}",
                        severity="medium",
                    )
                )
                out.artifacts.append(
                    NewArtifact(kind=ArtifactKind.BYTES, data=extracted, step=step, label=step)
                )
            elif (len(head64) >= 8 and printable_ratio_64 >= 0.85) or len(leading_run) >= 12:
                candidate = (
                    leading_run
                    if len(leading_run) >= 12 and printable_ratio_64 < 0.85
                    else extracted.split(b"\x00", 1)[0]
                )
                text = candidate.decode("utf-8", errors="ignore").strip()
                if text:
                    out.findings.append(
                        Finding(
                            plugin=self.name,
                            title=f"Printable ASCII in {channel_name}-channel LSB",
                            detail=text[:120],
                            severity="medium",
                        )
                    )
                    out.artifacts.append(
                        NewArtifact(kind=ArtifactKind.TEXT, data=text, step=step, label=step)
                    )

        # 2. Multi-plane / scan-order / bit-order sweep for calibrated rate-3 repetition + XOR + zlib/gzip
        for channel_name, scan_order, samples in channels:
            if channel_name == "RGB":
                continue
            for bit_order, msb_flag in (("msb", True), ("lsb", False)):
                header_bytes = _pack_lsb_bits(samples[:128], msb_first=msb_flag, max_bytes=16)
                for marker_len in (5, 4, 6, 7, 8):
                    marker = header_bytes[:marker_len]
                    if len(marker) < marker_len:
                        continue
                    if not re.fullmatch(rb"[A-Za-z0-9_:-]+", marker):
                        continue
                    if sum(1 for c in marker if 65 <= c <= 90) < 3:
                        continue

                    for rep_msb in (True, False):
                        voted = _majority_vote_rep3(samples, start_bit=marker_len * 8, pack_msb=rep_msb)
                        if len(voted) < 8:
                            continue
                        for key in xor_keys:
                            xored = (
                                bytes(b ^ key[i % len(key)] for i, b in enumerate(voted))
                                if key
                                else voted
                            )
                            decompressed = _try_decompress_payload(xored)
                            if decompressed is None:
                                continue
                            decoded_text = decompressed.decode("utf-8", errors="ignore").strip()
                            if not decoded_text:
                                continue
                            step = f"stego:lsb_rep({channel_name},{scan_order},{bit_order})"
                            out.findings.append(
                                Finding(
                                    plugin=self.name,
                                    title="LSB repetition-coded stream decoded",
                                    detail=(
                                        f"Plane={channel_name}, scan={scan_order}, bit={bit_order}, "
                                        f"marker={marker.decode('ascii', errors='ignore')}: {decoded_text[:100]}"
                                    ),
                                    severity="high",
                                )
                            )
                            out.artifacts.append(
                                NewArtifact(
                                    kind=ArtifactKind.TEXT,
                                    data=decoded_text,
                                    step=step,
                                    label=step,
                                )
                            )
                            return

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        raw = artifact.data if isinstance(artifact.data, bytes) else b""
        if not raw:
            return out

        if self._is_pcap(artifact, raw):
            self._run_pcap(artifact, raw, ctx, out)
        elif self._is_image(artifact, raw):
            self._run_lsb_stego(raw, artifact, ctx, out)

        return out
