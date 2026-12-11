from __future__ import annotations

import asyncio
import base64
import gzip
import io
import json
import math
import struct
import time
import wave
import zipfile
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
import sympy
from PIL import Image
from PIL.TiffImagePlugin import IFDRational
from scapy.all import wrpcap  # type: ignore[attr-defined]
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from textual.widgets import Button, DataTable, Input, Select, Static, Tree

from cypherscan import _core
from cypherscan.classifier import classify_target, looks_like_file_path
from cypherscan.cli import _build_parser, main as cli_main
from cypherscan.engine import SolverEngine, build_flag_patterns, match_flag
from cypherscan.models import Artifact, ArtifactKind, SolveContext
from cypherscan.osint_pipeline import HostRateLimiter, OsintCache, extract_entities
from cypherscan.plugins.forensics import ForensicsPlugin
from cypherscan.plugins.osint import OsintPlugin, _is_ignored_domain
from cypherscan.plugins.web import WebPlugin
from cypherscan.ui import CypherScanTUI, get_theme


def test_rust_core_primitives() -> None:
    plain = b"flag{rust_unit_ok}"
    xored = bytes(b ^ 0x37 for b in plain)
    xor_hits = _core.crack_single_byte_xor(xored, "flag{")
    assert any(k == 0x37 and txt == "flag{rust_unit_ok}" for k, txt in xor_hits)

    rep_plain = b"The quick brown fox jumps over the lazy dog and hides flag{repeat_xor}!"
    key = b"KEY"
    rep_cipher = bytes(b ^ key[i % len(key)] for i, b in enumerate(rep_plain))
    sizes = _core.crack_repeating_xor_keysize(rep_cipher, 12)
    assert any(s % 3 == 0 for s in sizes)

    caesar_hits = _core.crack_caesar("synt{pnrfne_grfg}", "flag{")
    assert any(shift == 13 and txt == "flag{caesar_test}" for shift, txt in caesar_hits)

    blob = b"\x00\x01ascii_secret\x00\x00" + "".join(chr(c) + "\x00" for c in b"utf16_secret").encode("latin-1")
    strings = _core.extract_strings(blob, 5)
    assert "ascii_secret" in strings
    assert "utf16_secret" in strings

    carve_blob = b"\x00\x00\x00\x00PK\x03\x04dummy\x89PNGmore"
    sigs = _core.carve_signatures(carve_blob)
    assert (4, "ZIP") in sigs
    assert (13, "PNG") in sigs


def test_solver_multilayer_xor_hex_base64() -> None:
    expected = "flag{rust_bridge_active_0x42}"
    xored = bytes(b ^ 0x42 for b in expected.encode("utf-8"))
    payload = base64.b64encode(xored.hex().encode("ascii")).decode("ascii")

    result = SolverEngine().solve(payload)
    assert result.found_flag == expected
    assert result.trace == ["base64", "hex", "rust:xor(0x42)"]


def test_solver_caesar_and_custom_prefix() -> None:
    plain = "myCTF{caesar_shift_five}"
    shifted = "".join(
        chr((ord(c) - ord("a") + 5) % 26 + ord("a"))
        if "a" <= c <= "z"
        else chr((ord(c) - ord("A") + 5) % 26 + ord("A"))
        if "A" <= c <= "Z"
        else c
        for c in plain
    )
    encoded = base64.b64encode(shifted.encode()).decode()

    result = SolverEngine(flag_prefix="myCTF{").solve(encoded)
    assert result.found_flag == plain
    assert "base64" in result.trace


def test_forensics_carving_embedded_zip(tmp_path: Path) -> None:
    zip_path = tmp_path / "inner.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("secret.txt", base64.b64encode(b"picoCTF{carved_zip_flag}").decode("ascii"))

    polyglot = tmp_path / "polyglot.png"
    polyglot.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + zip_path.read_bytes())

    cls = classify_target(str(polyglot))
    assert cls.kind == ArtifactKind.FILE
    assert cls.subtype == "PNG"

    result = SolverEngine().solve(str(polyglot))
    assert result.found_flag == "picoCTF{carved_zip_flag}"


def test_classifier_targets() -> None:
    assert classify_target("https://ctf.example.com/chall").kind == ArtifactKind.URL
    ip_cls = classify_target("127.0.0.1:8080")
    assert ip_cls.kind == ArtifactKind.URL
    assert ip_cls.normalized_target == "http://127.0.0.1:8080"
    assert classify_target("48656c6c6f").subtype == "HEX"


def test_web_plugin_jwt_and_comments(monkeypatch: pytest.MonkeyPatch) -> None:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    pay = base64.urlsafe_b64encode(json.dumps({"user": "admin", "note": "CTF{jwt_none_triage}"}).encode()).rstrip(b"=").decode()
    token = f"{hdr}.{pay}."

    def fake_get(url: str, **_: object) -> MagicMock:
        resp = MagicMock()
        resp.url = url
        if url.endswith("/robots.txt"):
            resp.status_code = 404
            resp.text = ""
            resp.headers = {}
            resp.cookies = {}
            return resp
        if url.endswith("/sitemap.xml") or url.endswith("/.git/HEAD"):
            resp.status_code = 404
            resp.text = ""
            resp.headers = {}
            resp.cookies = {}
            return resp
        resp.status_code = 200
        resp.headers = {"X-Session": token}
        resp.cookies = {}
        resp.text = "<html><!-- check X-Session --><body>Hello</body></html>"
        return resp

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.__exit__.return_value = False
    mock_client.get.side_effect = fake_get

    monkeypatch.setattr("cypherscan.plugins.web.httpx.Client", lambda **kwargs: mock_client)

    result = SolverEngine().solve("http://127.0.0.1:5000")
    assert result.found_flag == "CTF{jwt_none_triage}"
    assert any("JWT" in f.title and f.severity == "high" for f in result.findings)


def test_web_robots_pivot_and_solve_under_2s(monkeypatch: pytest.MonkeyPatch) -> None:
    expected_flag = "flag{robots_pivot_solved}"
    xored = bytes(b ^ 0x2A for b in expected_flag.encode("utf-8"))
    encoded_payload = base64.b64encode(xored.hex().encode("ascii")).decode("ascii")

    def fake_get(url: str, **_: object) -> MagicMock:
        resp = MagicMock()
        resp.url = url
        resp.headers = {}
        resp.cookies = {}
        if url.endswith("/robots.txt"):
            resp.status_code = 200
            resp.text = "User-agent: *\nDisallow: /secret_flag\nAllow: /assets/*\n"
            return resp
        if url.endswith("/secret_flag"):
            resp.status_code = 200
            resp.text = encoded_payload
            return resp
        if url.endswith("/sitemap.xml") or url.endswith("/.git/HEAD"):
            resp.status_code = 404
            resp.text = ""
            return resp
        resp.status_code = 200
        resp.text = "<html><body><h1>Welcome</h1></body></html>"
        return resp

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.__exit__.return_value = False
    mock_client.get.side_effect = fake_get

    monkeypatch.setattr("cypherscan.plugins.web.httpx.Client", lambda **kwargs: mock_client)

    started = time.perf_counter()
    result = SolverEngine().solve("http://127.0.0.1:5000")
    elapsed = time.perf_counter() - started

    assert result.found_flag == expected_flag
    assert "web:robots_path(/secret_flag)" in result.trace
    assert elapsed < 2.0
    assert result.elapsed_seconds < 2.0


def test_forensics_skips_strings_on_small_bytes(tmp_path: Path) -> None:
    plugin = ForensicsPlugin()
    ctx = SolveContext(
        flag_prefix="flag{",
        flag_patterns=build_flag_patterns("flag{"),
        temp_dir=tmp_path,
    )
    small_bytes = Artifact(kind=ArtifactKind.BYTES, data=b"deadbeef12345678")
    out = plugin.run(small_bytes, ctx)
    assert not any(f.title == "Extracted strings" for f in out.findings)


def test_rsa_small_e_attack() -> None:
    p = int(sympy.nextprime(2**512 + 111))
    q = int(sympy.nextprime(2**512 + 9999))
    n = p * q
    e = 3
    expected = "flag{rsa_small_e_cracked}"
    m = int.from_bytes(expected.encode("utf-8"), "big")
    c = pow(m, e, n)

    result = SolverEngine().solve(f"n = {n}\ne = {e}\nc = {c}")
    assert result.found_flag == expected
    assert "rsa:small_e" in result.trace


def test_rsa_wiener_attack() -> None:
    p = int(sympy.nextprime(3 * (2**255)))
    q = int(sympy.nextprime(2**256 + 987654321))
    n = p * q
    phi = (p - 1) * (q - 1)
    d = int(sympy.nextprime(2**40))
    while math.gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)

    expected = "flag{wiener_d_recovered}"
    m = int.from_bytes(expected.encode("utf-8"), "big")
    c = pow(m, e, n)

    result = SolverEngine().solve(f"n = {hex(n)}\ne = {hex(e)}\nc = {hex(c)}")
    assert result.found_flag == expected
    assert "rsa:wiener" in result.trace


def test_rsa_fermat_close_primes() -> None:
    p = int(sympy.nextprime(2**256 + 42))
    q = int(sympy.nextprime(p + 120))
    n = p * q
    e = 65537

    expected = "flag{fermat_close_primes}"
    m = int.from_bytes(expected.encode("utf-8"), "big")
    c = pow(m, e, n)

    result = SolverEngine().solve(f"n = {n}\ne = {e}\nc = {c}")
    assert result.found_flag == expected
    assert "rsa:fermat" in result.trace


def test_rsa_common_modulus_attack() -> None:
    p = int(sympy.nextprime(2**256 + 777))
    q = int(sympy.nextprime(2**256 + 888888))
    n = p * q
    e1, e2 = 17, 65537

    expected = "flag{common_mod_owned}"
    m = int.from_bytes(expected.encode("utf-8"), "big")
    c1 = pow(m, e1, n)
    c2 = pow(m, e2, n)

    payload = f"n = {n}\ne1 = {e1}\nc1 = {c1}\ne2 = {e2}\nc2 = {c2}"
    result = SolverEngine().solve(payload)
    assert result.found_flag == expected
    assert "rsa:common_modulus" in result.trace


def test_z3_constraint_solver() -> None:
    target = "flag{z3ok}"
    vals = [ord(ch) for ch in target]
    constraints = [
        f"ord(flag[{i}]) == {vals[i]}" if i % 2 == 0 else f"flag[{i - 1}] + flag[{i}] == {vals[i - 1] + vals[i]}"
        for i in range(len(vals))
    ]
    constraints.append(f"(flag[0] ^ flag[4]) == {vals[0] ^ vals[4]}")

    result = SolverEngine().solve("\n".join(constraints))
    assert result.found_flag == target
    assert "z3:solve" in result.trace


def test_pcap_tcp_stream_and_dns_exfiltration(tmp_path: Path) -> None:
    expected_flag = "flag{pcap_stream_reconstructed}"
    b64_payload = base64.b64encode(expected_flag.encode("utf-8")).decode("ascii")
    chunks = [b64_payload[i : i + 10] for i in range(0, len(b64_payload), 10)]

    gzip_body = gzip.compress(b"hint: inspect dns subdomains")
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Encoding: gzip\r\n"
        + f"Content-Length: {len(gzip_body)}\r\n\r\n".encode("ascii")
        + gzip_body
    )

    packets = [
        Ether()
        / IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=42424, dport=80, seq=1)
        / Raw(load=b"GET /status HTTP/1.1\r\nHost: ctf.local\r\n\r\n"),
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=80, dport=42424, seq=1)
        / Raw(load=http_resp),
    ]
    for idx, chunk in enumerate(chunks):
        packets.append(
            Ether()
            / IP(src="10.0.0.2", dst="8.8.8.8")
            / UDP(sport=50000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{chunk}.exfil.ctf"))
        )

    pcap_path = tmp_path / "challenge.pcap"
    wrpcap(str(pcap_path), packets)

    cls = classify_target(str(pcap_path))
    assert cls.kind == ArtifactKind.FILE
    assert cls.subtype == "PCAP"

    result = SolverEngine().solve(str(pcap_path))
    assert result.found_flag == expected_flag
    assert any(step.startswith("pcap:dns_exfil") for step in result.trace)
    assert any(f.title == "PCAP streams reassembled" for f in result.findings)


def test_png_red_channel_lsb_stego(tmp_path: Path) -> None:
    expected_flag = "flag{native_lsb_stego_solved}"
    b64_bytes = base64.b64encode(expected_flag.encode("utf-8"))

    img = Image.new("RGB", (64, 64), (120, 80, 40))
    pixels = list(img.get_flattened_data()) if hasattr(img, "get_flattened_data") else list(img.getdata())

    bit_idx = 0
    for byte in b64_bytes:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            r, g, b = pixels[bit_idx]
            pixels[bit_idx] = ((r & ~1) | bit, g, b)
            bit_idx += 1

    img.putdata(pixels)
    png_path = tmp_path / "lsb_stego.png"
    img.save(png_path)

    result = SolverEngine().solve(str(png_path))
    assert result.found_flag == expected_flag
    assert "stego:lsb(R)" in result.trace


def test_solver_repeating_xor_end_to_end() -> None:
    expected = "flag{rayon_multicore_xor}"
    key = b"KEY"
    cipher = bytes(b ^ key[i % len(key)] for i, b in enumerate(expected.encode("utf-8")))
    hex_payload = cipher.hex()

    result = SolverEngine().solve(hex_payload)
    assert result.found_flag == expected
    assert f"rust:repeating_xor(key={key.hex()})" in result.trace


def test_chamber_and_clove_themes_and_cli_flags() -> None:
    chamber = get_theme("chamber")
    assert chamber.primary == "#D4AF37"
    assert chamber.background == "#0F172A"
    assert chamber.secondary == "#94A3B8"
    assert chamber.solved == "#10B981"

    clove = get_theme("clove")
    assert clove.primary == "#F472B6"
    assert clove.secondary == "#2DD4BF"
    assert clove.accent == "#A78BFA"
    assert clove.solved == "#EC4899"
    assert all(len(line) <= 82 for line in clove.banner.splitlines())

    with pytest.raises(ValueError):
        get_theme("unknown")

    args = _build_parser().parse_args(["--theme", "clove", "--tui", "dummy_target"])
    assert args.theme == "clove"
    assert args.tui is True
    assert args.target == "dummy_target"


def test_tui_instantiation_and_widgets() -> None:
    async def _exercise() -> None:
        app = CypherScanTUI(theme_name="chamber")
        assert app.palette.name == "chamber"
        async with app.run_test() as pilot:
            assert isinstance(app.query_one("#target-input", Input), Input)
            assert isinstance(app.query_one("#solve-btn", Button), Button)
            assert isinstance(app.query_one("#theme-select", Select), Select)
            assert isinstance(app.query_one("#trace-tree", Tree), Tree)
            assert isinstance(app.query_one("#findings-table", DataTable), DataTable)
            assert isinstance(app.query_one("#solved-card", Static), Static)

            app.action_toggle_theme()
            await pilot.pause()
            assert app.palette.name == "clove"

    asyncio.run(_exercise())


def test_auto_unknown_ctf_prefix() -> None:
    patterns = build_flag_patterns()
    assert match_flag("printf{hello_world} return{status_ok} custom{placeholder}", patterns) is None
    assert match_flag("prefix SNUCTF{real_flag_body} suffix", patterns) == "SNUCTF{real_flag_body}"

    expected = "SNUCTF{auto_prefix_detection_works}"
    xored = bytes(b ^ 0x37 for b in expected.encode("utf-8"))
    payload = base64.b64encode(xored.hex().encode("ascii")).decode("ascii")

    result = SolverEngine().solve(payload)
    assert result.found_flag == expected
    assert result.trace == ["base64", "hex", "rust:xor(0x37)"]

    b64_only = base64.b64encode(b"SNUCTF{only_base64_encoded}").decode("ascii")
    b64_result = SolverEngine().solve(b64_only)
    assert b64_result.found_flag == "SNUCTF{only_base64_encoded}"
    assert b64_result.trace == ["base64"]


def test_osint_exif_gps_and_user_comment(tmp_path: Path) -> None:
    assert _is_ignored_domain("localhost") is True
    assert _is_ignored_domain("127.0.0.1") is True
    assert _is_ignored_domain("example.com") is True
    assert _is_ignored_domain("sub.example.com") is True

    img = Image.new("RGB", (64, 64), (30, 60, 90))
    exif = Image.Exif()
    exif[0x013B] = "CypherArtist"

    exif_ifd = exif.get_ifd(0x8769)
    exif_ifd[0x9286] = b"ASCII\x00\x00\x00flag{exif_gps_osint_win}"
    exif[0x8769] = exif_ifd

    gps_ifd = exif.get_ifd(0x8825)
    gps_ifd[1] = "N"
    gps_ifd[2] = (IFDRational(37, 1), IFDRational(46, 1), IFDRational(2964, 100))
    gps_ifd[3] = "W"
    gps_ifd[4] = (IFDRational(122, 1), IFDRational(25, 1), IFDRational(984, 100))
    exif[0x8825] = gps_ifd

    jpg_path = tmp_path / "osint_target.jpg"
    img.save(jpg_path, "JPEG", exif=exif)

    result = SolverEngine().solve(str(jpg_path))
    assert result.found_flag == "flag{exif_gps_osint_win}"
    assert "osint:exif_metadata" in result.trace
    assert any(
        "https://maps.google.com/?q=37.774900,-122.419400" in f.detail
        for f in result.findings
    )


def _build_zipcrypto_zip(filename: str, plaintext: bytes, password: bytes) -> bytes:
    crc_table: list[int] = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = ((c >> 1) ^ 0xEDB88320) if (c & 1) else (c >> 1)
        crc_table.append(c)

    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890

    def update(b: int) -> None:
        nonlocal k0, k1, k2
        k0 = (k0 >> 8) ^ crc_table[(k0 ^ b) & 0xFF]
        k1 = (k1 + (k0 & 0xFF)) & 0xFFFFFFFF
        k1 = (k1 * 134775813 + 1) & 0xFFFFFFFF
        k2 = (k2 >> 8) ^ crc_table[(k2 ^ ((k1 >> 24) & 0xFF)) & 0xFF]

    def stream_byte() -> int:
        temp = (k2 | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    for pb in password:
        update(pb)

    crc = zlib.crc32(plaintext) & 0xFFFFFFFF
    header = bytes(range(11)) + bytes([(crc >> 24) & 0xFF])
    enc_payload = bytearray()
    for p in header + plaintext:
        enc_payload.append(p ^ stream_byte())
        update(p)

    name_bytes = filename.encode("utf-8")
    comp_size = len(enc_payload)
    uncomp_size = len(plaintext)
    local_hdr = struct.pack(
        "<4sHHHHHIIIHH",
        b"PK\x03\x04",
        20,
        0x01,  # encrypted bit
        0,     # STORED
        0,
        0,
        crc,
        comp_size,
        uncomp_size,
        len(name_bytes),
        0,
    ) + name_bytes
    cd_offset = len(local_hdr) + comp_size
    cd_hdr = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        b"PK\x01\x02",
        20,
        20,
        0x01,
        0,
        0,
        0,
        crc,
        comp_size,
        uncomp_size,
        len(name_bytes),
        0,
        0,
        0,
        0,
        0,
        0,
    ) + name_bytes
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(cd_hdr),
        cd_offset,
        0,
    )
    return local_hdr + bytes(enc_payload) + cd_hdr + eocd


def test_forensics_encrypted_zip_pin_crack(tmp_path: Path) -> None:
    expected_flag = "flag{zip_pin_cracked_4242}"
    encoded = base64.b64encode(expected_flag.encode("utf-8"))
    zip_bytes = _build_zipcrypto_zip("secret.txt", encoded, b"4242")

    zip_path = tmp_path / "locked.zip"
    zip_path.write_bytes(zip_bytes)

    result = SolverEngine().solve(str(zip_path))
    assert result.found_flag == expected_flag
    assert "zip:extract(secret.txt)" in result.trace
    assert any(
        f.title == "Encrypted ZIP cracked" and "4242" in f.detail
        for f in result.findings
    )

    for locked_fixture in (
        Path(r"c:\Users\Balachandar A\Downloads\locked.zip"),
        Path("/mnt/c/Users/Balachandar A/Downloads/locked.zip"),
    ):
        if locked_fixture.is_file():
            locked_res = SolverEngine(flag_prefix="cspp{").solve(str(locked_fixture))
            assert locked_res.found_flag == "cspp{z1p_pin_brut3forced}"
            assert any(
                f.title == "Encrypted ZIP cracked" and "7531" in f.detail
                for f in locked_res.findings
            )
            break


def test_web_and_osint_timeout_resilience(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen_timeouts: list[object] = []

    def fake_client(**kwargs: object) -> MagicMock:
        seen_timeouts.append(kwargs.get("timeout"))
        client = MagicMock()
        client.__enter__.return_value = client
        client.__exit__.return_value = False
        client.get.side_effect = httpx.ReadTimeout("simulated 5s timeout")
        return client

    monkeypatch.setattr("cypherscan.plugins.web.httpx.Client", fake_client)
    monkeypatch.setattr("cypherscan.plugins.osint.httpx.Client", fake_client)

    ctx_offline = SolveContext(
        flag_prefix="flag{",
        flag_patterns=build_flag_patterns("flag{"),
        temp_dir=tmp_path,
    )

    web_out = WebPlugin().run(Artifact(kind=ArtifactKind.URL, data="https://slow.ctf.org"), ctx_offline)
    assert any("timed out" in f.title for f in web_out.findings)

    osint_off_calls_before = len(seen_timeouts)
    osint_off = OsintPlugin().run(Artifact(kind=ArtifactKind.URL, data="https://slow.ctf.org"), ctx_offline)
    assert len(seen_timeouts) == osint_off_calls_before  # offline default makes zero network calls
    assert any(f.title == "OSINT entities extracted" for f in osint_off.findings)

    ctx_online = SolveContext(
        flag_prefix="flag{",
        flag_patterns=build_flag_patterns("flag{"),
        temp_dir=tmp_path,
        osint_enabled=True,
        osint_timeout=5.0,
        osint_cache_dir=tmp_path / "osint_cache",
    )
    osint_out = OsintPlugin().run(Artifact(kind=ArtifactKind.URL, data="https://slow.ctf.org"), ctx_online)
    assert any(f.title == "OSINT network warnings" and "timed out" in f.detail for f in osint_out.findings)
    assert len(seen_timeouts) > osint_off_calls_before
    assert all(t == 5.0 for t in seen_timeouts)


def test_zero_width_stego_and_utf8_classification(tmp_path: Path) -> None:
    expected_flag = "flag{zero_width_stego_found}"
    bits = "".join(f"{b:08b}" for b in expected_flag.encode("utf-8"))

    # Standard mapping: U+200B = 0, U+200C = 1 (with BOM/ZWJ noise)
    zw_payload = "\ufeffHello\u200d " + "".join("\u200b" if bit == "0" else "\u200c" for bit in bits) + "world!"

    res_text = SolverEngine().solve(zw_payload)
    assert res_text.found_flag == expected_flag
    assert "stego:zero_width" in res_text.trace
    assert any(f.title == "Zero-width steganography decoded" for f in res_text.findings)

    # Inverse mapping: U+200B = 1, U+200C = 0 in a UTF-8 file
    inv_zw_payload = "Cover text " + "".join("\u200c" if bit == "0" else "\u200b" for bit in bits)
    utf8_file = tmp_path / "zw_note.txt"
    utf8_file.write_text(inv_zw_payload, encoding="utf-8")

    cls = classify_target(str(utf8_file))
    assert cls.kind == ArtifactKind.FILE
    assert cls.subtype == "TEXT"

    res_file = SolverEngine().solve(str(utf8_file))
    assert res_file.found_flag == expected_flag
    assert "stego:zero_width" in res_file.trace


def test_forensics_wav_16bit_lsb_stego(tmp_path: Path) -> None:
    expected_flag = "flag{wav_16bit_lsb_cracked}"
    payload = base64.b64encode(expected_flag.encode("utf-8")) + b"\x00"
    bits = [((byte >> shift) & 1) for byte in payload for shift in range(7, -1, -1)]

    total_samples = max(len(bits) + 64, 512)
    samples = []
    for idx in range(total_samples):
        carrier = int(4000 * math.sin(idx * 0.1))
        if idx < len(bits):
            sample = (carrier & ~1) | bits[idx]
        else:
            sample = carrier & ~1
        samples.append(sample)

    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(struct.pack(f"<{len(samples)}h", *samples))

    wav_bytes = buf.getvalue()
    wav_path = tmp_path / "hidden.wav"
    wav_path.write_bytes(wav_bytes)

    cls = classify_target(str(wav_path))
    assert cls.kind == ArtifactKind.FILE
    assert cls.subtype == "WAV"

    result = SolverEngine().solve(str(wav_path))
    assert result.found_flag == expected_flag
    assert "stego:wav_lsb" in result.trace
    assert any(
        f.title == "WAV 16-bit PCM LSB hidden data extracted"
        for f in result.findings
    )

    # Verify non-PCM/compressed WAV header is ignored gracefully without crashing
    fake_float_wav = b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x03\x00\x01\x00\x40\x1f\x00\x00\x80\x3e\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00"
    ctx = SolveContext(
        flag_prefix="flag{",
        flag_patterns=build_flag_patterns("flag{"),
        temp_dir=tmp_path,
    )
    out = ForensicsPlugin().run(Artifact(kind=ArtifactKind.BYTES, data=fake_float_wav, subtype="WAV"), ctx)
    assert out.artifacts == []

    for whisper_fixture in (
        Path(r"c:\Users\Balachandar A\Downloads\whisper.wav"),
        Path("/mnt/c/Users/Balachandar A/Downloads/whisper.wav"),
    ):
        if whisper_fixture.is_file():
            w_cls = classify_target(str(whisper_fixture))
            assert w_cls.description == "Local file (WAV audio)"
            w_res = SolverEngine(flag_prefix="cspp{").solve(str(whisper_fixture))
            assert w_res.found_flag == "cspp{wav_sample_lsb}"
            assert "stego:wav_lsb" in w_res.trace
            break


def _synthesize_morse_wav(text: str, framerate: int = 8000) -> bytes:
    reverse_morse = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
        "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
        "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
        "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
        "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
        "Z": "--..",
        "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
        "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    }
    dot_n = int(0.05 * framerate)
    dash_n = int(0.15 * framerate)
    intra_n = int(0.05 * framerate)
    inter_n = int(0.15 * framerate)
    word_n = int(0.35 * framerate)
    freq = 800.0

    def _tone(n: int) -> list[int]:
        return [int(16000 * math.sin(2.0 * math.pi * freq * i / framerate)) for i in range(n)]

    samples: list[int] = [0] * inter_n
    words = text.upper().split(" ")
    for w_idx, word in enumerate(words):
        for c_idx, ch in enumerate(word):
            code = reverse_morse[ch]
            for s_idx, sym in enumerate(code):
                samples.extend(_tone(dash_n if sym == "-" else dot_n))
                if s_idx + 1 < len(code):
                    samples.extend([0] * intra_n)
            if c_idx + 1 < len(word):
                samples.extend([0] * inter_n)
        if w_idx + 1 < len(words):
            samples.extend([0] * word_n)
    samples.extend([0] * inter_n)

    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(framerate)
        wf.writeframes(struct.pack(f"<{len(samples)}h", *samples))
    return buf.getvalue()


def test_forensics_wav_morse_code(tmp_path: Path) -> None:
    phrase_wav = tmp_path / "morse_phrase.wav"
    phrase_wav.write_bytes(_synthesize_morse_wav("MORSE CODE"))

    phrase_res = SolverEngine().solve(str(phrase_wav))
    assert any(
        f.title == "WAV Morse code decoded" and "MORSE CODE" in f.detail and "morse code" in f.detail
        for f in phrase_res.findings
    )
    assert phrase_res.decoded_answer == "MORSE CODE"
    assert phrase_res.candidate_flag == "flag{morse_code}"

    # Multi-layer: WAV Morse -> Base32 -> flag
    b32_payload = base64.b32encode(b"cspp{wav_morse}").decode("ascii")
    flag_wav = tmp_path / "morse_flag.wav"
    flag_wav.write_bytes(_synthesize_morse_wav(b32_payload))

    flag_res = SolverEngine(flag_prefix="cspp{").solve(str(flag_wav))
    assert flag_res.found_flag == "cspp{wav_morse}"
    assert flag_res.trace == ["stego:wav_morse", "base32"]

    # Silent WAV skips gracefully without crashing
    silent_buf = io.BytesIO()
    with wave.open(silent_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(b"\x00\x00" * 400)
    ctx = SolveContext(flag_prefix="flag{", flag_patterns=build_flag_patterns("flag{"), temp_dir=tmp_path)
    silent_out = ForensicsPlugin().run(Artifact(kind=ArtifactKind.BYTES, data=silent_buf.getvalue(), subtype="WAV"), ctx)
    assert not any(f.title == "WAV Morse code decoded" for f in silent_out.findings)

    for beeps_fixture in (
        Path(r"c:\Users\Balachandar A\Downloads\beeps.wav"),
        Path("/mnt/c/Users/Balachandar A/Downloads/beeps.wav"),
    ):
        if beeps_fixture.is_file():
            b_cls = classify_target(str(beeps_fixture))
            assert b_cls.description == "Local file (WAV audio)"
            b_res = SolverEngine(flag_prefix="cspp{").solve(str(beeps_fixture))
            assert b_res.artifacts_processed >= 3
            assert b_res.decoded_answer == "MORSECODE2026"
            assert b_res.candidate_flag == "cspp{morsecode2026}"
            assert b_res.candidate_trace == ["stego:wav_morse"]
            assert any(
                f.title == "WAV Morse code decoded" and "MORSECODE2026" in f.detail
                for f in b_res.findings
            )
            break


def test_crypto_bitwise_rol_ror_and_xor() -> None:
    payload = "41c1d9d98149d3f9e111c171a0d911d97139112971b1"
    result = SolverEngine(flag_prefix="cspp{").solve(payload)
    assert result.found_flag == "cspp{b1twise_pipeline}"
    assert result.trace == ["hex", "ror_3", "rust:xor(0x4b)"]


def test_cli_and_engine_file_path_vs_text_classification(tmp_path: Path) -> None:
    # Existing binary file with 'cspp' in filename must read bytes, never transform path string
    bin_file = tmp_path / "cspp_test.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03\xfe\xff")

    cls = classify_target(str(bin_file))
    assert cls.kind == ArtifactKind.FILE
    res_bin = SolverEngine(flag_prefix="cspp{").solve(str(bin_file))
    assert res_bin.found_flag is None
    assert res_bin.decoded_answer is None

    # Existing file containing an encoded flag reads its contents
    encoded_file = tmp_path / "cspp_payload.bin"
    encoded_file.write_bytes(base64.b64encode(b"cspp{file_bytes_only}"))
    res_encoded = SolverEngine(flag_prefix="cspp{").solve(str(encoded_file))
    assert res_encoded.found_flag == "cspp{file_bytes_only}"

    # Missing explicit file path emits diagnostic and raises FileNotFoundError rather than Text input
    missing_path = str(tmp_path / "missing_cspp_test.bin")
    assert looks_like_file_path(missing_path) is True
    assert looks_like_file_path("/mnt/c/Users/missing/file.zip") is True
    assert looks_like_file_path("SGVsbG8vd29ybGQ=") is False
    with pytest.raises(FileNotFoundError):
        classify_target(missing_path)
    assert cli_main(["-f", "cspp{", missing_path]) == 2


def test_osint_stage1_entity_extraction_and_cli_flags() -> None:
    sample = (
        "Leak: Alice.Smith@ACME-CORP.org contacted @ctf_hunter & https://github.com/Alice_CTF "
        "via https://api.acme-corp.org/v1/status and 93.184.216.34 or [2001:0db8:0000:0000::1]. "
        "Hashes: d41d8cd98f00b204e9800998ecf8427e 00000000000000000000000000000000 "
        "logo@2x.png report.pdf"
    )
    entities = extract_entities(sample)
    pairs = {(e.entity_type, e.value) for e in entities}

    assert ("email", "alice.smith@acme-corp.org") in pairs
    assert ("handle", "ctf_hunter") in pairs
    assert ("handle", "alice_ctf") in pairs
    assert ("url", "https://api.acme-corp.org/v1/status") in pairs
    assert ("domain", "acme-corp.org") in pairs
    assert ("domain", "api.acme-corp.org") in pairs
    assert ("ip", "93.184.216.34") in pairs
    assert ("ip", "2001:db8::1") in pairs
    assert ("hash", "d41d8cd98f00b204e9800998ecf8427e") in pairs
    assert ("hash", "00000000000000000000000000000000") not in pairs
    assert ("domain", "report.pdf") not in pairs
    assert ("email", "logo@2x.png") not in pairs

    # CLI flags default offline and accept --osint / --heavy-osint
    args_default = _build_parser().parse_args(["cipher.txt"])
    assert args_default.osint is False
    assert args_default.osint_timeout == 5.0
    assert args_default.osint_concurrency == 4
    assert args_default.osint_depth == 2

    args_osint = _build_parser().parse_args(
        ["--heavy-osint", "--osint-timeout", "3.5", "--osint-concurrency", "2", "--osint-depth", "1", "target"]
    )
    assert args_osint.osint is True
    assert args_osint.osint_timeout == 3.5
    assert args_osint.osint_concurrency == 2
    assert args_osint.osint_depth == 1


def test_osint_stage2_cache_ttl_and_rate_limiter(tmp_path: Path) -> None:
    now = 1000.0
    cache = OsintCache(tmp_path / "cache", time_fn=lambda: now)

    assert cache.get("dns_txt", "acme-corp.org") == (False, None)
    cache.set("dns_txt", "acme-corp.org", ["v=spf1 ~all"], ttl_seconds=60.0)
    assert cache.get("dns_txt", "acme-corp.org") == (True, ["v=spf1 ~all"])

    now = 1061.0
    assert cache.get("dns_txt", "acme-corp.org") == (False, None)

    sleeps: list[float] = []
    mono = 10.0
    limiter = HostRateLimiter(
        min_interval=0.2,
        base_backoff=1.0,
        max_backoff=8.0,
        monotonic_fn=lambda: mono,
        sleep_fn=sleeps.append,
    )
    limiter.acquire("dns.google")
    limiter.acquire("dns.google")
    assert sleeps == pytest.approx([0.2])

    backoff_1 = limiter.record_rate_limit("api.github.com")
    backoff_2 = limiter.record_rate_limit("api.github.com", retry_after=3.5)
    assert backoff_1 == 1.0
    assert backoff_2 == 3.5
    assert limiter.cooldown_remaining("api.github.com") == pytest.approx(3.5)
    limiter.record_success("api.github.com")


def test_osint_pivoting_depth_limit_and_caching(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called_urls: list[str] = []

    class FakeResp:
        def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = text
            self.headers: dict[str, str] = {}

        def json(self) -> Any:
            return self._payload

    def fake_get(url: str, *args: object, **kwargs: object) -> FakeResp:
        called_urls.append(url)
        if "dns.google/resolve?name=hop1.osint-lab.org&type=TXT" in url:
            return FakeResp(200, {"Answer": [{"type": 16, "data": '"pivot to hop2.osint-lab.org"'}]})
        if "dns.google/resolve?name=hop2.osint-lab.org&type=TXT" in url:
            encoded = base64.b64encode(b"flag{osint_bfs_pivot_win}").decode("ascii")
            return FakeResp(200, {"Answer": [{"type": 16, "data": f'"{encoded}"'}]})
        if "dns.google/resolve" in url:
            return FakeResp(200, {"Answer": []})
        if "crt.sh" in url:
            return FakeResp(200, [])
        if "web.archive.org" in url:
            return FakeResp(200, [])
        return FakeResp(404)

    def fake_client(**kwargs: object) -> MagicMock:
        client = MagicMock()
        client.__enter__.return_value = client
        client.__exit__.return_value = False
        client.get.side_effect = fake_get
        return client

    monkeypatch.setattr("cypherscan.plugins.osint.httpx.Client", fake_client)

    cache_dir = tmp_path / "osint_cache"

    # 1. Offline default never touches network
    offline_res = SolverEngine(osint_enabled=False, osint_cache_dir=cache_dir).solve("Check hop1.osint-lab.org")
    assert offline_res.found_flag is None
    assert called_urls == []

    # 2. osint_max_depth=1 fetches hop1 only; hop2 arrives at osint_hops=1 so hop2 DNS lookup is blocked
    shallow_res = SolverEngine(
        osint_enabled=True,
        osint_max_depth=1,
        osint_cache_dir=cache_dir,
    ).solve("Check hop1.osint-lab.org")
    assert shallow_res.found_flag is None
    assert any("hop1.osint-lab.org" in u for u in called_urls)
    assert not any("hop2.osint-lab.org" in u for u in called_urls)

    # 3. osint_max_depth=2 pivots from hop1 -> hop2 -> base64 decode -> captures flag, reusing hop1 cache
    calls_before_depth2 = len(called_urls)
    deep_res = SolverEngine(
        osint_enabled=True,
        osint_max_depth=2,
        osint_cache_dir=cache_dir,
    ).solve("Check hop1.osint-lab.org")
    assert deep_res.found_flag == "flag{osint_bfs_pivot_win}"
    new_calls = called_urls[calls_before_depth2:]
    assert not any("hop1.osint-lab.org" in u for u in new_calls)  # served from SQLite cache
    assert any("hop2.osint-lab.org" in u for u in new_calls)
