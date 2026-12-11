from __future__ import annotations

import base64
import gzip
import hashlib
import json
import struct
import zlib
from pathlib import Path

import pytest

from cypherscan.classifier import classify_bundle, classify_target
from cypherscan.engine import SolverEngine
from cypherscan.models import Artifact, ArtifactKind, SolveContext
from cypherscan.plugins.binary import BinaryPlugin
from cypherscan.plugins.crypto import recover_lcg_params
from cypherscan.plugins.forensics import ForensicsPlugin

_REPO_ROOT = Path(__file__).resolve().parent.parent
_MANIFEST_PATH = _REPO_ROOT / "bench_data" / "manifest.json"

_EXPECTED_PLUGINS_BY_CATEGORY: dict[str, set[str]] = {
    "topology": {"logic_audit"},
    "steganography": {"pcap_stego"},
    "signals": {"logic_audit", "forensics"},
    "scheduling": {"logic_audit"},
    "reversing": {"logic_audit", "forensics", "binary", "rsa_z3"},
    "reverse engineering": {"binary", "rsa_z3"},
    "quantum": {"logic_audit", "rsa_z3", "forensics"},
    "policy / temporal logic": {"logic_audit"},
    "logic": {"logic_audit"},
    "ledger integrity": {"logic_audit"},
    "forensics / image": {"forensics", "logic_audit"},
    "forensics / flash": {"forensics", "logic_audit"},
    "forensics / database": {"forensics", "logic_audit"},
    "forensics / cryptography": {"crypto", "rsa_z3"},
    "forensics": {"forensics", "logic_audit"},
    "file formats": {"forensics"},
    "error correction": {"rsa_z3"},
}


def _load_manifest() -> dict:
    if not _MANIFEST_PATH.is_file():
        pytest.skip("bench_data/manifest.json not present; run scripts/prepare_ctf_bench.py")
    return json.loads(_MANIFEST_PATH.read_text(encoding="utf-8-sig"))


def _resolve_chal_dir(entry: dict) -> Path:
    ext = entry.get("extracted_dir")
    if ext:
        p = Path(ext)
        if p.is_dir():
            return p
    arch = entry.get("archive_name")
    if arch:
        p2 = _REPO_ROOT / "bench_data" / "challenges" / Path(arch).stem
        if p2.is_dir():
            return p2
    raise FileNotFoundError(f"Unpacked challenge directory missing for {entry.get('title')}")


def _by_slug(manifest: dict, slug: str) -> dict:
    for entry in manifest["challenges"]:
        arch = entry.get("archive_name")
        if arch and Path(arch).stem == slug:
            return entry
    raise KeyError(f"Challenge slug not found in manifest: {slug}")


def test_classifier_routing_accuracy_across_manifest() -> None:
    manifest = _load_manifest()
    linked = [c for c in manifest["challenges"] if c.get("extracted_dir")]
    assert len(linked) >= 20

    hits = 0
    misses: list[str] = []
    for chal in linked:
        chal_dir = _resolve_chal_dir(chal)
        res = classify_bundle(chal_dir, brief=chal["brief"])
        assert res.kind == ArtifactKind.FILE
        assert res.recommended_plugins

        expected = _EXPECTED_PLUGINS_BY_CATEGORY.get(chal["category"].strip().lower(), set())
        top3 = set(res.recommended_plugins[:3])
        if expected & top3:
            hits += 1
        else:
            misses.append(f"{chal['title']} ({chal['category']}): got {res.recommended_plugins[:3]}")

    accuracy = hits / len(linked)
    assert accuracy >= 0.90, f"Classifier routing accuracy {accuracy:.1%} < 90%: misses={misses}"

    # Verify classify_target accepts challenge directory directly
    sample_dir = _resolve_chal_dir(_by_slug(manifest, "bloodred-the-row-that-instructs"))
    t_res = classify_target(str(sample_dir))
    assert t_res.subtype == "DIRECTORY"
    assert "logic_audit" in t_res.recommended_plugins[:2]


@pytest.mark.parametrize(
    ("slug", "expected_plugin", "expected_title_substr"),
    [
        ("bloodred-black-png-cascade", "pcap_stego", "LSB repetition-coded stream decoded"),
        ("bloodred-the-row-that-instructs", "logic_audit", "Ledger integrity violation"),
        ("bloodred-precedence-of-silence", "logic_audit", "Policy precedence violation"),
        ("bloodred-black-format-archaeology", "forensics", "NBX2 record"),
        ("bloodred-the-parity-of-faults", "rsa_z3", "2D XOR parity grid reconstructed"),
        ("bloodred-the-decoy-that-scored", "crypto", "Multi-stage parity + LCG + compressed blob solved"),
        ("bloodred-black-vm-cipher", "binary", "Register VM bytecode solved"),
    ],
)
def test_benchmark_deterministic_challenges_end_to_end(
    slug: str,
    expected_plugin: str,
    expected_title_substr: str,
) -> None:
    manifest = _load_manifest()
    entry = _by_slug(manifest, slug)
    chal_dir = _resolve_chal_dir(entry)

    result = SolverEngine(flag_prefix="flag{").solve(str(chal_dir))
    assert result.found_flag is not None and result.found_flag.startswith("flag{"), (
        f"{slug} failed to recover flag; findings={[f.title for f in result.findings]}"
    )
    assert "<" not in result.found_flag and ">" not in result.found_flag
    assert any(
        f.plugin == expected_plugin and expected_title_substr in f.title
        for f in result.findings
    ), f"{slug} missing expected finding ({expected_plugin}: {expected_title_substr})"


@pytest.mark.parametrize(
    ("slug", "expected_plugin", "expected_title_substr", "expected_prefix"),
    [
        ("bloodred-black-elf-guard", "binary", "ELF argument check solved via emulation", "flag{"),
        ("instruction-zero", "logic_audit", "Trace-inferred multi-bank opcode stream reconstructed", "BOOT0{"),
        ("last-good-boot", "logic_audit", "Dual-bank boot ROM rollback selected", "BOOT0{"),
        ("deleted-twice", "logic_audit", "Journaled filesystem recovery completed", "BOOT0{"),
        ("unclaimed-page", "logic_audit", "Allocator history and bank seals verified", "flag{"),
    ],
)
def test_benchmark_tier2_challenges_end_to_end(
    slug: str,
    expected_plugin: str,
    expected_title_substr: str,
    expected_prefix: str,
) -> None:
    manifest = _load_manifest()
    entry = _by_slug(manifest, slug)
    chal_dir = _resolve_chal_dir(entry)

    result = SolverEngine(flag_prefix="flag{").solve(str(chal_dir))
    assert result.found_flag is not None and result.found_flag.startswith(expected_prefix), (
        f"{slug} failed to recover {expected_prefix} flag; findings={[f.title for f in result.findings]}"
    )
    assert "<" not in result.found_flag and ">" not in result.found_flag
    assert any(
        f.plugin == expected_plugin and expected_title_substr in f.title
        for f in result.findings
    ), f"{slug} missing expected finding ({expected_plugin}: {expected_title_substr})"


@pytest.mark.parametrize(
    ("slug", "expected_plugin", "expected_title_substr"),
    [
        ("unpaired-carrier", "logic_audit", "Relay carrier shares reconstructed"),
        ("erase-before-reading", "logic_audit", "Basis-conditioned bit-stream decoded"),
        ("wrong-floor", "logic_audit", "Route survey plate IDs reconstructed"),
        ("the-language-with-two-yesterdays", "logic_audit", "Indexical scope resolved"),
    ],
)
def test_benchmark_track_a_challenges_end_to_end(
    slug: str,
    expected_plugin: str,
    expected_title_substr: str,
) -> None:
    manifest = _load_manifest()
    entry = _by_slug(manifest, slug)
    chal_dir = _resolve_chal_dir(entry)

    result = SolverEngine(flag_prefix="flag{").solve(str(chal_dir))
    assert result.found_flag is not None and result.found_flag.startswith("flag{"), (
        f"{slug} failed to recover flag; findings={[f.title for f in result.findings]}"
    )
    assert "<" not in result.found_flag and ">" not in result.found_flag
    assert any(
        f.plugin == expected_plugin and expected_title_substr in f.title
        for f in result.findings
    ), f"{slug} missing expected finding ({expected_plugin}: {expected_title_substr})"


def test_benchmark_unmatched_witness_that_never_came() -> None:
    manifest = _load_manifest()
    unmatched = manifest.get("unmatched_archives") or []
    assert any(u.get("archive_name") == "bloodred-the-witness-that-never-came.zip" for u in unmatched)

    chal_dir = _REPO_ROOT / "bench_data" / "challenges" / "bloodred-the-witness-that-never-came"
    if not chal_dir.is_dir():
        pytest.skip("bloodred-the-witness-that-never-came not unpacked")

    res = SolverEngine(flag_prefix="flag{").solve(str(chal_dir))
    assert res.found_flag is not None and res.found_flag.startswith("flag{")
    assert any(
        f.plugin == "logic_audit" and f.title == "Non-quorate required witness message identified"
        for f in res.findings
    )


@pytest.mark.parametrize(
    ("slug", "expected_titles"),
    [
        (
            "QUANTUM_GHOST_Player_v4",
            (
                "Post-rekey calibration & replacement chain reconciled",
                "Quorum attestation rounds & image integrity verified",
            ),
        ),
        (
            "ENTROPY_Player_v3",
            (
                "NAND EEPROM geometry & OOB metadata parsed",
                "NAND edge transaction & sensor provenance correlated",
            ),
        ),
        (
            "FRAME_ZERO_V6R1_Player",
            (
                "SQLite WAL & PGJ4 page pool reconciled",
                "Camera bank records & dispatch telemetry triaged",
            ),
        ),
    ],
)
def test_benchmark_track_b_forensics_bundles(
    slug: str,
    expected_titles: tuple[str, ...],
) -> None:
    manifest = _load_manifest()
    entry = _by_slug(manifest, slug)
    chal_dir = _resolve_chal_dir(entry)

    cls = classify_bundle(chal_dir, brief=entry["brief"])
    assert cls.recommended_plugins[0] == "forensics", f"{slug} routed to {cls.recommended_plugins}"

    res = SolverEngine(flag_prefix="flag{").solve(str(chal_dir))
    assert res.elapsed_seconds < 10.0, f"{slug} took too long: {res.elapsed_seconds:.2f}s"
    found_titles = {f.title for f in res.findings}
    for title in expected_titles:
        assert title in found_titles, f"{slug} missing finding '{title}' (got {sorted(found_titles)})"


def test_benchmark_logic_challenges_findings() -> None:
    manifest = _load_manifest()
    for slug, expected_title in (
        ("the-building-with-an-inside-edge", "Topology closed-walk parity analysis"),
        ("harvest-at-the-end-of-time", "Retention migration schedule analyzed"),
        ("approved-yesterday", "Unauthorized approval detected"),
        ("the-day-that-rejected-itself", "Causal history verification"),
    ):
        entry = _by_slug(manifest, slug)
        chal_dir = _resolve_chal_dir(entry)
        res = SolverEngine(flag_prefix="flag{").solve(str(chal_dir))
        assert any(f.title == expected_title for f in res.findings), f"{slug} missing {expected_title}"


def test_generic_lcg_nbx2_and_vm_unit(tmp_path: Path) -> None:
    # 1. Generic LCG integer recovery with power-of-two modulus
    m = 2**31
    a, c, x = 1103515245, 12345, 77
    seq = [x]
    for _ in range(5):
        x = (a * x + c) % m
        seq.append(x)
    lcg_txt = "\n".join([f"modulus = {m}"] + [f"x{i} = {seq[i]}" for i in range(5)])
    rec = recover_lcg_params(lcg_txt)
    assert rec is not None
    assert rec[3] == seq[5]

    # 2. Synthetic NBX2 container with version 1 key + version 2 compressed/XORed record + decoy
    key = b"k3y!"
    real_plain = b"flag{synthetic_nbx2_ok}"
    decoy_plain = b"flag{synthetic_decoy_no}"
    real_enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(zlib.compress(real_plain)))
    decoy_enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(zlib.compress(decoy_plain)))

    def _rec_v1(rid: int, name: bytes, data: bytes) -> bytes:
        body = struct.pack("<BBHB", 1, 1, rid, len(name)) + name + struct.pack("<H", len(data)) + data
        return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)

    def _rec_v2(rid: int, name: bytes, ref: int, data: bytes) -> bytes:
        body = struct.pack("<BBHB", 2, 2, rid, len(name)) + name + struct.pack("<HBH", ref, 1, len(data)) + data
        return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)

    hdr = struct.pack("<4sBBHI", b"NBX2", 2, 0, 3, 0xDEADBEEF)
    blob = hdr + _rec_v1(1, b"k", key) + _rec_v2(2, b"decoy", 1, decoy_enc) + _rec_v2(3, b"payload", 1, real_enc)
    ctx = SolveContext(flag_prefix="flag{", flag_patterns=[], temp_dir=tmp_path)
    out = ForensicsPlugin().run(Artifact(kind=ArtifactKind.BYTES, data=blob, subtype="CUSTOM_CONTAINER"), ctx)
    assert any(a.data == "flag{synthetic_nbx2_ok}" for a in out.artifacts)

    # 3. Synthetic VM bytecode with dead register noise
    target = b"flag{vm_ok}"
    prog = bytearray()
    for idx, ch in enumerate(target):
        xored = ch ^ 0x55
        chk = (xored + 3) & 0xFF
        prog += bytes([0x70, 0x01, idx, 0x21, 0x01, 0x55, 0x30, 0x01, 0x03, 0x50, 0x01, chk])
        prog += bytes([0x21, 0x0E, 0x99])  # dead op on r14
    prog.append(0x60)
    vm_out = BinaryPlugin().run(Artifact(kind=ArtifactKind.BYTES, data=bytes(prog), subtype="BINARY"), ctx)
    assert any(a.data == "flag{vm_ok}" for a in vm_out.artifacts)
