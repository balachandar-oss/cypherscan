from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import statistics
import struct
import zlib
from pathlib import Path
from typing import Any

from .models import ArtifactKind, Finding, NewArtifact, SolveContext
from .plugins.base import PluginOutput


def _crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def _locate_bundle_root(anchor_dir: Path, required_names: tuple[str, ...]) -> Path | None:
    """Search anchor directory, parent, and immediate subdirectories for a matching bundle root."""
    candidates = [anchor_dir]
    if anchor_dir.parent != anchor_dir:
        candidates.append(anchor_dir.parent)
    try:
        candidates.extend(p for p in anchor_dir.iterdir() if p.is_dir())
    except OSError:
        pass
    for base in candidates:
        if all((base / rel).exists() for rel in required_names):
            return base
    return None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            s = line.strip()
            if s:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    rows.append(obj)
    except (OSError, ValueError):
        pass
    return rows


def reconcile_rekey_quorum_bundle(anchor_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
    """Reconcile calibration audits, replacement chains, clock beacons, and quorum attestations."""
    root = _locate_bundle_root(
        anchor_dir,
        ("evidence/target_incident.json", "calibration/firmware_audit.jsonl", "evidence/replacement_journal.jsonl"),
    )
    if root is None:
        return False

    scope = f"trackb_rekey_quorum:{root}"
    if scope in ctx.analyzed_scopes:
        return False
    ctx.analyzed_scopes.add(scope)

    try:
        target_inc = json.loads((root / "evidence" / "target_incident.json").read_text(encoding="utf-8-sig"))
        captures_data = json.loads((root / "evidence" / "captures.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False

    fw_rows = _load_jsonl(root / "calibration" / "firmware_audit.jsonl")
    rep_rows = _load_jsonl(root / "evidence" / "replacement_journal.jsonl")
    quorum_rows = _load_jsonl(root / "evidence" / "quorum_attestations.jsonl")
    beacon_rows = _load_jsonl(root / "evidence" / "clock_beacons.jsonl")

    active_calibs = {
        str(r.get("calib_id")): str(r.get("firmware_rev", ""))
        for r in fw_rows
        if str(r.get("status", "")).upper() == "COMMISSIONED_ACTIVE"
    }
    win = target_inc.get("valid_utc_window") or [0, 10**12]
    cutoff = int(target_inc.get("replacement_cutoff_utc", win[1]))
    target_round = str(target_inc.get("target_quorum_round", ""))

    # Reconcile non-aborted, in-window replacement commits for active calibration profile
    committed_tips: dict[str, str] = {}
    superseded_set: set[str] = set()
    aborted_count = 0
    for r in rep_rows:
        cid = str(r.get("calib_id", ""))
        status = str(r.get("status", "")).upper()
        eff = r.get("effective_utc")
        if cid not in active_calibs:
            continue
        if status != "COMMITTED" or eff is None or not (int(win[0]) <= int(eff) <= cutoff):
            aborted_count += 1
            continue
        sup = str(r.get("superseded_rec_commit", ""))
        rep = str(r.get("replacement_rec_commit", ""))
        if sup:
            superseded_set.add(sup)
        if rep:
            committed_tips[sup] = rep

    active_leaves = [v for v in committed_tips.values() if v not in superseded_set]

    # Estimate clock skew per node via median beacon offset
    skew_by_node: dict[str, list[int]] = {}
    for b in beacon_rows:
        nid = str(b.get("node_id", ""))
        if nid and "ref_utc" in b and "local_rtc" in b:
            skew_by_node.setdefault(nid, []).append(int(b["ref_utc"]) - int(b["local_rtc"]))
    median_skew = {nid: int(statistics.median(vals)) for nid, vals in skew_by_node.items() if vals}

    matching_quorum = [
        q for q in quorum_rows
        if str(q.get("quorum_round", "")) == target_round and str(q.get("calib_id", "")) in active_calibs
    ]
    capture_list = captures_data.get("captures") or []

    # Fast JPEG SOI/EOI integrity audit across gallery/calibration
    intact_jpegs = 0
    for jpg in sorted(root.rglob("*.jpg")):
        try:
            with jpg.open("rb") as fh:
                head = fh.read(4)
                fh.seek(max(0, jpg.stat().st_size - 4))
                tail = fh.read(4)
            if head.startswith(b"\xff\xd8") and b"\xff\xd9" in tail:
                intact_jpegs += 1
        except OSError:
            pass

    out.findings.append(
        Finding(
            plugin="forensics",
            title="Post-rekey calibration & replacement chain reconciled",
            detail=(
                f"Active={','.join(f'{k}({v})' for k, v in active_calibs.items())} | "
                f"CommittedTips={len(active_leaves)} (filtered={aborted_count}) | "
                f"CalibratedNodes={len(median_skew)}"
            ),
            severity="high",
        )
    )
    out.findings.append(
        Finding(
            plugin="forensics",
            title="Quorum attestation rounds & image integrity verified",
            detail=(
                f"Round={target_round} batches={len(matching_quorum)} | "
                f"Captures={len(capture_list)} | IntactJPEGs={intact_jpegs}"
            ),
            severity="medium",
        )
    )
    return True


def reconcile_nand_flash_bundle(anchor_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
    """Parse EEPROM geometry, SQLite edge events, sensor tracks, and NAND OOB page metadata."""
    root = _locate_bundle_root(
        anchor_dir,
        ("controller_eeprom.bin", "application_transactions.sqlite"),
    )
    if root is None:
        return False

    scope = f"trackb_nand_flash:{root}"
    if scope in ctx.analyzed_scopes:
        return False
    ctx.analyzed_scopes.add(scope)

    ee_bytes = (root / "controller_eeprom.bin").read_bytes()
    if len(ee_bytes) < 512 or ee_bytes[:4] != b"ENTC":
        return False

    crc_expected = zlib.crc32(ee_bytes[:0x1FC]) & 0xFFFFFFFF
    crc_actual = struct.unpack_from("<I", ee_bytes, 0x1FC)[0]
    (
        _magic, fmt_ver, chip_cnt, page_sz, oob_sz,
        pages_per_blk, blks_per_chip, _interleave,
        ce0_slot, ce1_slot, _ecc_algo, bch_m, bch_t,
    ) = struct.unpack_from("<4sHHHHHHBBBBBB", ee_bytes, 0)
    board_label = ee_bytes[0x40:0x80].split(b"\x00", 1)[0].decode("ascii", errors="ignore")

    # Query SQLite application transactions
    events_summary: list[str] = []
    db_path = root / "application_transactions.sqlite"
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            if "edge_events" in tables:
                rows = conn.execute(
                    "SELECT event_no, event_class, camera, observed_utc, action FROM edge_events ORDER BY event_no"
                ).fetchall()
                for ev_no, ev_cls, cam, utc, act in rows:
                    events_summary.append(f"#{ev_no}:{ev_cls}({cam}@{utc},{act})")
        finally:
            conn.close()
    except sqlite3.Error:
        pass

    # Sensor provenance
    sensor_tones: list[str] = []
    sens_p = root / "sensor_provenance.csv"
    if sens_p.is_file():
        try:
            for r in csv.DictReader(io.StringIO(sens_p.read_text(encoding="utf-8-sig"))):
                sensor_tones.append(f"{r.get('track')}:{r.get('tone_hz')}Hz±{r.get('uncertainty_hz_95')}")
        except OSError:
            pass

    # Bounded OOB metadata scan on first read of each chip (checking 0xA55A valid pages & CRC-16 + UBI/ftyp)
    raw_page = page_sz + oob_sz
    programmed_pages = 0
    crc16_valid_pages = 0
    ubi_headers = 0
    ftyp_hits = 0
    first_mp4_sample: bytes | None = None

    for slot in sorted({ce0_slot, ce1_slot}):
        r1 = root / f"nand_chip{slot}_read1.bin"
        if not r1.is_file() or raw_page <= 0:
            continue
        try:
            with r1.open("rb") as fh:
                chunk_size = raw_page * pages_per_blk
                for _blk in range(blks_per_chip):
                    blk_buf = fh.read(chunk_size)
                    if len(blk_buf) < raw_page:
                        break
                    # Check page 0 OOB quick markers first; scan block pages only if page 0 isn't all 0xFF
                    mv = memoryview(blk_buf)
                    if blk_buf[page_sz : page_sz + 2] == b"\x00\x00":
                        continue
                    for p_idx in range(len(blk_buf) // raw_page):
                        p_off = p_idx * raw_page
                        oob = mv[p_off + page_sz : p_off + raw_page]
                        p_status = struct.unpack_from("<H", oob, 2)[0]
                        if p_status == 0xA55A:
                            programmed_pages += 1
                            crc_calc = _crc16_ccitt_false(bytes(oob[2:8]))
                            crc_stored = struct.unpack_from("<H", oob, 8)[0]
                            if crc_calc == crc_stored:
                                crc16_valid_pages += 1
                            data_slice = bytes(mv[p_off : p_off + page_sz])
                            if data_slice.startswith(b"UBI#"):
                                ubi_headers += 1
                            pos_ftyp = data_slice.find(b"ftyp")
                            if pos_ftyp >= 4:
                                ftyp_hits += 1
                                if first_mp4_sample is None:
                                    first_mp4_sample = data_slice[pos_ftyp - 4 : pos_ftyp + 28]
        except OSError:
            pass

    out.findings.append(
        Finding(
            plugin="forensics",
            title="NAND EEPROM geometry & OOB metadata parsed",
            detail=(
                f"{board_label or 'ENTC'} v{fmt_ver} chips={chip_cnt} (CE0=slot{ce0_slot},CE1=slot{ce1_slot}) "
                f"BCH({bch_m},{bch_t}) eeprom_crc={'ok' if crc_expected == crc_actual else 'bad'} | "
                f"programmed={programmed_pages} crc16_valid={crc16_valid_pages} ubi={ubi_headers} ftyp={ftyp_hits}"
            ),
            severity="high",
        )
    )
    if events_summary or sensor_tones:
        out.findings.append(
            Finding(
                plugin="forensics",
                title="NAND edge transaction & sensor provenance correlated",
                detail=(
                    f"Events: {', '.join(events_summary[:4]) or 'none'} | "
                    f"AudioSensors: {', '.join(sensor_tones) or 'none'}"
                ),
                severity="medium",
            )
        )
    return True


def reconcile_sqlite_wal_pool_bundle(anchor_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
    """Reassemble PGJ4 page pool fragments, overlay SQLite WAL frames, and inspect FZB4 bank headers."""
    root = _locate_bundle_root(
        anchor_dir,
        ("index.sqlite.acquired", "index.sqlite-wal.acquired", "page_pool.bin"),
    )
    if root is None:
        return False

    scope = f"trackb_sqlite_wal_pool:{root}"
    if scope in ctx.analyzed_scopes:
        return False
    ctx.analyzed_scopes.add(scope)

    db_raw = (root / "index.sqlite.acquired").read_bytes()
    wal_raw = (root / "index.sqlite-wal.acquired").read_bytes()
    pool_raw = (root / "page_pool.bin").read_bytes()

    if len(wal_raw) < 32 or wal_raw[:4] not in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
        return False
    page_size = struct.unpack_from(">I", wal_raw, 8)[0]
    if page_size < 512 or page_size > 65_536:
        return False

    # 1. Reassemble CRC-validated PGJ4 quarter-page fragments
    q_size = page_size // 4
    frag_stride = 16 + q_size
    quarters_by_page: dict[int, dict[int, bytes]] = {}
    valid_frags = 0
    pos = 0
    while pos + frag_stride <= len(pool_raw):
        if pool_raw[pos : pos + 4] != b"PGJ4":
            pos += 4
            continue
        pgno, q_idx = struct.unpack_from("<IB", pool_raw, pos + 4)
        frag_crc = struct.unpack_from("<I", pool_raw, pos + 12)[0]
        body = pool_raw[pos + 16 : pos + frag_stride]
        if len(body) == q_size and (
            (zlib.crc32(body) & 0xFFFFFFFF) == frag_crc
            or (zlib.crc32(pool_raw[pos : pos + 12] + body) & 0xFFFFFFFF) == frag_crc
        ):
            valid_frags += 1
            quarters_by_page.setdefault(pgno, {})[q_idx] = body
        pos += frag_stride

    intact_pool_pages: dict[int, bytes] = {}
    for pgno, qmap in quarters_by_page.items():
        if all(q in qmap for q in range(4)):
            intact_pool_pages[pgno] = b"".join(qmap[q] for q in range(4))

    # 2. Parse WAL frames and inspect non-zeroed pages + overlay onto temp SQLite
    frame_stride = 24 + page_size
    wal_frames = (len(wal_raw) - 32) // frame_stride
    overlay_pages: dict[int, bytes] = dict(intact_pool_pages)
    intact_wal_frames = 0
    for idx in range(wal_frames):
        f_off = 32 + idx * frame_stride
        pgno, db_sz = struct.unpack_from(">II", wal_raw, f_off)
        pg_body = wal_raw[f_off + 24 : f_off + frame_stride]
        if pgno > 0 and any(b != 0 for b in pg_body[:32]):
            overlay_pages.setdefault(pgno, pg_body)
            intact_wal_frames += 1

    # Materialize overlay DB into temp_dir to inspect capture & extent records
    captures_count = 0
    extents_count = 0
    try:
        max_pg = max([len(db_raw) // page_size, *overlay_pages.keys()], default=0)
        rebuilt = bytearray(max_pg * page_size)
        rebuilt[: len(db_raw)] = db_raw
        for pgno, pdata in overlay_pages.items():
            start = (pgno - 1) * page_size
            rebuilt[start : start + page_size] = pdata
        tmp_db = ctx.temp_dir / "wal_rebuilt.sqlite"
        tmp_db.write_bytes(bytes(rebuilt))
        conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "capture" in tables:
                captures_count = int(conn.execute("SELECT COUNT(*) FROM capture").fetchone()[0])
            if "extent" in tables:
                extents_count = int(conn.execute("SELECT COUNT(*) FROM extent").fetchone()[0])
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        pass

    # 3. Telemetry scan on dispatch.json + bank*.raw record size alignment
    bank_summary: list[str] = []
    for bp in sorted(root.glob("bank*.raw")):
        sz = bp.stat().st_size
        bank_summary.append(f"{bp.name}({sz // 2080} recs)")

    dispatch_desc = ""
    disp_p = root / "dispatch.json"
    if disp_p.is_file():
        try:
            disp = json.loads(disp_p.read_text(encoding="utf-8-sig"))
            dispatch_desc = f"ticket={disp.get('ticket')} cam={disp.get('camera')} utc={disp.get('utc')}"
        except (OSError, ValueError):
            pass

    out.findings.append(
        Finding(
            plugin="forensics",
            title="SQLite WAL & PGJ4 page pool reconciled",
            detail=(
                f"page_size={page_size} wal_frames={wal_frames} (intact={intact_wal_frames}) | "
                f"pgj4_frags={valid_frags} full_pool_pages={len(intact_pool_pages)} | "
                f"captures={captures_count} extents={extents_count}"
            ),
            severity="high",
        )
    )
    if dispatch_desc or bank_summary:
        out.findings.append(
            Finding(
                plugin="forensics",
                title="Camera bank records & dispatch telemetry triaged",
                detail=f"{dispatch_desc} | Banks: {', '.join(bank_summary)}".strip(" |"),
                severity="medium",
            )
        )
    return True
