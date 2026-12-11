from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from .base import BasePlugin, PluginOutput

_TIME_HHMM_RE = re.compile(r"\b(\d{1,2}:\d{2})\b")
_REVOKE_RE = re.compile(
    r"([A-Za-z0-9_]+)\s*->\s*([A-Za-z0-9_]+)\s+revoked\s+effective\s+(\d{1,2}:\d{2})",
    re.IGNORECASE,
)
_DELEGATE_RE = re.compile(
    r"([A-Za-z0-9_]+)\s+delegation\s+effective\s+(\d{1,2}:\d{2})",
    re.IGNORECASE,
)


_OP_NAMES = ("LOAD", "ADD", "XOR", "SWAP", "ROTATE", "MIX", "STASH", "TRACE")


def _exec_bank_op(op_name: str, a: int, b: int, x: int) -> tuple[int, int, int | None]:
    if op_name == "LOAD":
        return x & 0xFF, b, None
    if op_name == "ADD":
        return (a + x) & 0xFF, b, None
    if op_name == "XOR":
        return (a ^ x) & 0xFF, b, None
    if op_name == "SWAP":
        return b, a, None
    if op_name == "ROTATE":
        s = x & 7
        rot = ((a << s) | (a >> (8 - s))) & 0xFF if s else a
        return rot, b, None
    if op_name == "MIX":
        return (a + b + x) & 0xFF, b, None
    if op_name == "STASH":
        return a, (a ^ x) & 0xFF, None
    if op_name == "TRACE":
        return a, b, (a ^ b ^ x) & 0xFF
    raise ValueError(op_name)


def _format_flag(ctx: SolveContext, token: str) -> str:
    prefix = ctx.flag_prefix if ctx.flag_prefix.endswith("{") else f"{ctx.flag_prefix}{{"
    return f"{prefix}{token}}}"


def _natural_id_key(val: str) -> tuple[int, str]:
    digits = "".join(ch for ch in val if ch.isdigit())
    return (int(digits) if digits else 0, val)


def _verify_row_digest(sig: str, fields: list[str], sep: str) -> bool:
    payload = sep.join(fields).encode("utf-8")
    low = sig.strip().lower()
    if len(low) == 64:
        return hashlib.sha256(payload).hexdigest() == low
    if len(low) == 40:
        return hashlib.sha1(payload).hexdigest() == low
    if len(low) == 32:
        return hashlib.md5(payload).hexdigest() == low
    return False


class LogicAuditPlugin(BasePlugin):
    """Generic evaluator for ledgers, temporal policy graphs, state-receipt logs, and schedules."""

    name = "logic_audit"
    priority = 30

    def can_handle(self, artifact: Artifact) -> bool:
        if artifact.kind == ArtifactKind.TEXT and isinstance(artifact.data, str):
            return len(artifact.data) <= 2_000_000
        if artifact.kind in (ArtifactKind.FILE, ArtifactKind.BYTES) and isinstance(artifact.data, bytes):
            if len(artifact.data) > 4_000_000:
                return False
            # Fast heuristic: JSON/CSV/text files (avoid decoding binary blobs unnecessarily)
            sample = artifact.data[:256]
            if b"\x00" in sample:
                return False
            return True
        return False

    def _claim_scope(self, ctx: SolveContext, scope_key: str) -> bool:
        if scope_key in ctx.analyzed_scopes:
            return False
        ctx.analyzed_scopes.add(scope_key)
        return True

    def _audit_csv_ledger(self, text: str, ctx: SolveContext, out: PluginOutput) -> bool:
        lines = text.splitlines()
        if len(lines) < 2:
            return False
        header_low = lines[0].lower()
        if not all(col in header_low for col in ("debit", "credit", "balance_after")):
            return False

        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            return False
        rows = list(reader)
        if not rows:
            return False

        rows.sort(key=lambda r: _natural_id_key(str(r.get("id", ""))))
        sig_col = next((c for c in ("sig", "signature", "hash", "sha256") if c in rows[0]), None)

        detected_sep = "|"
        if sig_col and rows[0].get(sig_col):
            first = rows[0]
            fields = [
                str(first.get("id", "")).strip(),
                str(first.get("debit", "")).strip(),
                str(first.get("credit", "")).strip(),
                str(first.get("balance_after", "")).strip(),
            ]
            for cand_sep in ("|", ",", ":", ";"):
                if _verify_row_digest(str(first[sig_col]), fields, cand_sep):
                    detected_sep = cand_sep
                    break

        prev_balance = 0
        for row in rows:
            row_id = str(row.get("id", "")).strip()
            try:
                debit = int(str(row.get("debit", "0")).strip())
                credit = int(str(row.get("credit", "0")).strip())
                balance_after = int(str(row.get("balance_after", "0")).strip())
            except ValueError:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="Ledger integrity violation",
                        detail=f"Row {row_id}: non-integer amount field",
                        severity="high",
                    )
                )
                if row_id:
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=_format_flag(ctx, row_id),
                            step="logic_audit:ledger_row",
                            label=row_id,
                        )
                    )
                return True

            balance_ok = balance_after >= 0 and balance_after == (prev_balance + credit - debit)
            sig_ok = True
            if sig_col and row.get(sig_col):
                sig_ok = _verify_row_digest(
                    str(row[sig_col]),
                    [row_id, str(debit), str(credit), str(balance_after)],
                    detected_sep,
                )

            if not balance_ok or not sig_ok:
                reasons: list[str] = []
                if balance_after < 0:
                    reasons.append(f"negative balance {balance_after}")
                elif not balance_ok:
                    reasons.append(f"expected balance {prev_balance + credit - debit}, got {balance_after}")
                if not sig_ok:
                    reasons.append("hash signature mismatch")
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="Ledger integrity violation",
                        detail=f"First invalid row {row_id}: {', '.join(reasons)}",
                        severity="high",
                    )
                )
                if row_id:
                    out.artifacts.append(
                        NewArtifact(
                            kind=ArtifactKind.TEXT,
                            data=_format_flag(ctx, row_id),
                            step="logic_audit:ledger_row",
                            label=row_id,
                        )
                    )
                return True

            prev_balance = balance_after

        return False

    def _audit_policy_revisions(
        self,
        revisions: list[dict[str, Any]],
        decisions_path: Path,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> bool:
        if not revisions or not decisions_path.is_file():
            return False

        rev_map = {str(r["id"]): r for r in revisions if isinstance(r, dict) and "id" in r}
        withdrawn: set[str] = set()
        for r in revisions:
            if isinstance(r, dict):
                for target_id in r.get("withdraws") or []:
                    withdrawn.add(str(target_id))

        applicable: set[str] = {
            rid for rid in rev_map if rid not in withdrawn and not (rev_map[rid].get("requires") or [])
        }
        changed = True
        while changed:
            changed = False
            for rid, rev in rev_map.items():
                if rid in applicable or rid in withdrawn:
                    continue
                reqs = [str(x) for x in (rev.get("requires") or [])]
                if all(req in applicable for req in reqs):
                    applicable.add(rid)
                    changed = True

        try:
            decisions_text = decisions_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False

        reader = csv.DictReader(io.StringIO(decisions_text))
        denied_ids: list[tuple[str, int, str, str]] = []
        for row in reader:
            dec_id = str(row.get("id", "")).strip()
            group = str(row.get("group", "")).strip()
            try:
                t_val = int(str(row.get("time", "0")).strip())
            except ValueError:
                continue

            candidates = [
                rev_map[rid]
                for rid in applicable
                if int(rev_map[rid].get("effective", 0)) <= t_val
                and group in (rev_map[rid].get("rules") or {})
            ]
            if not candidates:
                continue
            winner = max(candidates, key=lambda r: (int(r.get("effective", 0)), str(r["id"])))
            raw_rule = str((winner.get("rules") or {}).get(group, "allow")).strip().lower()
            effective_rule = "allow" if raw_rule == "revoke" else raw_rule
            if effective_rule == "deny":
                denied_ids.append((dec_id, t_val, group, str(winner["id"])))

        if denied_ids:
            first_id, t_val, group, rev_id = denied_ids[0]
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="Policy precedence violation",
                    detail=(
                        f"First denied decision {first_id} at t={t_val} group={group} "
                        f"via revision {rev_id} ({len(applicable)}/{len(rev_map)} revisions applicable)"
                    ),
                    severity="high",
                )
            )
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=_format_flag(ctx, first_id),
                    step="logic_audit:policy_precedence",
                    label=first_id,
                )
            )
            return True
        return False

    def _audit_delegation_csv(
        self,
        text: str,
        parent_dir: Path | None,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> bool:
        if "audit_id" not in text or "policy_snapshot" not in text or parent_dir is None:
            return False

        policy_txt = ""
        for cand in sorted(parent_dir.glob("*.md")):
            if cand.name.lower() in ("policy.md", "brief.md"):
                policy_txt += "\n" + cand.read_text(encoding="utf-8", errors="ignore")

        if not policy_txt:
            return False

        def _mins(hhmm: str) -> int:
            h, m = hhmm.split(":", 1)
            return int(h) * 60 + int(m)

        revocations: list[tuple[str, int]] = []
        for _, target, hhmm in _REVOKE_RE.findall(policy_txt):
            revocations.append((target.lower(), _mins(hhmm)))

        delegations: list[tuple[str, int]] = []
        for subject, hhmm in _DELEGATE_RE.findall(policy_txt):
            delegations.append((subject.lower(), _mins(hhmm)))

        if not revocations and not delegations:
            return False

        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            audit_id = str(row.get("audit_id", "")).strip()
            req_time = str(row.get("request_time", "")).strip()
            approver = str(row.get("approver", "")).strip().lower()
            snap = str(row.get("policy_snapshot", "")).strip()
            if not audit_id or ":" not in req_time or not approver:
                continue
            t_min = _mins(req_time)

            revoked = any(subj == approver and t_min >= rev_t for subj, rev_t in revocations)
            delegated_after = any(subj == approver and t_min >= del_t for subj, del_t in delegations)
            if revoked and not delegated_after:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="Unauthorized approval detected",
                        detail=(
                            f"Audit {audit_id} ({req_time}, snapshot {snap}) by {row.get('approver')} "
                            f"violated effective-time revocation"
                        ),
                        severity="high",
                    )
                )
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=_format_flag(ctx, audit_id),
                        step="logic_audit:delegation",
                        label=audit_id,
                    )
                )
                return True
        return False

    def _audit_causal_histories(
        self,
        parent_dir: Path,
        out: PluginOutput,
    ) -> bool:
        hist_path = parent_dir / "histories.json"
        rules_path = parent_dir / "rules.json"
        if not hist_path.is_file() or not rules_path.is_file():
            return False
        try:
            histories = json.loads(hist_path.read_text(encoding="utf-8-sig")).get("histories", [])
            rules = json.loads(rules_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return False

        transitions = rules.get("transitions") or {}
        receipts = rules.get("receipts") or {}
        sealed = set(receipts.get("sealed") or [])
        valid_histories: list[str] = []
        rejected: list[str] = []

        for hist in histories:
            hid = str(hist.get("id", ""))
            instr = str(hist.get("instruction", ""))
            states = hist.get("states") or []
            rec_ids = hist.get("receipts") or []
            trans_table = transitions.get(instr) or {}

            reasons: list[str] = []
            if instr in sealed:
                reasons.append(f"instruction {instr} sealed")
            if len(states) != len(rec_ids) + 1:
                reasons.append("state/receipt length mismatch")
            else:
                for idx, rid in enumerate(rec_ids):
                    s_cur, s_nxt = states[idx], states[idx + 1]
                    if trans_table.get(s_cur) != s_nxt:
                        reasons.append(f"invalid transition {s_cur}->{s_nxt}")
                    pair = receipts.get(rid)
                    if pair != [s_cur, s_nxt]:
                        reasons.append(f"receipt {rid}={pair} != [{s_cur},{s_nxt}]")

            if reasons:
                rejected.append(f"{hid}({instr}: {', '.join(reasons)})")
            else:
                valid_histories.append(f"{hid}:{instr}")

        if valid_histories or rejected:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="Causal history verification",
                    detail=(
                        f"Valid: {', '.join(valid_histories) or 'none'} | "
                        f"Rejected: {'; '.join(rejected)[:160]}"
                    ),
                    severity="medium" if valid_histories else "info",
                )
            )
            return True
        return False

    def _audit_retention_case(self, data: dict[str, Any], ctx: SolveContext, out: PluginOutput) -> bool:
        records = data.get("records")
        copies = data.get("copies")
        if not isinstance(records, list) or not isinstance(copies, list):
            return False
        copy_map = {str(c.get("id")): c for c in copies if isinstance(c, dict) and "id" in c}
        active_records: list[tuple[int, str, list[str]]] = []
        for rec in records:
            if not isinstance(rec, dict) or "id" not in rec:
                continue
            surviving = [
                str(cid)
                for cid in (rec.get("copies") or [])
                if cid in copy_map and copy_map[cid].get("deletion_receipt") is None
            ]
            if surviving:
                active_records.append((int(rec.get("deadline", 0)), str(rec["id"]), surviving))
        if not active_records:
            return False
        active_records.sort(key=lambda item: item[0])
        earliest_deadline, rec_id, surviving = active_records[0]
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Retention migration schedule analyzed",
                detail=(
                    f"Earliest active record {rec_id} (deadline={earliest_deadline}, "
                    f"surviving_copies={','.join(surviving)})"
                ),
                severity="medium",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=_format_flag(ctx, rec_id.upper()),
                step="logic_audit:retention",
                label=rec_id,
            )
        )
        return True

    def _audit_topology_case(self, data: dict[str, Any], ctx: SolveContext, out: PluginOutput) -> bool:
        joins = data.get("joins")
        walks = data.get("walks")
        if not isinstance(joins, list) or not isinstance(walks, list):
            return False
        join_map = {str(j["id"]): j for j in joins if isinstance(j, dict) and "id" in j}
        odd_edges: dict[str, int] = {}
        even_edges: set[str] = set()
        walk_parities: list[str] = []

        for w in walks:
            if not isinstance(w, dict):
                continue
            edge_ids = [str(e) for e in (w.get("joins") or w.get("edges") or w.get("path") or [])]
            xor_bit = 0
            for eid in edge_ids:
                xor_bit ^= int((join_map.get(eid) or {}).get("flip", 0))
            walk_parities.append(f"{w.get('id', '?')}={xor_bit}")
            for eid in edge_ids:
                if xor_bit == 1:
                    odd_edges[eid] = odd_edges.get(eid, 0) + 1
                else:
                    even_edges.add(eid)

        if not walk_parities:
            return False
        flipped_odd = [
            join_map[eid].get("label", eid)
            for eid in odd_edges
            if int((join_map.get(eid) or {}).get("flip", 0)) == 1 and eid not in even_edges
        ]
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Topology closed-walk parity analysis",
                detail=f"Walk XORs: {', '.join(walk_parities)} | Odd-only flip seam(s): {', '.join(flipped_odd) or 'see joins'}",
                severity="medium",
            )
        )
        if len(flipped_odd) == 1:
            seam_tok = f"SEAM_{str(flipped_odd[0]).upper()}"
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=_format_flag(ctx, seam_tok),
                    step="logic_audit:topology_xor",
                    label=seam_tok,
                )
            )
        return True

    def _audit_opcode_traces(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Infer 6-bank 8-op bijection tables from calibration & relay traces and replay sealed stream."""
        boot_p = parent_dir / "boot.csv"
        cal_p = parent_dir / "calibration.csv"
        relay_p = parent_dir / "relay.csv"
        sealed_p = parent_dir / "sealed.csv"
        if not (boot_p.is_file() and cal_p.is_file() and relay_p.is_file() and sealed_p.is_file()):
            return False

        try:
            boot_rows = list(csv.DictReader(io.StringIO(boot_p.read_text(encoding="utf-8-sig"))))
            cal_rows = list(csv.DictReader(io.StringIO(cal_p.read_text(encoding="utf-8-sig"))))
            relay_rows = list(csv.DictReader(io.StringIO(relay_p.read_text(encoding="utf-8-sig"))))
            sealed_rows = list(csv.DictReader(io.StringIO(sealed_p.read_text(encoding="utf-8-sig"))))
        except OSError:
            return False
        if not (boot_rows and cal_rows and relay_rows and sealed_rows):
            return False

        num_banks = max(
            max(int(r["bank"]) for r in cal_rows),
            max(max(int(r["first_bank"]), int(r["second_bank"])) for r in relay_rows),
        ) + 1

        # Group calibration rows per (bank, opcode)
        allowed: list[list[list[str]]] = [
            [list(_OP_NAMES) for _ in range(8)] for _ in range(num_banks)
        ]
        cal_by_bo: dict[tuple[int, int], list[tuple[int, int, int, str, int]]] = {}
        for r in cal_rows:
            key = (int(r["bank"]), int(r["opcode"]))
            cal_by_bo.setdefault(key, []).append(
                (int(r["a"]), int(r["b"]), int(r["operand"]), r["register"].strip().upper(), int(r["low2"]))
            )
        for (bank, op_id), checks in cal_by_bo.items():
            allowed[bank][op_id] = [
                op_name
                for op_name in _OP_NAMES
                if all(
                    (_exec_bank_op(op_name, a, b, x)[0 if reg == "A" else 1] & 3) == low2
                    for a, b, x, reg, low2 in checks
                )
            ]

        # Generate valid permutations per bank
        bank_tables: list[list[tuple[str, ...]]] = []
        for bank in range(num_banks):
            opts: list[tuple[str, ...]] = []
            # Order opcodes by fewest candidates
            order = sorted(range(8), key=lambda o: len(allowed[bank][o]))
            chosen = [""] * 8
            used: set[str] = set()

            def _gen(idx: int) -> None:
                if idx == 8:
                    opts.append(tuple(chosen))
                    return
                op_id = order[idx]
                for cand in allowed[bank][op_id]:
                    if cand not in used:
                        used.add(cand)
                        chosen[op_id] = cand
                        _gen(idx + 1)
                        used.remove(cand)

            _gen(0)
            if not opts:
                return False
            bank_tables.append(opts)

        # Index relay checks by (b1, b2)
        parsed_relays: list[tuple[int, int, int, int, int, int, int, int, int]] = [
            (
                int(r["first_bank"]),
                int(r["second_bank"]),
                int(r["first_opcode"]),
                int(r["first_operand"]),
                int(r["second_opcode"]),
                int(r["second_operand"]),
                int(r["a"]),
                int(r["b"]),
                int(r["witness"]),
            )
            for r in relay_rows
        ]
        bank_order = sorted(range(num_banks), key=lambda b: len(bank_tables[b]))
        relays_at_step: dict[int, list[tuple[int, int, int, int, int, int, int, int, int]]] = {}
        assigned_so_far: set[int] = set()
        for b in bank_order:
            assigned_so_far.add(b)
            relays_at_step[b] = [
                rel
                for rel in parsed_relays
                if rel[0] in assigned_so_far
                and rel[1] in assigned_so_far
                and (rel[0] == b or rel[1] == b)
            ]

        assignment: list[tuple[str, ...] | None] = [None] * num_banks

        def _check_relays(rel_list: list[tuple[int, int, int, int, int, int, int, int, int]]) -> bool:
            for b1, b2, op1, x1, op2, x2, a0, b0, witness in rel_list:
                t1 = assignment[b1]
                t2 = assignment[b2]
                assert t1 is not None and t2 is not None
                a1, b_mid, _ = _exec_bank_op(t1[op1], a0, b0, x1)
                a2, b2_out, _ = _exec_bank_op(t2[op2], a1, b_mid, x2)
                rot_b = ((b2_out << 1) | (b2_out >> 7)) & 0xFF
                if ((a2 ^ rot_b) & 0xF) != witness:
                    return False
            return True

        def _solve_banks(pos: int) -> bool:
            if pos == num_banks:
                return True
            b_idx = bank_order[pos]
            rels = relays_at_step[b_idx]
            for cand_tbl in bank_tables[b_idx]:
                assignment[b_idx] = cand_tbl
                if _check_relays(rels) and _solve_banks(pos + 1):
                    return True
            assignment[b_idx] = None
            return False

        if not _solve_banks(0):
            return False

        # Replay sealed run from boot.csv
        a_reg = int(boot_rows[0]["a"]) & 0xFF
        b_reg = int(boot_rows[0]["b"]) & 0xFF
        cur_bank = int(boot_rows[0]["bank"]) % num_banks
        emitted = bytearray()

        for row in sealed_rows:
            op_id = int(row["opcode"])
            operand = int(row["operand"]) & 0xFF
            tbl = assignment[cur_bank]
            assert tbl is not None
            a_reg, b_reg, byte_out = _exec_bank_op(tbl[op_id], a_reg, b_reg, operand)
            if byte_out is not None:
                emitted.append(byte_out)
            cur_bank = (cur_bank + 1 + (a_reg & 3) + (b_reg >> 6)) % num_banks

        if not emitted:
            return False
        hex_stream = emitted.hex()
        flag_tok = f"BOOT0{{{hex_stream}}}"
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Trace-inferred multi-bank opcode stream reconstructed",
                detail=f"Solved {num_banks} opcode tables -> {len(emitted)} emitted bytes: {flag_tok}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_tok,
                step="logic_audit:opcode_trace",
                label="trace_stream",
            )
        )
        return True

    def _audit_dual_bank_boot(self, text: str, out: PluginOutput) -> bool:
        """Evaluate two-bank boot ROM commit marker & acknowledgment rules."""
        low = text.lower()
        if "rollback_slot_hex=" not in low or "marker" not in low:
            return False

        banks = re.findall(
            r"bank\s+([A-Za-z0-9]+)\s+v(\d+)\s+checksum\s+(OK|FAIL)\s+marker\s+(\S+)\s+rollback_slot_hex=([0-9a-fA-F]+)",
            text,
            flags=re.IGNORECASE,
        )
        if not banks:
            return False

        sel_match = re.search(r"bank-select\s*=\s*([A-Za-z0-9]+)", text, flags=re.IGNORECASE)
        selected_bank = sel_match.group(1).upper() if sel_match else ""
        no_ack = "no acknowledgment" in low or "not acknowledged" in low

        valid_banks: list[tuple[int, str, str]] = []
        for b_name, ver_s, csum, marker, hex_slot in banks:
            b_up = b_name.upper()
            if csum.upper() != "OK":
                continue
            if "_" in marker or marker.upper() != "C0MMIT":
                continue
            if no_ack and b_up == selected_bank:
                continue
            valid_banks.append((int(ver_s), b_up, hex_slot))

        if not valid_banks:
            return False
        valid_banks.sort(reverse=True)
        ver, chosen_bank, hex_slot = valid_banks[0]
        try:
            decoded = bytes.fromhex(hex_slot).decode("utf-8", errors="ignore").strip()
        except ValueError:
            return False
        if not decoded:
            return False

        out.findings.append(
            Finding(
                plugin=self.name,
                title="Dual-bank boot ROM rollback selected",
                detail=f"Selected fallback bank {chosen_bank} (v{ver}) -> {decoded[:120]}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=decoded,
                step="logic_audit:boot_rollback",
                label=f"bank_{chosen_bank}",
            )
        )
        return True

    def _audit_filesystem_journal(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Reconcile checkpoint fences, lane HWMs, dual proposals, durable media, and XOR seals."""
        chk_p = parent_dir / "checkpoint.csv"
        dir_p = parent_dir / "directory.csv"
        jrn_p = parent_dir / "journal.csv"
        ino_p = parent_dir / "inodes.csv"
        blk_p = parent_dir / "block-history.csv"
        med_p = parent_dir / "media-observations.csv"
        seal_p = parent_dir / "seals.csv"
        if not all(p.is_file() for p in (chk_p, dir_p, jrn_p, ino_p, blk_p, med_p, seal_p)):
            return False

        try:
            chk_rows = list(csv.DictReader(io.StringIO(chk_p.read_text(encoding="utf-8-sig"))))
            dir_rows = list(csv.DictReader(io.StringIO(dir_p.read_text(encoding="utf-8-sig"))))
            jrn_rows = list(csv.DictReader(io.StringIO(jrn_p.read_text(encoding="utf-8-sig"))))
            ino_rows = list(csv.DictReader(io.StringIO(ino_p.read_text(encoding="utf-8-sig"))))
            blk_rows = list(csv.DictReader(io.StringIO(blk_p.read_text(encoding="utf-8-sig"))))
            med_rows = list(csv.DictReader(io.StringIO(med_p.read_text(encoding="utf-8-sig"))))
            seal_rows = list(csv.DictReader(io.StringIO(seal_p.read_text(encoding="utf-8-sig"))))
        except OSError:
            return False

        target_cap = "incident"
        notes_p = parent_dir / "case-notes.txt"
        if notes_p.is_file():
            m = re.search(r"target\s+capture\s+([A-Za-z0-9_-]+)", notes_p.read_text(encoding="utf-8", errors="ignore"), re.I)
            if m:
                target_cap = m.group(1).strip()

        chk_row = next((r for r in chk_rows if r.get("capture", "").strip().lower() == target_cap.lower()), None)
        if chk_row is None and chk_rows:
            chk_row = chk_rows[len(chk_rows) // 2]
        if chk_row is None:
            return False

        fence = int(chk_row["fence"])
        lanes = {k: int(v) for k, v in chk_row.items() if k not in ("capture", "fence") and v is not None}

        dir_sorted = sorted(dir_rows, key=lambda r: int(r["tx"]))
        if not dir_sorted:
            return False
        dir_proposals = {(int(r["tx"]), int(r["inode"]), int(r["generation"])) for r in dir_sorted}
        inode_map: dict[tuple[int, int, int], list[tuple[int, int]]] = {}
        for r in ino_rows:
            pairs: list[tuple[int, int]] = []
            for part in r["logical_to_physical"].split(";"):
                if ":" in part:
                    l_idx, p_blk = part.split(":", 1)
                    pairs.append((int(l_idx), int(p_blk)))
            pairs.sort(key=lambda item: item[0])
            inode_map[(int(r["inode"]), int(r["generation"]), int(r["proposal"]))] = [p for _, p in pairs]

        # Base state = earliest directory entry
        active: tuple[int, int, int] | None = (
            int(dir_sorted[0]["inode"]),
            int(dir_sorted[0]["generation"]),
            int(dir_sorted[0]["tx"]),
        )
        for jr in sorted(jrn_rows, key=lambda r: int(r["tx"])):
            tx = int(jr["tx"])
            lane = jr["lane"].strip()
            if tx > fence or tx > lanes.get(lane, -1):
                continue
            ino = int(jr["inode"])
            gen = int(jr["generation"])
            op = jr["operation"].strip().lower()
            if op == "unlink":
                if active is not None and active[0] == ino and active[1] == gen:
                    active = None
            elif op == "create":
                if (tx, ino, gen) in dir_proposals and (ino, gen, tx) in inode_map:
                    active = (ino, gen, tx)

        if active is None or active not in inode_map:
            return False

        phys_order = inode_map[active]
        ino, gen, prop_tx = active

        # Map durable media copy from seals -> media-observations
        durable_copy_by_block: dict[int, str] = {}
        pad: bytearray | None = None
        for sr in seal_rows:
            blk = int(sr["block"])
            cyc = int(sr["cycle"])
            cnt = int(sr["counter"])
            share = bytes.fromhex(sr["share_hex"].strip())
            if pad is None:
                pad = bytearray(share)
            else:
                for i in range(min(len(pad), len(share))):
                    pad[i] ^= share[i]
            for mr in med_rows:
                if (
                    int(mr["block"]) == blk
                    and int(mr["cycle"]) == cyc
                    and int(mr["counter"]) == cnt
                    and mr["status"].strip().lower() == "durable"
                ):
                    durable_copy_by_block[blk] = mr["copy"].strip()
                    break

        if pad is None:
            return False

        concat = bytearray()
        for blk in phys_order:
            copy_lbl = durable_copy_by_block.get(blk)
            if not copy_lbl:
                return False
            hit = next(
                (
                    br["bytes_hex"].strip()
                    for br in blk_rows
                    if int(br["block"]) == blk
                    and int(br["tx"]) == prop_tx
                    and int(br["generation"]) == gen
                    and br["copy"].strip() == copy_lbl
                ),
                None,
            )
            if not hit:
                return False
            concat.extend(bytes.fromhex(hit))

        plain = bytes(concat[i] ^ pad[i % len(pad)] for i in range(len(concat)))
        if not plain:
            return False

        is_ascii_text = all(0x20 <= b <= 0x7E or b in (9, 10, 13) for b in plain)
        if is_ascii_text:
            decoded = plain.decode("ascii").strip("\x00 \r\n\t")
            flag_tok = decoded if "{" in decoded else _format_flag(ctx, decoded)
        else:
            flag_tok = f"BOOT0{{{plain.hex()}}}"

        out.findings.append(
            Finding(
                plugin=self.name,
                title="Journaled filesystem recovery completed",
                detail=f"Capture={target_cap} inode=({ino}, gen={gen}, tx={prop_tx}) -> {flag_tok}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_tok,
                step="logic_audit:fs_journal",
                label="fs_note",
            )
        )
        return True

    def _audit_allocator_seals(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Correlate allocator ACK/FREE history with bank-seals and hex remnants."""
        seals_p = parent_dir / "bank-seals.csv"
        rem_p = parent_dir / "remnants.csv"
        heap_p = parent_dir / "heap.txt"
        if not (seals_p.is_file() and rem_p.is_file() and heap_p.is_file()):
            return False

        try:
            heap_lines = heap_p.read_text(encoding="utf-8", errors="ignore").splitlines()
            seals_rows = list(csv.DictReader(io.StringIO(seals_p.read_text(encoding="utf-8-sig"))))
            rem_rows = list(csv.DictReader(io.StringIO(rem_p.read_text(encoding="utf-8-sig"))))
        except OSError:
            return False

        requests: list[dict[str, str]] = []
        acks: dict[str, tuple[str, str, str, str]] = {}
        freed_tuples: set[tuple[str, str, str, str]] = set()

        for line in heap_lines:
            parts = [p.strip() for p in line.split("|") if p.strip()]
            if not parts:
                continue
            kind = parts[0].upper()
            kv: dict[str, str] = {}
            for item in parts[1:]:
                if "=" in item:
                    k, v = item.split("=", 1)
                    kv[k.strip().lower()] = v.strip()
            if kind == "REQUEST":
                requests.append(kv)
            elif kind == "ACK" and "id" in kv:
                acks[kv["id"]] = (kv.get("pool", ""), kv.get("page", ""), kv.get("boot", ""), kv.get("generation", ""))
            elif kind == "FREE":
                freed_tuples.add((kv.get("pool", ""), kv.get("page", ""), kv.get("boot", ""), kv.get("generation", "")))

        if not requests or not acks:
            return False

        # Target freed/unclaimed request allocations first; fallback to all requests
        target_reqs = [
            req for req in requests if acks.get(req.get("ack", "")) in freed_tuples
        ] or requests

        seal_map = {
            (r["capture"].strip(), r["field"].strip().lower()): (r["bank"].strip(), r["frame"].strip())
            for r in seals_rows
        }
        rem_map = {
            (
                r["pool"].strip(),
                r["page"].strip(),
                r["boot"].strip(),
                r["generation"].strip(),
                r["field"].strip().lower(),
                r["bank"].strip(),
                r["frame"].strip(),
            ): r["payload"].strip()
            for r in rem_rows
        }

        for req in target_reqs:
            ack_tup = acks.get(req.get("ack", ""))
            cap = req.get("capture", "")
            if not ack_tup or not cap:
                continue
            alpha_bf = seal_map.get((cap, "alpha"))
            beta_bf = seal_map.get((cap, "beta"))
            if not alpha_bf or not beta_bf:
                continue
            alpha_hex = rem_map.get((*ack_tup, "alpha", *alpha_bf))
            beta_hex = rem_map.get((*ack_tup, "beta", *beta_bf))
            if not alpha_hex or not beta_hex:
                continue
            try:
                alpha_txt = bytes.fromhex(alpha_hex).decode("utf-8", errors="ignore").strip()
                beta_txt = bytes.fromhex(beta_hex).decode("utf-8", errors="ignore").strip()
            except ValueError:
                continue
            combined = f"{alpha_txt}_{beta_txt}"
            flag_str = _format_flag(ctx, combined)
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="Allocator history and bank seals verified",
                    detail=f"Request {req.get('note', '?')} (ack={req.get('ack')}, cap={cap}) -> {flag_str}",
                    severity="high",
                )
            )
            out.artifacts.append(
                NewArtifact(
                    kind=ArtifactKind.TEXT,
                    data=flag_str,
                    step="logic_audit:allocator_seals",
                    label=combined,
                )
            )
            return True
        return False

    def _audit_unpaired_carrier(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Decode pulse-calibrated receiver shares matched against accepted relay receipts."""
        rec_p = parent_dir / "receivers.csv"
        rcpt_p = parent_dir / "receipts.csv"
        join_p = parent_dir / "session-joins.csv"
        if not (rec_p.is_file() and rcpt_p.is_file() and join_p.is_file()):
            return False

        try:
            rec_rows = list(csv.DictReader(io.StringIO(rec_p.read_text(encoding="utf-8-sig"))))
            rcpt_rows = list(csv.DictReader(io.StringIO(rcpt_p.read_text(encoding="utf-8-sig"))))
            join_rows = list(csv.DictReader(io.StringIO(join_p.read_text(encoding="utf-8-sig"))))
        except OSError:
            return False

        by_cap: dict[str, list[tuple[int, int]]] = {}
        for r in rec_rows:
            cap = str(r.get("capture", "")).strip()
            if cap:
                by_cap.setdefault(cap, []).append((int(r["tick"]), int(r["amplitude"])))

        decoded_bytes: dict[str, int] = {}
        for cap, samples in by_cap.items():
            samples.sort(key=lambda t: t[0])
            amp_map = dict(samples)
            pulses = [tick for tick, amp in samples if amp == 5]
            if len(pulses) < 2:
                continue
            start_tick = pulses[1] + 1
            byte_val = 0
            valid = True
            for i in range(8):
                amp = amp_map.get(start_tick + 2 * i)
                if amp is None:
                    valid = False
                    break
                bit = 1 if amp >= 4 else 0
                byte_val = (byte_val << 1) | bit
            if valid:
                decoded_bytes[cap] = byte_val

        accepted = {
            str(r.get("capture", "")).strip()
            for r in rcpt_rows
            if str(r.get("status", "")).strip().lower() == "accepted"
        }

        slots: list[tuple[int, int]] = []
        for jr in sorted(join_rows, key=lambda r: int(r["slot"])):
            first_c = str(jr.get("first", "")).strip()
            second_c = str(jr.get("second", "")).strip()
            if second_c in accepted and first_c in decoded_bytes and second_c in decoded_bytes:
                slots.append((int(jr["slot"]), decoded_bytes[first_c] ^ decoded_bytes[second_c]))

        if not slots:
            return False
        payload = bytes(b for _, b in slots).decode("utf-8", errors="ignore").strip("\x00 \r\n\t")
        if not payload:
            return False

        flag_str = _format_flag(ctx, payload)
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Relay carrier shares reconstructed",
                detail=f"Decoded {len(slots)} accepted slots -> {flag_str}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="logic_audit:unpaired_carrier",
                label=payload,
            )
        )
        return True

    def _audit_basis_outcomes(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Decode basis-conditioned trial bitstreams ordered by basis.json."""
        basis_p = parent_dir / "basis.json"
        out_p = parent_dir / "outcomes.json"
        if not (basis_p.is_file() and out_p.is_file()):
            return False

        try:
            basis_cfg = json.loads(basis_p.read_text(encoding="utf-8-sig"))
            outcomes_cfg = json.loads(out_p.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return False

        order = basis_cfg.get("order") or []
        trials = outcomes_cfg.get("trials") or []
        if not order or not trials:
            return False

        # Determine basis transformation rule dynamically from basis descriptions
        flip_bases: set[str] = set()
        for k, desc in basis_cfg.items():
            if isinstance(desc, str) and ("xor 1" in desc.lower() or "flip" in desc.lower() or "invert" in desc.lower()):
                flip_bases.add(str(k).upper())
        if not flip_bases:
            flip_bases.add("Z")

        trial_map = {str(t["id"]): t for t in trials if isinstance(t, dict) and "id" in t}
        logical_bits: dict[str, int] = {}
        raw_bits: dict[str, int] = {}
        for tid in order:
            t = trial_map.get(str(tid))
            if not t:
                return False
            raw_b = int(t["bit"]) & 1
            b_lbl = str(t.get("basis", "")).upper()
            raw_bits[str(tid)] = raw_b
            logical_bits[str(tid)] = (raw_b ^ 1) if b_lbl in flip_bases else raw_b

        checks_ok = all(
            (logical_bits[chk["pair"][0]] ^ logical_bits[chk["pair"][1]]) == int(chk["xor"])
            for chk in (basis_cfg.get("parity_checks") or [])
            if isinstance(chk, dict) and len(chk.get("pair") or []) == 2
        )

        bitstr = "".join(str(logical_bits[str(tid)]) for tid in order)
        byte_val = int(bitstr, 2)
        raw_val = int("".join(str(raw_bits[str(tid)]) for tid in order), 2)
        rule_tok = "_".join(f"{b}_xor_1".lower() for b in sorted(flip_bases))
        flag_str = _format_flag(ctx, f"0x{byte_val:02x}_{rule_tok}")

        out.findings.append(
            Finding(
                plugin=self.name,
                title="Basis-conditioned bit-stream decoded",
                detail=(
                    f"byte=0x{byte_val:02x} ({byte_val}, bits={bitstr}) vs raw=0x{raw_val:02x} | "
                    f"parity_checks={'ok' if checks_ok else 'mismatch'} | flipped_basis={','.join(sorted(flip_bases))}"
                ),
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="logic_audit:basis_outcomes",
                label=f"0x{byte_val:02x}",
            )
        )
        return True

    def _audit_wrong_floor(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Reconstruct courier scan plates via calibration-register panel coordinate frames."""
        route_p = parent_dir / "route.md"
        surv_p = parent_dir / "surveys.csv"
        east_p = parent_dir / "east-register.csv"
        north_p = parent_dir / "north-register.csv"
        if not all(p.is_file() for p in (route_p, surv_p, east_p, north_p)):
            return False

        try:
            route_txt = route_p.read_text(encoding="utf-8-sig")
            surv_rows = list(csv.DictReader(io.StringIO(surv_p.read_text(encoding="utf-8-sig"))))
            east_rows = list(csv.DictReader(io.StringIO(east_p.read_text(encoding="utf-8-sig"))))
            north_rows = list(csv.DictReader(io.StringIO(north_p.read_text(encoding="utf-8-sig"))))
        except OSError:
            return False

        # Parse optional probe steps from brief.md if present (default standard 3 east, 2 north)
        step_e, step_n = 3, 2
        brief_p = parent_dir / "brief.md"
        if brief_p.is_file():
            b_txt = brief_p.read_text(encoding="utf-8", errors="ignore")
            m_probe = re.search(r"\((\d+)\s+east,\s*0\s+north\).*?\(0\s+east,\s*(\d+)\s+north\)", b_txt, re.I | re.S)
            if m_probe:
                step_e, step_n = int(m_probe.group(1)), int(m_probe.group(2))

        datums: dict[str, tuple[int, int]] = {}
        plates: dict[tuple[str, int, int], str] = {}
        for r in surv_rows:
            panel = str(r["panel"]).strip()
            x, y = int(r["x"]), int(r["y"])
            plate = str(r["plate"]).strip()
            if plate.upper() == "DATUM":
                datums[panel] = (x, y)
            else:
                plates[(panel, x, y)] = plate

        def _unit_vec(panel: str, px: int, py: int, scale: int) -> tuple[int, int] | None:
            if panel not in datums or scale == 0:
                return None
            dx, dy = datums[panel]
            vx, vy = px - dx, py - dy
            if vx % scale == 0 and vy % scale == 0:
                return (vx // scale, vy // scale)
            return None

        e_vecs: dict[str, tuple[int, int]] = {}
        for r in east_rows:
            panel = str(r["panel"]).strip()
            uv = _unit_vec(panel, int(r["east_test_x"]), int(r["east_test_y"]), step_e)
            if uv is not None:
                e_vecs[panel] = uv

        n_vecs: dict[str, tuple[int, int]] = {}
        for r in north_rows:
            panel = str(r["panel"]).strip()
            uv = _unit_vec(panel, int(r["north_test_x"]), int(r["north_test_y"]), step_n)
            if uv is not None:
                n_vecs[panel] = uv

        # Parse gate signature -> panel mapping, stop status, and action lists from route.md
        sig_to_panel = {
            sig.strip().lower(): panel.strip()
            for sig, panel in re.findall(r"\b([a-zA-Z]+)\s*=\s*(P\d+)\b", route_txt)
        }
        stop_panels: dict[int, str] = {}
        stop_actions: dict[int, list[str]] = {}
        for line in route_txt.splitlines():
            s = line.strip()
            if not s.startswith("|"):
                continue
            cols = [c.strip() for c in s.strip("|").split("|")]
            if len(cols) >= 4 and cols[0].isdigit():
                stop_id = int(cols[0])
                sig_low = cols[1].lower()
                door = cols[2].lower()
                if door == "open" and sig_low in sig_to_panel:
                    stop_panels[stop_id] = sig_to_panel[sig_low]
            elif len(cols) == 2 and cols[0].isdigit():
                stop_id = int(cols[0])
                stop_actions[stop_id] = cols[1].split()

        if not stop_panels or not stop_actions:
            return False

        recovered_plates: list[str] = []
        for stop_id in sorted(stop_actions):
            panel = stop_panels.get(stop_id)
            if not panel or panel not in datums or panel not in e_vecs or panel not in n_vecs:
                continue
            dx, dy = datums[panel]
            ex, ey = e_vecs[panel]
            nx, ny = n_vecs[panel]
            we, wn = 0, 0
            he, hn = 1, 0  # Starts facing east
            for tok in stop_actions[stop_id]:
                if tok == "L":
                    he, hn = -hn, he
                elif tok == "R":
                    he, hn = hn, -he
                elif tok == "S":
                    lx = dx + we * ex + wn * nx
                    ly = dy + we * ey + wn * ny
                    plate = plates.get((panel, lx, ly))
                    if plate:
                        recovered_plates.append(plate)
                elif tok.startswith("F") and tok[1:].isdigit():
                    dist = int(tok[1:])
                    we += dist * he
                    wn += dist * hn

        if not recovered_plates:
            return False
        joined = "-".join(recovered_plates)
        flag_str = _format_flag(ctx, joined)
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Route survey plate IDs reconstructed",
                detail=f"Recovered {len(recovered_plates)} plates -> {flag_str}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="logic_audit:wrong_floor",
                label=joined,
            )
        )
        return True

    def _audit_indexical_scope(self, data: dict[str, Any], ctx: SolveContext, out: PluginOutput) -> bool:
        """Select quoted SPEAKER_SCOPE vs outer NARRATOR_SCOPE using utterance and ledger consistency."""
        utterances = data.get("utterances")
        ledger = data.get("ledger")
        if not isinstance(utterances, list) or not isinstance(ledger, list):
            return False

        event_by_person: dict[str, str] = {}
        for row in ledger:
            if not isinstance(row, dict):
                continue
            person = str(row.get("speaker") or row.get("person") or row.get("actor") or "").strip().lower()
            time_val = next(
                (str(v).strip().lower() for k, v in row.items() if k not in ("id", "speaker", "person", "actor")),
                "",
            )
            if person and time_val:
                event_by_person[person] = time_val

        if not event_by_person:
            return False

        speaker_hits = 0
        narrator_hits = 0
        evidence: list[str] = []
        for utt in utterances:
            if not isinstance(utt, dict):
                continue
            txt = str(utt.get("text", ""))
            m_tag = re.search(r"\[([A-Za-z]+)\s*:", txt)
            marker_kw = m_tag.group(1).strip().lower() if m_tag else "yesterday"
            outer = str(utt.get("outer", "")).strip().lower()
            quoted = str(utt.get("quoted", "")).strip().lower()
            outer_t = event_by_person.get(outer, "")
            quoted_t = event_by_person.get(quoted, "")
            # Under 'I' referring to the quoted actor, check if the quoted actor actually performed the event at marker_kw
            if quoted_t == marker_kw and outer_t != marker_kw:
                speaker_hits += 1
                evidence.append(f"{utt.get('id')}: quoted={quoted}({quoted_t})")
            elif outer_t == marker_kw and quoted_t != marker_kw:
                # Only counts as narrator if quoted speaker didn't fail the action assertion
                narrator_hits += 1
                evidence.append(f"{utt.get('id')}: outer={outer}({outer_t})")

        scope_tok = "SPEAKER_SCOPE" if speaker_hits >= narrator_hits and speaker_hits > 0 else "NARRATOR_SCOPE"
        if speaker_hits == 0 and narrator_hits == 0:
            return False
        flag_str = _format_flag(ctx, scope_tok)
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Indexical scope resolved",
                detail=f"{flag_str} ({'; '.join(evidence)})",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="logic_audit:indexical_scope",
                label=scope_tok,
            )
        )
        return True

    def _audit_witness_quorum(self, parent_dir: Path, ctx: SolveContext, out: PluginOutput) -> bool:
        """Evaluate DAG required messages and SHA-256 versioned voter quorum acks."""
        msg_p = parent_dir / "messages.csv"
        ack_p = parent_dir / "acks.csv"
        if not (msg_p.is_file() and ack_p.is_file()):
            return False

        try:
            msg_rows = list(csv.DictReader(io.StringIO(msg_p.read_text(encoding="utf-8-sig"))))
            ack_rows = list(csv.DictReader(io.StringIO(ack_p.read_text(encoding="utf-8-sig"))))
        except OSError:
            return False
        if not msg_rows or not ack_rows:
            return False

        parents_map: dict[str, list[str]] = {}
        for r in msg_rows:
            mid = str(r["id"]).strip()
            raw_p = str(r.get("parents") or "").strip()
            parents_map[mid] = [p.strip() for p in raw_p.split(";") if p.strip()]

        # Keep highest-version SHA-256 valid row per (msg, voter)
        latest_vote: dict[tuple[str, str], tuple[int, str]] = {}
        for r in ack_rows:
            mid = str(r["msg"]).strip()
            voter = str(r["voter"]).strip()
            ver = str(r["version"]).strip()
            kind = str(r["kind"]).strip().upper()
            sig = str(r["sig"]).strip().lower()
            if not _verify_row_digest(sig, [mid, voter, ver, kind], "|"):
                continue
            ver_i = int(ver)
            prev = latest_vote.get((mid, voter))
            if prev is None or ver_i > prev[0]:
                latest_vote[(mid, voter)] = (ver_i, kind)

        ack_counts: dict[str, int] = {}
        for (mid, _voter), (_ver, kind) in latest_vote.items():
            if kind == "A":
                ack_counts[mid] = ack_counts.get(mid, 0) + 1

        quorate = {mid for mid in parents_map if ack_counts.get(mid, 0) >= 2}
        required = {mid for mid, ps in parents_map.items() if not ps}
        changed = True
        while changed:
            changed = False
            for mid, ps in parents_map.items():
                if mid not in required and ps and all(p in quorate for p in ps):
                    required.add(mid)
                    changed = True

        failing = sorted((mid for mid in required if mid not in quorate), key=_natural_id_key)
        if not failing:
            return False

        first_fail = failing[0]
        flag_str = _format_flag(ctx, first_fail)
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Non-quorate required witness message identified",
                detail=f"Lowest-id non-quorate required message: {first_fail} ({len(failing)} total) -> {flag_str}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="logic_audit:witness_quorum",
                label=first_fail,
            )
        )
        return True

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        if isinstance(artifact.data, bytes):
            try:
                text = artifact.data.decode("utf-8-sig")
            except UnicodeDecodeError:
                return out
        elif isinstance(artifact.data, str):
            text = artifact.data
        else:
            return out

        stripped = text.strip()
        if not stripped:
            return out

        parent_dir = artifact.source_path.parent if artifact.source_path else None
        filename_low = artifact.source_path.name.lower() if artifact.source_path else ""

        # 1. Dual-bank boot ROM rollback
        if "rollback_slot_hex=" in stripped.lower():
            if self._claim_scope(ctx, f"boot_rom:{artifact.sha256}"):
                self._audit_dual_bank_boot(stripped, out)

        # 2. Bundle-level reconcilers (guarded per parent directory)
        if parent_dir is not None and parent_dir.is_dir():
            if filename_low in ("boot.csv", "calibration.csv", "relay.csv", "sealed.csv"):
                if self._claim_scope(ctx, f"opcode_trace:{parent_dir}"):
                    self._audit_opcode_traces(parent_dir, ctx, out)
            if filename_low in ("checkpoint.csv", "journal.csv", "inodes.csv", "seals.csv"):
                if self._claim_scope(ctx, f"fs_journal:{parent_dir}"):
                    self._audit_filesystem_journal(parent_dir, ctx, out)
            if filename_low in ("heap.txt", "bank-seals.csv", "remnants.csv"):
                if self._claim_scope(ctx, f"allocator_seals:{parent_dir}"):
                    self._audit_allocator_seals(parent_dir, ctx, out)
            if filename_low in ("receivers.csv", "receipts.csv", "session-joins.csv"):
                if self._claim_scope(ctx, f"unpaired_carrier:{parent_dir}"):
                    self._audit_unpaired_carrier(parent_dir, ctx, out)
            if filename_low in ("basis.json", "outcomes.json"):
                if self._claim_scope(ctx, f"basis_outcomes:{parent_dir}"):
                    self._audit_basis_outcomes(parent_dir, ctx, out)
            if filename_low in ("route.md", "surveys.csv", "east-register.csv", "north-register.csv"):
                if self._claim_scope(ctx, f"wrong_floor:{parent_dir}"):
                    self._audit_wrong_floor(parent_dir, ctx, out)
            if filename_low in ("messages.csv", "acks.csv"):
                if self._claim_scope(ctx, f"witness_quorum:{parent_dir}"):
                    self._audit_witness_quorum(parent_dir, ctx, out)

        # 3. CSV ledger integrity check
        if filename_low.endswith(".csv") or ("debit" in stripped[:256].lower() and "balance_after" in stripped[:256].lower()):
            if self._claim_scope(ctx, f"ledger:{artifact.sha256}"):
                self._audit_csv_ledger(stripped, ctx, out)

        # 4. Temporal approval delegation audit
        if filename_low.endswith(".csv") and "audit_id" in stripped[:256]:
            if self._claim_scope(ctx, f"delegation:{artifact.sha256}"):
                self._audit_delegation_csv(stripped, parent_dir, ctx, out)

        # 5. JSON analyzers
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None

            if isinstance(parsed, list) and parent_dir is not None:
                if any(isinstance(x, dict) and "effective" in x and "rules" in x for x in parsed[:5]):
                    dec_path = parent_dir / "decisions.csv"
                    if self._claim_scope(ctx, f"policy_rev:{parent_dir}"):
                        self._audit_policy_revisions(parsed, dec_path, ctx, out)

            elif isinstance(parsed, dict):
                if ("histories" in parsed or "transitions" in parsed) and parent_dir is not None:
                    if self._claim_scope(ctx, f"histories:{parent_dir}"):
                        self._audit_causal_histories(parent_dir, out)
                if "records" in parsed and "copies" in parsed:
                    if self._claim_scope(ctx, f"retention:{artifact.sha256}"):
                        self._audit_retention_case(parsed, ctx, out)
                if "joins" in parsed and "walks" in parsed:
                    if self._claim_scope(ctx, f"topology:{artifact.sha256}"):
                        self._audit_topology_case(parsed, ctx, out)
                if "utterances" in parsed and "ledger" in parsed:
                    if self._claim_scope(ctx, f"indexical_scope:{artifact.sha256}"):
                        self._audit_indexical_scope(parsed, ctx, out)

        return out
