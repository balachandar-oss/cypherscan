from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from ..elf_solver import solve_elf64_guard
from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from .base import BasePlugin, PluginOutput

try:
    import z3
except ImportError:  # pragma: no cover
    z3 = None  # type: ignore[assignment]

_VM_1BYTE_OPS = {0x60, 0x61}
_VM_3BYTE_OPS = {0x10, 0x20, 0x21, 0x30, 0x31, 0x40, 0x50, 0x70}

_CTF_SYMBOLS = {
    "win",
    "flag",
    "get_flag",
    "print_flag",
    "read_flag",
    "backdoor",
    "secret",
    "admin",
    "shell",
    "spawn_shell",
    "give_shell",
}

_DANGEROUS_FUNCS = {
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "scanf",
    "sscanf",
    "system",
    "execve",
    "popen",
}


class BinaryPlugin(BasePlugin):
    name = "binary"

    def can_handle(self, artifact: Artifact) -> bool:
        if artifact.kind in (ArtifactKind.FILE, ArtifactKind.BYTES) and isinstance(artifact.data, bytes):
            if artifact.subtype == "ELF" or artifact.data.startswith(b"\x7fELF"):
                return True
            if 8 <= len(artifact.data) <= 65_536 and self._looks_like_vm_bytecode(artifact.data):
                return True
        return False

    @staticmethod
    def _looks_like_vm_bytecode(raw: bytes) -> bool:
        if len(raw) < 4 or raw[0] not in _VM_3BYTE_OPS:
            return False
        if b"\x60" not in raw:
            return False
        pos = 0
        valid_insns = 0
        while pos < len(raw) and valid_insns < 8:
            op = raw[pos]
            if op in _VM_1BYTE_OPS:
                return valid_insns >= 2
            if op in _VM_3BYTE_OPS and pos + 3 <= len(raw) and raw[pos + 1] < 16:
                pos += 3
                valid_insns += 1
            else:
                return False
        return valid_insns >= 4

    @staticmethod
    def _disassemble_and_solve_vm(raw: bytes) -> tuple[str, int, int] | None:
        """Disassemble, slice dead code backward from checks, and solve 8-bit register VM inputs."""
        insns: list[tuple[int, int, int]] = []
        pos = 0
        saw_halt_ok = False
        while pos < len(raw):
            op = raw[pos]
            if op == 0x60:
                insns.append((op, 0, 0))
                saw_halt_ok = True
                pos += 1
                break
            if op == 0x61:
                # Dead fail block if halt OK appears later; restart slice after FAIL
                insns.clear()
                pos += 1
                continue
            if op in _VM_3BYTE_OPS and pos + 3 <= len(raw) and raw[pos + 1] < 16:
                a1, a2 = raw[pos + 1], raw[pos + 2]
                if op in (0x20, 0x31) and a2 >= 16:
                    return None
                insns.append((op, a1, a2))
                pos += 3
            else:
                # Skip trailing/invalid padding only after halting, else try stepping 1 byte past NOP
                if op == 0x00:
                    pos += 1
                    continue
                return None

        if not saw_halt_ok or not any(op == 0x50 for op, _, _ in insns):
            return None

        # Backward dead-code slicing: track registers read by 0x50 checks
        live_regs: set[int] = set()
        sliced_rev: list[tuple[int, int, int]] = []
        for op, a1, a2 in reversed(insns):
            if op == 0x60:
                sliced_rev.append((op, a1, a2))
            elif op == 0x50:
                live_regs.add(a1)
                sliced_rev.append((op, a1, a2))
            elif a1 in live_regs:
                sliced_rev.append((op, a1, a2))
                if op in (0x10, 0x70):
                    live_regs.discard(a1)
                elif op in (0x20, 0x31):
                    live_regs.add(a2)

        sliced = list(reversed(sliced_rev))
        input_indices = sorted({a2 for op, _, a2 in sliced if op == 0x70})
        if not input_indices:
            return None

        max_idx = max(input_indices)
        if z3 is not None:
            solver = z3.Solver()
            regs = [z3.BitVecVal(0, 8) for _ in range(16)]
            inputs = {idx: z3.BitVec(f"in_{idx}", 8) for idx in range(max_idx + 1)}
            for bv in inputs.values():
                solver.add(bv >= 32, bv <= 126)

            for op, a1, a2 in sliced:
                if op == 0x10:
                    regs[a1] = z3.BitVecVal(a2, 8)
                elif op == 0x20:
                    regs[a1] = regs[a1] ^ regs[a2]
                elif op == 0x21:
                    regs[a1] = regs[a1] ^ a2
                elif op == 0x30:
                    regs[a1] = regs[a1] + a2
                elif op == 0x31:
                    regs[a1] = regs[a1] + regs[a2]
                elif op == 0x40:
                    shift = a2 & 7
                    if shift:
                        regs[a1] = z3.RotateLeft(regs[a1], shift)
                elif op == 0x50:
                    solver.add(regs[a1] == a2)
                elif op == 0x70:
                    regs[a1] = inputs[a2]

            if solver.check() == z3.sat:
                model = solver.model()
                solved = "".join(
                    chr(model.eval(inputs[i], model_completion=True).as_long())
                    for i in range(max_idx + 1)
                )
                return solved, len(insns), len(sliced)

        # Pure-Python single-register fallback when no register-to-register coupling blocks per-byte search
        solved_bytes = bytearray(b" " * (max_idx + 1))
        reg_deps: list[tuple[int, ...] | None] = [() for _ in range(16)]
        reg_chains: list[list[tuple[int, int]]] = [[] for _ in range(16)]
        for op, a1, a2 in sliced:
            if op == 0x10:
                reg_deps[a1] = ()
                reg_chains[a1] = [(0x10, a2)]
            elif op == 0x70:
                reg_deps[a1] = (a2,)
                reg_chains[a1] = [(0x70, a2)]
            elif op in (0x21, 0x30, 0x40):
                reg_chains[a1].append((op, a2))
            elif op in (0x20, 0x31):
                # Cannot reduce without Z3 if coupled with another unknown input
                if reg_deps[a2]:
                    return None
                reg_chains[a1].append((op, a2))
            elif op == 0x50:
                deps = reg_deps[a1]
                if deps and len(deps) == 1:
                    in_idx = deps[0]
                    for cand in range(32, 127):
                        val = cand
                        for sop, sval in reg_chains[a1]:
                            if sop == 0x21:
                                val ^= sval
                            elif sop == 0x30:
                                val = (val + sval) & 0xFF
                            elif sop == 0x40:
                                sh = sval & 7
                                val = ((val << sh) | (val >> (8 - sh))) & 0xFF
                        if val == a2:
                            solved_bytes[in_idx] = cand
                            break
        return solved_bytes.decode("ascii"), len(insns), len(sliced)

    @staticmethod
    def _run_tool(cmd: list[str], timeout: int = 15) -> str:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return (proc.stdout or proc.stderr or "").strip()
        except Exception:
            return ""

    def _collect_checksec(self, path: Path) -> str:
        exe = shutil.which("checksec")
        if not exe:
            return "checksec not installed (skipped)"

        json_out = self._run_tool([exe, "--output=json", f"--file={path}"])
        if json_out.startswith("{"):
            try:
                parsed = json.loads(json_out)
                entry = next(iter(parsed.values()))
                if isinstance(entry, dict):
                    keys = ("relro", "canary", "nx", "pie", "fortify_source")
                    parts = [f"{k}={entry[k]}" for k in keys if k in entry]
                    if parts:
                        return ", ".join(parts)
            except Exception:
                pass

        txt_out = self._run_tool([exe, f"--file={path}"])
        return " | ".join(ln.strip() for ln in txt_out.splitlines() if ln.strip())[:300] or "checksec returned no output"

    def _collect_symbols(self, path: Path) -> tuple[list[str], list[str]]:
        raw_lines: list[str] = []

        nm_exe = shutil.which("nm")
        if nm_exe:
            for args in ([nm_exe, "-C", str(path)], [nm_exe, "-D", str(path)]):
                out_txt = self._run_tool(args)
                if out_txt and "no symbols" not in out_txt.lower():
                    raw_lines.extend(out_txt.splitlines())

        objdump_exe = shutil.which("objdump")
        if objdump_exe and not raw_lines:
            for flag in ("-T", "-t"):
                out_txt = self._run_tool([objdump_exe, flag, str(path)])
                if out_txt:
                    raw_lines.extend(out_txt.splitlines())

        interesting: set[str] = set()
        dangerous: set[str] = set()

        for line in raw_lines:
            tokens = re.split(r"[\s@()<>]+", line.strip())
            for tok in tokens:
                clean = tok.lstrip("_")
                lower = clean.lower()
                if lower in _CTF_SYMBOLS or "flag" in lower or "win" == lower:
                    if clean:
                        interesting.add(clean)
                if clean in _DANGEROUS_FUNCS:
                    dangerous.add(clean)

        return sorted(interesting), sorted(dangerous)

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        raw = artifact.data if isinstance(artifact.data, bytes) else b""
        is_elf = artifact.subtype == "ELF" or raw.startswith(b"\x7fELF")

        if not is_elf and raw and self._looks_like_vm_bytecode(raw):
            vm_res = self._disassemble_and_solve_vm(raw)
            if vm_res is not None:
                solved, total_insns, live_insns = vm_res
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="Register VM bytecode solved",
                        detail=f"{total_insns} insns ({live_insns} live after slicing) -> {solved[:120]}",
                        severity="high",
                    )
                )
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=solved,
                        step="vm:solve",
                        label="vm_input",
                    )
                )
            return out

        path = artifact.source_path
        if path is None or not path.is_file():
            return out

        file_exe = shutil.which("file")
        file_desc = (
            self._run_tool([file_exe, "-b", str(path)])
            if file_exe
            else "file utility not installed (skipped)"
        )

        checksec_summary = self._collect_checksec(path)
        interesting_syms, dangerous_funcs = self._collect_symbols(path)

        out.findings.append(
            Finding(
                plugin=self.name,
                title="ELF file identification",
                detail=file_desc,
                severity="info",
            )
        )
        out.findings.append(
            Finding(
                plugin=self.name,
                title="ELF security mitigations (checksec)",
                detail=checksec_summary,
                severity="info",
            )
        )

        if interesting_syms:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="Interesting CTF symbols",
                    detail=", ".join(interesting_syms),
                    severity="medium",
                )
            )
        if dangerous_funcs:
            out.findings.append(
                Finding(
                    plugin=self.name,
                    title="Dangerous imported functions",
                    detail=", ".join(dangerous_funcs),
                    severity="medium",
                )
            )

        if raw and len(raw) <= 524_288:
            elf_input = solve_elf64_guard(raw)
            if elf_input:
                out.findings.append(
                    Finding(
                        plugin=self.name,
                        title="ELF argument check solved via emulation",
                        detail=f"Accepted argument: {elf_input[:120]}",
                        severity="high",
                    )
                )
                out.artifacts.append(
                    NewArtifact(
                        kind=ArtifactKind.TEXT,
                        data=elf_input,
                        step="elf:emu_solve",
                        label="elf_arg",
                    )
                )

        out.summary = (
            f"ELF Triage ({path.name}): {file_desc} | "
            f"Mitigations: {checksec_summary} | "
            f"CTF symbols: {', '.join(interesting_syms) or 'none'} | "
            f"Dangerous imports: {', '.join(dangerous_funcs) or 'none'}"
        )
        return out
