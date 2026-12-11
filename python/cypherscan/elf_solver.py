from __future__ import annotations

import struct
from typing import Any

_REG64 = (
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
_STACK_BASE = 0x7FFF_0000
_ARGV_BASE = 0x0060_0000
_ARG1_BUF = 0x0060_1000
_ARG0_BUF = 0x0060_0800
_LIBC_STUB_BASE = 0xFFFF_0000_0000
_RET_SENTINEL = 0xDEAD_BEEF_0000


def _s8(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v & 0x80 else v


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v & 0x8000000000000000 else v


class Elf64Image:
    """Minimal pure-Python ELF64 x86-64 loader resolving segments and GOT/PLT imports."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.entry = struct.unpack_from("<Q", raw, 24)[0]
        self.e_phoff = struct.unpack_from("<Q", raw, 32)[0]
        self.e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        self.e_phentsize = struct.unpack_from("<H", raw, 54)[0]
        self.e_phnum = struct.unpack_from("<H", raw, 56)[0]
        self.e_shentsize = struct.unpack_from("<H", raw, 58)[0]
        self.e_shnum = struct.unpack_from("<H", raw, 60)[0]
        self.e_shstrndx = struct.unpack_from("<H", raw, 62)[0]

        self.segments: list[tuple[int, int, bytearray]] = []
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz = struct.unpack_from(
                "<IIQQQQQ", raw, off
            )
            if p_type == 1 and p_memsz > 0:  # PT_LOAD
                buf = bytearray(p_memsz)
                copy_len = min(p_filesz, len(raw) - p_offset) if p_offset < len(raw) else 0
                if copy_len > 0:
                    buf[:copy_len] = raw[p_offset : p_offset + copy_len]
                self.segments.append((p_vaddr, p_vaddr + p_memsz, buf))

        self.sections: dict[str, tuple[int, int, int, int]] = {}
        self.got_imports: dict[int, str] = {}
        self.plt_stubs: dict[int, str] = {}
        self._parse_sections_and_imports()

    def _parse_sections_and_imports(self) -> None:
        if not self.e_shoff or self.e_shstrndx >= self.e_shnum:
            return
        sh_str_off = struct.unpack_from(
            "<Q", self.raw, self.e_shoff + self.e_shstrndx * self.e_shentsize + 24
        )[0]

        raw_secs: list[tuple[str, int, int, int, int, int]] = []
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            sh_name, sh_type, _flags, sh_addr, sh_off, sh_size, sh_link, _info, _align, sh_entsize = (
                struct.unpack_from("<IIQQQQIIQQ", self.raw, off)
            )
            name_end = self.raw.find(b"\x00", sh_str_off + sh_name)
            name = (
                self.raw[sh_str_off + sh_name : name_end].decode("ascii", errors="ignore")
                if name_end != -1
                else ""
            )
            self.sections[name] = (sh_addr, sh_off, sh_size, sh_entsize)
            raw_secs.append((name, sh_type, sh_addr, sh_off, sh_size, sh_entsize))

        dynsym = self.sections.get(".dynsym")
        dynstr = self.sections.get(".dynstr")
        if not dynsym or not dynstr:
            return
        _, sym_off, sym_size, sym_ent = dynsym
        _, str_off, str_size, _ = dynstr
        sym_ent = sym_ent or 24
        str_blob = self.raw[str_off : str_off + str_size]

        def _sym_name(idx: int) -> str:
            st_name = struct.unpack_from("<I", self.raw, sym_off + idx * sym_ent)[0]
            end = str_blob.find(b"\x00", st_name)
            return str_blob[st_name:end].decode("ascii", errors="ignore") if end != -1 else ""

        stub_idx = 0
        for rel_name in (".rela.plt", ".rela.dyn"):
            rel_sec = self.sections.get(rel_name)
            if not rel_sec:
                continue
            _, r_off, r_size, r_ent = rel_sec
            r_ent = r_ent or 24
            for off in range(r_off, r_off + r_size, r_ent):
                r_offset, r_info, _r_addend = struct.unpack_from("<QQq", self.raw, off)
                r_type = r_info & 0xFFFFFFFF
                r_sym = r_info >> 32
                if r_type in (6, 7) and r_sym:  # GLOB_DAT, JUMP_SLOT
                    sname = _sym_name(r_sym)
                    if sname and r_offset not in self.got_imports:
                        self.got_imports[r_offset] = sname
                        stub_idx += 1

        # Also map .plt.sec / .plt direct calls (if binary calls PLT stub directly)
        for idx, (got_addr, sname) in enumerate(self.got_imports.items()):
            self.plt_stubs[_LIBC_STUB_BASE + idx * 16] = sname


class _X64Emu:
    """Compact deterministic x86-64 emulator for short ELF argument-checking routines."""

    def __init__(self, image: Elf64Image) -> None:
        self.image = image
        self.mem: dict[int, int] = {}
        for vstart, _vend, buf in image.segments:
            for idx, b in enumerate(buf):
                self.mem[vstart + idx] = b

        self.stub_by_got: dict[int, str] = {}
        for idx, (got_vaddr, sname) in enumerate(image.got_imports.items()):
            stub_addr = _LIBC_STUB_BASE + idx * 16
            self._write_u64(got_vaddr, stub_addr)
            self.stub_by_got[stub_addr] = sname

        self.regs: dict[str, int] = {r: 0 for r in _REG64}
        self.zf = False
        self.sf = False
        self.cf = False
        self.of = False
        self.outputs: list[str] = []
        self.strlen_cmp_hint: int | None = None
        self.last_arg_read: int | None = None
        self.passed_cmps = 0
        self.steps = 0
        self.halted = False
        self.exit_code: int | None = None
        self._last_was_strlen = False
        self._main_addr: int | None = None

    def _read_u8(self, addr: int) -> int:
        return self.mem.get(addr, 0)

    def _write_u8(self, addr: int, val: int) -> None:
        self.mem[addr] = val & 0xFF

    def _read_int(self, addr: int, size: int) -> int:
        val = 0
        for i in range(size):
            val |= self.mem.get(addr + i, 0) << (8 * i)
        return val

    def _write_int(self, addr: int, size: int, val: int) -> None:
        for i in range(size):
            self.mem[addr + i] = (val >> (8 * i)) & 0xFF

    def _read_u64(self, addr: int) -> int:
        return self._read_int(addr, 8)

    def _write_u64(self, addr: int, val: int) -> None:
        self._write_int(addr, 8, val)

    def _read_cstr(self, addr: int, limit: int = 256) -> str:
        out = bytearray()
        for i in range(limit):
            b = self._read_u8(addr + i)
            if b == 0:
                break
            out.append(b)
        return out.decode("utf-8", errors="ignore")

    def _get_reg(self, idx: int, size: int, *, high_byte: bool = False) -> int:
        val = self.regs[_REG64[idx]]
        if size == 1:
            if high_byte and 4 <= idx <= 7:
                return (self.regs[_REG64[idx - 4]] >> 8) & 0xFF
            return val & 0xFF
        if size == 2:
            return val & 0xFFFF
        if size == 4:
            return val & 0xFFFFFFFF
        return val & 0xFFFFFFFFFFFFFFFF

    def _set_reg(self, idx: int, size: int, val: int, *, high_byte: bool = False) -> None:
        if size == 1:
            if high_byte and 4 <= idx <= 7:
                rname = _REG64[idx - 4]
                self.regs[rname] = (self.regs[rname] & ~0xFF00) | ((val & 0xFF) << 8)
            else:
                rname = _REG64[idx]
                self.regs[rname] = (self.regs[rname] & ~0xFF) | (val & 0xFF)
        elif size == 2:
            rname = _REG64[idx]
            self.regs[rname] = (self.regs[rname] & ~0xFFFF) | (val & 0xFFFF)
        elif size == 4:
            self.regs[_REG64[idx]] = val & 0xFFFFFFFF
        else:
            self.regs[_REG64[idx]] = val & 0xFFFFFFFFFFFFFFFF

    def _set_flags_alu(self, op: str, a: int, b: int, res: int, size: int) -> None:
        bits = size * 8
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        a_u = a & mask
        b_u = b & mask
        r_u = res & mask
        self.zf = r_u == 0
        self.sf = bool(r_u & sign)
        if op in ("sub", "cmp"):
            self.cf = a_u < b_u
            self.of = bool(((a_u ^ b_u) & (a_u ^ r_u)) & sign)
        elif op == "add":
            self.cf = (a_u + b_u) > mask
            self.of = bool(((~(a_u ^ b_u)) & (a_u ^ r_u)) & sign)
        else:
            self.cf = False
            self.of = False

    def _cond(self, cc: int) -> bool:
        c = cc & 0xF
        if c == 0x4:  # E / Z
            return self.zf
        if c == 0x5:  # NE / NZ
            return not self.zf
        if c == 0x2:  # B / CF
            return self.cf
        if c == 0x3:  # AE / !CF
            return not self.cf
        if c == 0x6:  # BE
            return self.cf or self.zf
        if c == 0x7:  # A
            return (not self.cf) and (not self.zf)
        if c == 0xC:  # L
            return self.sf != self.of
        if c == 0xD:  # GE
            return self.sf == self.of
        if c == 0xE:  # LE
            return self.zf or (self.sf != self.of)
        if c == 0xF:  # G
            return (not self.zf) and (self.sf == self.of)
        if c == 0x8:  # S
            return self.sf
        if c == 0x9:  # NS
            return not self.sf
        return False

    def _push64(self, val: int) -> None:
        self.regs["rsp"] = (self.regs["rsp"] - 8) & 0xFFFFFFFFFFFFFFFF
        self._write_u64(self.regs["rsp"], val)

    def _pop64(self) -> int:
        val = self._read_u64(self.regs["rsp"])
        self.regs["rsp"] = (self.regs["rsp"] + 8) & 0xFFFFFFFFFFFFFFFF
        return val

    def _decode_modrm(
        self, pc: int, rex_x: int, rex_b: int
    ) -> tuple[bool, int, int, int]:
        """Return `(is_reg, reg_or_addr, next_pc, modrm)`."""
        modrm = self._read_u8(pc)
        pc += 1
        mod = (modrm >> 6) & 3
        rm = modrm & 7
        if mod == 3:
            return True, rm | (rex_b << 3), pc, modrm

        if rm == 4:  # SIB
            sib = self._read_u8(pc)
            pc += 1
            scale = 1 << ((sib >> 6) & 3)
            index = ((sib >> 3) & 7) | (rex_x << 3)
            base = (sib & 7) | (rex_b << 3)
            if mod == 0 and (base & 7) == 5:
                disp = _s32(self._read_int(pc, 4))
                pc += 4
                base_val = 0
            else:
                base_val = self.regs[_REG64[base]]
                disp = 0
            idx_val = 0 if index == 4 else self.regs[_REG64[index]] * scale
            if mod == 1:
                disp = _s8(self._read_u8(pc))
                pc += 1
            elif mod == 2:
                disp = _s32(self._read_int(pc, 4))
                pc += 4
            addr = (base_val + idx_val + disp) & 0xFFFFFFFFFFFFFFFF
            return False, addr, pc, modrm

        if mod == 0 and rm == 5:
            disp = _s32(self._read_int(pc, 4))
            pc += 4
            return False, (pc + disp) & 0xFFFFFFFFFFFFFFFF, pc, modrm

        base_val = self.regs[_REG64[rm | (rex_b << 3)]]
        disp = 0
        if mod == 1:
            disp = _s8(self._read_u8(pc))
            pc += 1
        elif mod == 2:
            disp = _s32(self._read_int(pc, 4))
            pc += 4
        return False, (base_val + disp) & 0xFFFFFFFFFFFFFFFF, pc, modrm

    def _track_arg_read(self, addr: int, arg_len: int) -> None:
        if _ARG1_BUF <= addr < _ARG1_BUF + arg_len:
            idx = addr - _ARG1_BUF
            if self.last_arg_read is None or idx >= self.last_arg_read:
                self.last_arg_read = idx

    def _call_libc(self, name: str, arg_len: int) -> None:
        base_name = name.split("@", 1)[0]
        if base_name == "__libc_start_main":
            self._main_addr = self.regs["rdi"]
            self.regs["rdi"] = 2
            self.regs["rsi"] = _ARGV_BASE
            self.regs["rdx"] = 0
            self.regs["rcx"] = 0
            self._push64(_RET_SENTINEL)
            self.regs["rip"] = self._main_addr
            return
        if base_name == "strlen":
            ptr = self.regs["rdi"]
            self.regs["rax"] = len(self._read_cstr(ptr))
            self._last_was_strlen = True
        elif base_name == "puts":
            self.outputs.append(self._read_cstr(self.regs["rdi"]))
            self.regs["rax"] = 0
        elif base_name == "fprintf":
            self.outputs.append(self._read_cstr(self.regs["rsi"]))
            self.regs["rax"] = 0
        elif base_name == "printf":
            self.outputs.append(self._read_cstr(self.regs["rdi"]))
            self.regs["rax"] = 0
        elif base_name in ("strcmp", "strncmp", "memcmp"):
            s1 = self._read_cstr(self.regs["rdi"], arg_len + 16)
            s2 = self._read_cstr(self.regs["rsi"], arg_len + 16)
            self.regs["rax"] = 0 if s1 == s2 else 1
        elif base_name == "exit":
            self.exit_code = self.regs["rdi"] & 0xFF
            self.halted = True
            return
        else:
            self.regs["rax"] = 0
        self.regs["rip"] = self._pop64()

    def run(self, arg1: bytes, *, max_steps: int = 12_000, start_pc: int | None = None) -> None:
        # Setup argv & stack
        self.regs["rsp"] = _STACK_BASE
        self.regs["rbp"] = 0
        arg0 = b"./target\x00"
        for i, b in enumerate(arg0):
            self._write_u8(_ARG0_BUF + i, b)
        for i, b in enumerate(arg1 + b"\x00"):
            self._write_u8(_ARG1_BUF + i, b)
        self._write_u64(_ARGV_BASE, _ARG0_BUF)
        self._write_u64(_ARGV_BASE + 8, _ARG1_BUF)
        self._write_u64(_ARGV_BASE + 16, 0)

        if start_pc is not None:
            self.regs["rdi"] = 2
            self.regs["rsi"] = _ARGV_BASE
            self._push64(_RET_SENTINEL)
            self.regs["rip"] = start_pc
        else:
            # _start expects argc on [rsp], argv right above
            self._push64(_ARG0_BUF)
            self._push64(2)
            self.regs["rip"] = self.image.entry

        arg_len = len(arg1)
        for _ in range(max_steps):
            self.steps += 1
            pc = self.regs["rip"]
            if pc == _RET_SENTINEL:
                self.exit_code = self.regs["rax"] & 0xFF
                self.halted = True
                return
            if pc in self.stub_by_got:
                self._call_libc(self.stub_by_got[pc], arg_len)
                if self.halted:
                    return
                continue

            cur = pc
            op_16 = False
            has_rex = False
            rex_w = rex_r = rex_x = rex_b = 0
            while True:
                b = self._read_u8(cur)
                if b == 0x66:
                    op_16 = True
                    cur += 1
                elif b in (0xF2, 0xF3):
                    cur += 1
                elif 0x40 <= b <= 0x4F:
                    has_rex = True
                    rex_w = (b >> 3) & 1
                    rex_r = (b >> 2) & 1
                    rex_x = (b >> 1) & 1
                    rex_b = b & 1
                    cur += 1
                else:
                    break

            op = self._read_u8(cur)
            cur += 1
            op_size = 8 if rex_w else (2 if op_16 else 4)

            if op == 0x90:  # nop
                self.regs["rip"] = cur
            elif op == 0xF4:  # hlt
                self.halted = True
                return
            elif 0x50 <= op <= 0x57:  # push r64
                self._push64(self.regs[_REG64[(op - 0x50) | (rex_b << 3)]])
                self.regs["rip"] = cur
            elif 0x58 <= op <= 0x5F:  # pop r64
                self.regs[_REG64[(op - 0x58) | (rex_b << 3)]] = self._pop64()
                self.regs["rip"] = cur
            elif 0xB8 <= op <= 0xBF:  # mov r32/64, imm
                reg_idx = (op - 0xB8) | (rex_b << 3)
                if rex_w:
                    val = self._read_int(cur, 8)
                    cur += 8
                else:
                    val = self._read_int(cur, op_size)
                    cur += op_size
                self._set_reg(reg_idx, op_size, val)
                self.regs["rip"] = cur
            elif 0xB0 <= op <= 0xB7:  # mov r8, imm8
                val = self._read_u8(cur)
                cur += 1
                self._set_reg((op - 0xB0) | (rex_b << 3), 1, val, high_byte=not has_rex)
                self.regs["rip"] = cur
            elif op == 0xEB:  # jmp rel8
                rel = _s8(self._read_u8(cur))
                self.regs["rip"] = (cur + 1 + rel) & 0xFFFFFFFFFFFFFFFF
            elif op == 0xE9:  # jmp rel32
                rel = _s32(self._read_int(cur, 4))
                self.regs["rip"] = (cur + 4 + rel) & 0xFFFFFFFFFFFFFFFF
            elif op == 0xE8:  # call rel32
                rel = _s32(self._read_int(cur, 4))
                self._push64(cur + 4)
                self.regs["rip"] = (cur + 4 + rel) & 0xFFFFFFFFFFFFFFFF
            elif op == 0xC3:  # ret
                self.regs["rip"] = self._pop64()
            elif 0x70 <= op <= 0x7F:  # jcc rel8
                rel = _s8(self._read_u8(cur))
                nxt = cur + 1
                if self._cond(op & 0xF):
                    if op in (0x74, 0x75) and self.last_arg_read is not None:
                        self.passed_cmps += 1
                    self.regs["rip"] = (nxt + rel) & 0xFFFFFFFFFFFFFFFF
                else:
                    self.regs["rip"] = nxt
            elif op == 0x0F:
                op2 = self._read_u8(cur)
                cur += 1
                if op2 in (0x1E, 0x1F):  # endbr64 / multi-byte nop
                    if op2 == 0x1E:
                        cur += 1  # FA
                    else:
                        _, _, cur, _ = self._decode_modrm(cur, rex_x, rex_b)
                    self.regs["rip"] = cur
                elif 0x80 <= op2 <= 0x8F:  # jcc rel32
                    rel = _s32(self._read_int(cur, 4))
                    nxt = cur + 4
                    self.regs["rip"] = (nxt + rel) & 0xFFFFFFFFFFFFFFFF if self._cond(op2 & 0xF) else nxt
                elif op2 in (0xB6, 0xB7, 0xBE, 0xBF):  # movzx / movsx
                    src_size = 1 if op2 in (0xB6, 0xBE) else 2
                    is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                    reg = ((modrm >> 3) & 7) | (rex_r << 3)
                    if is_reg:
                        v = self._get_reg(rm_val, src_size, high_byte=not has_rex)
                    else:
                        self._track_arg_read(rm_val, arg_len)
                        v = self._read_int(rm_val, src_size)
                    if op2 in (0xBE, 0xBF) and (v & (1 << (src_size * 8 - 1))):
                        v |= (~0 << (src_size * 8))
                    self._set_reg(reg, op_size, v)
                    self.regs["rip"] = cur
                else:
                    return
            elif op in (0x88, 0x89, 0x8A, 0x8B):  # mov
                sz = 1 if op in (0x88, 0x8A) else op_size
                dir_reg = op in (0x8A, 0x8B)
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                reg = ((modrm >> 3) & 7) | (rex_r << 3)
                hb = sz == 1 and not has_rex
                if dir_reg:
                    if is_reg:
                        v = self._get_reg(rm_val, sz, high_byte=hb)
                    else:
                        self._track_arg_read(rm_val, arg_len)
                        v = self._read_int(rm_val, sz)
                    self._set_reg(reg, sz, v, high_byte=hb)
                else:
                    v = self._get_reg(reg, sz, high_byte=hb)
                    if is_reg:
                        self._set_reg(rm_val, sz, v, high_byte=hb)
                    else:
                        self._write_int(rm_val, sz, v)
                self.regs["rip"] = cur
            elif op == 0x8D:  # lea
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                reg = ((modrm >> 3) & 7) | (rex_r << 3)
                if not is_reg:
                    self._set_reg(reg, op_size, rm_val)
                self.regs["rip"] = cur
            elif op in (0xC6, 0xC7):  # mov rm, imm
                sz = 1 if op == 0xC6 else op_size
                imm_sz = 1 if sz == 1 else min(4, sz)
                is_reg, rm_val, cur, _ = self._decode_modrm(cur, rex_x, rex_b)
                imm = self._read_int(cur, imm_sz)
                cur += imm_sz
                if sz == 8 and (imm & 0x80000000):
                    imm = _s32(imm)
                if is_reg:
                    self._set_reg(rm_val, sz, imm, high_byte=(sz == 1 and not has_rex))
                else:
                    self._write_int(rm_val, sz, imm)
                self.regs["rip"] = cur
            elif op in (0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B,
                        0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
                        0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B):
                alu_map = {0: "add", 1: "or", 4: "and", 5: "sub", 6: "xor", 7: "cmp"}
                alu_name = alu_map[(op >> 3) & 7]
                sz = 1 if (op & 1) == 0 else op_size
                dir_reg = (op & 2) != 0
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                reg = ((modrm >> 3) & 7) | (rex_r << 3)
                hb = sz == 1 and not has_rex
                if is_reg:
                    rm_cur = self._get_reg(rm_val, sz, high_byte=hb)
                else:
                    self._track_arg_read(rm_val, arg_len)
                    rm_cur = self._read_int(rm_val, sz)
                reg_cur = self._get_reg(reg, sz, high_byte=hb)
                dst_val, src_val = (reg_cur, rm_cur) if dir_reg else (rm_cur, reg_cur)
                res = _apply_alu(alu_name, dst_val, src_val)
                self._set_flags_alu(alu_name, dst_val, src_val, res, sz)
                if alu_name != "cmp":
                    if dir_reg:
                        self._set_reg(reg, sz, res, high_byte=hb)
                    elif is_reg:
                        self._set_reg(rm_val, sz, res, high_byte=hb)
                    else:
                        self._write_int(rm_val, sz, res)
                self.regs["rip"] = cur
            elif op in (0x80, 0x81, 0x83):  # alu rm, imm
                sz = 1 if op == 0x80 else op_size
                imm_sz = 1 if op in (0x80, 0x83) else min(4, sz)
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                subop = (modrm >> 3) & 7
                alu_name = {0: "add", 1: "or", 4: "and", 5: "sub", 6: "xor", 7: "cmp"}.get(subop)
                if alu_name is None:
                    return
                imm = self._read_int(cur, imm_sz)
                cur += imm_sz
                if op == 0x83:
                    imm = _s8(imm) & ((1 << (sz * 8)) - 1)
                hb = sz == 1 and not has_rex
                if is_reg:
                    dst_val = self._get_reg(rm_val, sz, high_byte=hb)
                else:
                    self._track_arg_read(rm_val, arg_len)
                    dst_val = self._read_int(rm_val, sz)
                if self._last_was_strlen and alu_name == "cmp" and is_reg and _REG64[rm_val] == "rax":
                    self.strlen_cmp_hint = imm & 0xFFFF
                    self._last_was_strlen = False
                res = _apply_alu(alu_name, dst_val, imm)
                self._set_flags_alu(alu_name, dst_val, imm, res, sz)
                if alu_name != "cmp":
                    if is_reg:
                        self._set_reg(rm_val, sz, res, high_byte=hb)
                    else:
                        self._write_int(rm_val, sz, res)
                self.regs["rip"] = cur
            elif op in (0x84, 0x85):  # test
                sz = 1 if op == 0x84 else op_size
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                reg = ((modrm >> 3) & 7) | (rex_r << 3)
                hb = sz == 1 and not has_rex
                v1 = self._get_reg(rm_val, sz, high_byte=hb) if is_reg else self._read_int(rm_val, sz)
                v2 = self._get_reg(reg, sz, high_byte=hb)
                self._set_flags_alu("and", v1, v2, v1 & v2, sz)
                self.regs["rip"] = cur
            elif op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):  # shift / rotate
                sz = 1 if op in (0xC0, 0xD0, 0xD2) else op_size
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                subop = (modrm >> 3) & 7
                if op in (0xC0, 0xC1):
                    cnt = self._read_u8(cur)
                    cur += 1
                elif op in (0xD0, 0xD1):
                    cnt = 1
                else:
                    cnt = self.regs["rcx"] & 0x3F
                bits = sz * 8
                mask = (1 << bits) - 1
                hb = sz == 1 and not has_rex
                val = (self._get_reg(rm_val, sz, high_byte=hb) if is_reg else self._read_int(rm_val, sz)) & mask
                c_mod = cnt % bits
                if subop == 0:  # rol
                    res = ((val << c_mod) | (val >> (bits - c_mod))) & mask if c_mod else val
                elif subop == 1:  # ror
                    res = ((val >> c_mod) | (val << (bits - c_mod))) & mask if c_mod else val
                elif subop == 4:  # shl
                    res = (val << (cnt & 0x3F)) & mask
                elif subop == 5:  # shr
                    res = val >> (cnt & 0x3F)
                elif subop == 7:  # sar
                    sign_b = val & (1 << (bits - 1))
                    res = val
                    for _ in range(cnt & 0x3F):
                        res = (res >> 1) | sign_b
                else:
                    return
                if is_reg:
                    self._set_reg(rm_val, sz, res, high_byte=hb)
                else:
                    self._write_int(rm_val, sz, res)
                self.regs["rip"] = cur
            elif op == 0xFF:
                is_reg, rm_val, cur, modrm = self._decode_modrm(cur, rex_x, rex_b)
                subop = (modrm >> 3) & 7
                target_val = self._get_reg(rm_val, 8) if is_reg else self._read_u64(rm_val)
                if subop == 2:  # call rm64
                    self._push64(cur)
                    self.regs["rip"] = target_val
                elif subop == 4:  # jmp rm64
                    self.regs["rip"] = target_val
                elif subop == 6:  # push rm64
                    self._push64(target_val)
                    self.regs["rip"] = cur
                else:
                    return
            else:
                return


def _apply_alu(op: str, a: int, b: int) -> int:
    if op == "add":
        return a + b
    if op in ("sub", "cmp"):
        return a - b
    if op == "xor":
        return a ^ b
    if op == "and":
        return a & b
    if op == "or":
        return a | b
    return a


def _is_accepted(emu: _X64Emu) -> bool:
    joined = " ".join(emu.outputs).lower()
    return ("accept" in joined or "correct" in joined) and "reject" not in joined


def solve_elf64_guard(raw: bytes) -> str | None:
    """Recover an accepted CLI argument from a stripped 64-bit x86-64 ELF via concolic emulation."""
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return None
    if struct.unpack_from("<H", raw, 18)[0] != 0x3E:  # EM_X86_64
        return None

    try:
        image = Elf64Image(raw)
        probe = _X64Emu(image)
        probe.run(b"A" * 48)
    except Exception:
        return None

    main_addr = probe._main_addr
    target_len = probe.strlen_cmp_hint
    if main_addr is None or not target_len or target_len > 128:
        return None

    buf = bytearray(b"A" * target_len)
    alphabet = (
        b"flag{}_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-!@?"
        + bytes(range(32, 127))
    )
    # Deduplicate keeping priority order
    seen_b: set[int] = set()
    ordered_chars = [b for b in alphabet if not (b in seen_b or seen_b.add(b))]

    for _step in range(target_len + 2):
        cur_emu = _X64Emu(image)
        cur_emu.run(bytes(buf), start_pc=main_addr)
        if _is_accepted(cur_emu):
            return buf.decode("ascii", errors="ignore")

        idx = cur_emu.last_arg_read if cur_emu.last_arg_read is not None else _step
        if idx >= target_len:
            idx = _step % target_len
        base_score = (
            cur_emu.last_arg_read if cur_emu.last_arg_read is not None else -1,
            cur_emu.passed_cmps,
            cur_emu.steps,
        )

        advanced = False
        for cand in ordered_chars:
            buf[idx] = cand
            try_emu = _X64Emu(image)
            try_emu.run(bytes(buf), start_pc=main_addr)
            if _is_accepted(try_emu):
                return buf.decode("ascii", errors="ignore")
            score = (
                try_emu.last_arg_read if try_emu.last_arg_read is not None else -1,
                try_emu.passed_cmps,
                try_emu.steps,
            )
            if score > base_score:
                advanced = True
                break
        if not advanced:
            break

    final_emu = _X64Emu(image)
    final_emu.run(bytes(buf), start_pc=main_addr)
    if _is_accepted(final_emu):
        return buf.decode("ascii", errors="ignore")
    return None
