from __future__ import annotations

import ast
import base64
import csv
import hashlib
import io
import math
import re
from pathlib import Path
from typing import Any

from ..models import Artifact, ArtifactKind, Finding, NewArtifact, SolveContext
from .base import BasePlugin, PluginOutput

try:
    import sympy
except ImportError:  # pragma: no cover
    sympy = None  # type: ignore[assignment]

try:
    import z3
except ImportError:  # pragma: no cover
    z3 = None  # type: ignore[assignment]

_ALLOWED_SUFFIXES = {".txt", ".py", ".out", ".pem", ".csv"}

_PEM_RE = re.compile(
    r"-----BEGIN (RSA )?PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END (?:RSA )?PUBLIC KEY-----",
    re.DOTALL,
)
_LIST_PARAM_RE = re.compile(
    r"(?im)^\s*(n|e|c|ct|ciphertext|p|q|dp|dq|phi)\s*(?:=|:)\s*\[([^\]]+)\]"
)
_SCALAR_PARAM_RE = re.compile(
    r"(?im)(?:^|[;\s,])(n|e|c|ct|ciphertext|p|q|dp|dq|phi)(?:[_-]?(\d+))?\s*(?:=|:)\s*(0x[0-9a-fA-F_]+|\d[\d_]*)\b"
)
_CONSTRAINT_HINT_RE = re.compile(
    r"(?:flag|x|c|v)\s*(?:\[\s*\d+\s*\]|[_]?\d+)\s*.*?(?:==|!=|<=|>=|<|>)",
    re.IGNORECASE,
)


def _parse_int_literal(token: str) -> int | None:
    cleaned = token.strip().replace("_", "")
    if not cleaned:
        return None
    try:
        if cleaned.lower().startswith("0x"):
            return int(cleaned, 16)
        return int(cleaned, 10)
    except ValueError:
        return None


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Truncated DER")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length")
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    else:
        length = length_byte
    if offset + length > len(data):
        raise ValueError("DER value exceeds buffer")
    return tag, data[offset : offset + length], offset + length


def _parse_pkcs1_rsa_pub(der: bytes) -> tuple[int, int] | None:
    try:
        tag, seq_val, _ = _read_der_tlv(der, 0)
        if tag != 0x30:
            return None
        t1, n_bytes, pos = _read_der_tlv(seq_val, 0)
        t2, e_bytes, _ = _read_der_tlv(seq_val, pos)
        if t1 != 0x02 or t2 != 0x02:
            return None
        return int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")
    except Exception:
        return None


def _parse_pem_public_keys(text: str) -> list[tuple[int, int]]:
    results: list[tuple[int, int]] = []
    for match in _PEM_RE.finditer(text):
        is_pkcs1 = bool(match.group(1))
        b64_body = re.sub(r"\s+", "", match.group(2))
        try:
            der = base64.b64decode(b64_body)
        except Exception:
            continue

        # Prefer cryptography if installed
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa
            from cryptography.hazmat.primitives.serialization import load_pem_public_key

            pub = load_pem_public_key(match.group(0).encode("ascii"))
            if isinstance(pub, crypto_rsa.RSAPublicKey):
                nums = pub.public_numbers()
                results.append((nums.n, nums.e))
                continue
        except Exception:
            pass

        if is_pkcs1:
            parsed = _parse_pkcs1_rsa_pub(der)
            if parsed:
                results.append(parsed)
        else:
            # SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
            try:
                tag, spki_val, _ = _read_der_tlv(der, 0)
                if tag != 0x30:
                    continue
                _, _, pos = _read_der_tlv(spki_val, 0)
                bit_tag, bit_val, _ = _read_der_tlv(spki_val, pos)
                if bit_tag != 0x03 or len(bit_val) < 2:
                    continue
                parsed = _parse_pkcs1_rsa_pub(bit_val[1:])
                if parsed:
                    results.append(parsed)
            except Exception:
                continue
    return results


def parse_rsa_params(text: str) -> dict[str, list[int]]:
    params: dict[str, list[int]] = {
        "n": [],
        "e": [],
        "c": [],
        "p": [],
        "q": [],
        "dp": [],
        "dq": [],
        "phi": [],
    }

    for n_val, e_val in _parse_pem_public_keys(text):
        params["n"].append(n_val)
        params["e"].append(e_val)

    def _norm_key(raw_key: str) -> str:
        low = raw_key.lower()
        return "c" if low in ("ct", "ciphertext") else low

    for match in _LIST_PARAM_RE.finditer(text):
        key = _norm_key(match.group(1))
        items = match.group(2).split(",")
        for item in items:
            val = _parse_int_literal(item)
            if val is not None:
                params[key].append(val)

    for match in _SCALAR_PARAM_RE.finditer(text):
        key = _norm_key(match.group(1))
        val = _parse_int_literal(match.group(3))
        if val is None:
            continue
        if key == "n" and val < 16:
            continue
        if val not in params[key]:
            params[key].append(val)

    return params


def _int_to_bytes_safe(m: int) -> bytes:
    if m <= 0:
        return b""
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


def _is_plausible_plaintext(raw: bytes, ctx: SolveContext) -> bool:
    if not raw:
        return False
    text = raw.decode("utf-8", errors="ignore")
    if any(pat.search(text) for pat in ctx.flag_patterns):
        return True
    printable = sum(1 for b in raw if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    return len(raw) >= 4 and (printable / len(raw)) >= 0.90


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def _cf_convergents(num: int, den: int):
    n0, d0 = 0, 1
    n1, d1 = 1, 0
    while den:
        a = num // den
        num, den = den, num % den
        n2 = a * n1 + n0
        d2 = a * d1 + d0
        yield n2, d2
        n0, n1 = n1, n2
        d0, d1 = d1, d2


def _fermat_factor(n: int, max_steps: int = 50_000) -> tuple[int, int] | None:
    if n <= 3 or n % 2 == 0:
        return (2, n // 2) if n > 2 and n % 2 == 0 else None
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1 and p * q == n:
                return p, q
        a += 1
    return None


def _pollard_p_minus_1(n: int, bound: int = 10_000) -> tuple[int, int] | None:
    if n <= 3 or n % 2 == 0:
        return (2, n // 2) if n > 2 and n % 2 == 0 else None
    for base in (2, 3):
        a = base
        for j in range(2, bound + 1):
            a = pow(a, j, n)
            if j % 50 == 0 or j == bound:
                g = math.gcd(a - 1, n)
                if 1 < g < n:
                    return g, n // g
                if g == n:
                    break
    return None


def _decrypt_with_factors(c: int, e: int, p: int, q: int) -> int | None:
    n = p * q
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        return None
    d = pow(e, -1, phi)
    return pow(c, d, n)


class RsaZ3Plugin(BasePlugin):
    name = "rsa_z3"

    def can_handle(self, artifact: Artifact) -> bool:
        if artifact.kind == ArtifactKind.TEXT:
            return isinstance(artifact.data, str) and len(artifact.data) <= 2_097_152
        if artifact.kind == ArtifactKind.FILE and artifact.source_path is not None:
            return (
                artifact.source_path.suffix.lower() in _ALLOWED_SUFFIXES
                and isinstance(artifact.data, bytes)
                and len(artifact.data) <= 2_097_152
            )
        return False

    def _emit_rsa_plaintext(
        self,
        m: int,
        attack_slug: str,
        attack_title: str,
        ctx: SolveContext,
        out: PluginOutput,
        require_plausible: bool = True,
    ) -> bool:
        raw = _int_to_bytes_safe(m)
        if not raw:
            return False
        if require_plausible and not _is_plausible_plaintext(raw, ctx):
            return False

        try:
            text = raw.decode("utf-8")
            kind = ArtifactKind.TEXT
            data: str | bytes = text
            preview = text[:120]
        except UnicodeDecodeError:
            kind = ArtifactKind.BYTES
            data = raw
            preview = raw[:60].hex()

        out.findings.append(
            Finding(
                plugin=self.name,
                title=attack_title,
                detail=f"Recovered plaintext ({len(raw)} bytes): {preview}",
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=kind,
                data=data,
                step=f"rsa:{attack_slug}",
                label=f"rsa:{attack_slug}",
            )
        )
        return True

    def _run_rsa_attacks(self, text: str, ctx: SolveContext, out: PluginOutput) -> bool:
        params = parse_rsa_params(text)
        n_list = params["n"]
        e_list = params["e"]
        c_list = params["c"]
        p_list = params["p"]
        q_list = params["q"]
        dp_list = params["dp"]
        dq_list = params["dq"]
        phi_list = params["phi"]

        if not c_list:
            return False

        # 1. Direct decryption via (dp, dq, p, q), (p, q), or phi
        if dp_list and dq_list and p_list and q_list:
            p, q = p_list[0], q_list[0]
            dp, dq = dp_list[0], dq_list[0]
            if p > 1 and q > 1 and math.gcd(q, p) == 1:
                qinv = pow(q, -1, p)
                for c in c_list:
                    m1 = pow(c, dp, p)
                    m2 = pow(c, dq, q)
                    h = (qinv * (m1 - m2)) % p
                    m = m2 + h * q
                    if self._emit_rsa_plaintext(
                        m, "direct", "RSA decrypted via CRT (dp, dq, p, q)", ctx, out, require_plausible=False
                    ):
                        return True

        if n_list and (p_list or q_list):
            n = n_list[0]
            factor = p_list[0] if p_list else q_list[0]
            if 1 < factor < n and n % factor == 0 and len(p_list) + len(q_list) < 2:
                other = n // factor
                if not p_list:
                    p_list.append(other)
                else:
                    q_list.append(other)

        if p_list and q_list and e_list:
            p, q, e = p_list[0], q_list[0], e_list[0]
            for c in c_list:
                m = _decrypt_with_factors(c, e, p, q)
                if m is not None and self._emit_rsa_plaintext(
                    m, "direct", "RSA decrypted using provided factors (p, q)", ctx, out, require_plausible=False
                ):
                    return True

        if phi_list and e_list and n_list:
            phi, e, n = phi_list[0], e_list[0], n_list[0]
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                for c in c_list:
                    m = pow(c, d, n)
                    if self._emit_rsa_plaintext(
                        m, "direct", "RSA decrypted using provided phi", ctx, out, require_plausible=False
                    ):
                        return True

        # 2. Common Modulus Attack: shared n, distinct e1/e2 with gcd(e1, e2) == 1
        if n_list and len(e_list) >= 2 and len(c_list) >= 2:
            n = n_list[0]
            pairs = list(zip(e_list, c_list))
            for i in range(len(pairs)):
                for j in range(i + 1, len(pairs)):
                    e1, c1 = pairs[i]
                    e2, c2 = pairs[j]
                    if e1 == e2 or math.gcd(e1, e2) != 1:
                        continue
                    g, u, v = _egcd(e1, e2)
                    if g != 1:
                        continue
                    try:
                        part1 = pow(c1, u, n) if u >= 0 else pow(pow(c1, -1, n), -u, n)
                        part2 = pow(c2, v, n) if v >= 0 else pow(pow(c2, -1, n), -v, n)
                        m = (part1 * part2) % n
                    except ValueError:
                        continue
                    if self._emit_rsa_plaintext(
                        m, "common_modulus", "RSA cracked via Common Modulus attack", ctx, out
                    ):
                        return True

        # 3. Batch GCD across multiple moduli
        if len(n_list) >= 2 and e_list:
            for i in range(len(n_list)):
                for j in range(i + 1, len(n_list)):
                    ni, nj = n_list[i], n_list[j]
                    if ni == nj:
                        continue
                    g = math.gcd(ni, nj)
                    if 1 < g < ni and g < nj:
                        for idx, mod in ((i, ni), (j, nj)):
                            p, q = g, mod // g
                            e = e_list[idx] if idx < len(e_list) else e_list[0]
                            c = c_list[idx] if idx < len(c_list) else c_list[0]
                            m = _decrypt_with_factors(c, e, p, q)
                            if m is not None and self._emit_rsa_plaintext(
                                m, "batch_gcd", "RSA cracked via Batch GCD attack", ctx, out
                            ):
                                return True

        if not n_list or not e_list:
            return False

        n = n_list[0]
        e = e_list[0]
        c = c_list[0]

        # 4. Small e Root Attack (e <= 17, k in 0..1000)
        if sympy is not None and 2 <= e <= 17:
            k_limit = 1001 if c < n else 1
            for k in range(k_limit):
                root, exact = sympy.integer_nthroot(c + k * n, e)
                if exact:
                    if self._emit_rsa_plaintext(
                        int(root), "small_e", f"RSA cracked via Small-e root attack (e={e}, k={k})", ctx, out
                    ):
                        return True

        # 5. Wiener's Continued Fraction Attack
        if e > 1 and n > 3:
            max_d_bits = (n.bit_length() // 3) + 16
            for k, d in _cf_convergents(e, n):
                if d.bit_length() > max_d_bits:
                    break
                if k <= 0 or d <= 1:
                    continue
                if (e * d - 1) % k == 0:
                    phi = (e * d - 1) // k
                    s = n - phi + 1
                    disc = s * s - 4 * n
                    if disc >= 0:
                        root = math.isqrt(disc)
                        if root * root == disc and (s + root) % 2 == 0:
                            p = (s + root) // 2
                            q = (s - root) // 2
                            if p > 1 and q > 1 and p * q == n:
                                m = pow(c, d, n)
                                if self._emit_rsa_plaintext(
                                    m, "wiener", "RSA cracked via Wiener's attack", ctx, out, require_plausible=False
                                ):
                                    return True
                m_cand = pow(c, d, n)
                if self._emit_rsa_plaintext(
                    m_cand, "wiener", "RSA cracked via Wiener's attack", ctx, out
                ):
                    return True

        # 6. Fermat Factorization (close primes)
        fermat_res = _fermat_factor(n, max_steps=50_000)
        if fermat_res is not None:
            p, q = fermat_res
            m = _decrypt_with_factors(c, e, p, q)
            if m is not None and self._emit_rsa_plaintext(
                m, "fermat", "RSA cracked via Fermat factorization", ctx, out
            ):
                return True

        # 7. Pollard's p - 1 (smooth p - 1, B = 10000)
        pollard_res = _pollard_p_minus_1(n, bound=10_000)
        if pollard_res is not None:
            p, q = pollard_res
            m = _decrypt_with_factors(c, e, p, q)
            if m is not None and self._emit_rsa_plaintext(
                m, "pollard_p1", "RSA cracked via Pollard's p-1 attack", ctx, out
            ):
                return True

        return False

    def _run_z3_solver(self, text: str, ctx: SolveContext, out: PluginOutput) -> bool:
        if z3 is None or not _CONSTRAINT_HINT_RE.search(text):
            return False

        # Collect candidate constraint expressions
        raw_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        expr_strings: list[str] = []
        add_wrapper = re.compile(r"^(?:[A-Za-z_]\w*\.)?add\((.*)\)$")

        for ln in raw_lines:
            ln = ln.split("#", 1)[0].strip().rstrip(",;")
            if not ln:
                continue
            m = add_wrapper.match(ln)
            if m:
                ln = m.group(1).strip()
            if any(op in ln for op in ("==", "!=", "<=", ">=", "<", ">")):
                expr_strings.append(ln)

        if not expr_strings:
            return False

        solver = z3.Solver()
        vars_by_index: dict[int, Any] = {}
        scalar_vars: dict[str, Any] = {}

        def _get_indexed_var(idx: int) -> Any:
            if idx not in vars_by_index:
                bv = z3.BitVec(f"flag_{idx}", 64)
                vars_by_index[idx] = bv
                solver.add(z3.UGE(bv, 32), z3.ULE(bv, 126))
            return vars_by_index[idx]

        def _get_named_var(name: str) -> Any:
            idx_match = re.match(r"^(?:flag|x|c|v)[_]?(\d+)$", name, re.IGNORECASE)
            if idx_match:
                return _get_indexed_var(int(idx_match.group(1)))
            if name not in scalar_vars:
                bv = z3.BitVec(name, 64)
                scalar_vars[name] = bv
                solver.add(z3.UGE(bv, 0), z3.ULE(bv, 0xFFFF_FFFF))
            return scalar_vars[name]

        def _eval_ast(node: ast.AST) -> Any:
            if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
                return z3.BitVecVal(node.value, 64)

            if isinstance(node, ast.Name):
                return _get_named_var(node.id)

            if isinstance(node, ast.Subscript):
                idx_node = node.slice
                if isinstance(idx_node, ast.Constant) and isinstance(idx_node.value, int):
                    return _get_indexed_var(idx_node.value)
                raise ValueError("Non-constant subscript")

            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                fn = node.func.id
                if fn == "ord" and len(node.args) == 1:
                    return _eval_ast(node.args[0])
                if fn == "And":
                    return z3.And(*(_eval_ast(a) for a in node.args))
                if fn == "Or":
                    return z3.Or(*(_eval_ast(a) for a in node.args))
                raise ValueError(f"Unsupported call: {fn}")

            if isinstance(node, ast.UnaryOp):
                val = _eval_ast(node.operand)
                if isinstance(node.op, ast.USub):
                    return -val
                if isinstance(node.op, ast.UAdd):
                    return val
                if isinstance(node.op, ast.Invert):
                    return ~val
                raise ValueError("Unsupported unary op")

            if isinstance(node, ast.BinOp):
                left = _eval_ast(node.left)
                right = _eval_ast(node.right)
                op = node.op
                if isinstance(op, ast.Add):
                    return left + right
                if isinstance(op, ast.Sub):
                    return left - right
                if isinstance(op, ast.Mult):
                    return left * right
                if isinstance(op, ast.BitXor):
                    return left ^ right
                if isinstance(op, ast.BitAnd):
                    return left & right
                if isinstance(op, ast.BitOr):
                    return left | right
                if isinstance(op, ast.LShift):
                    return left << right
                if isinstance(op, ast.RShift):
                    return z3.LShR(left, right)
                if isinstance(op, (ast.FloorDiv, ast.Div)):
                    return z3.UDiv(left, right)
                if isinstance(op, ast.Mod):
                    return z3.URem(left, right)
                raise ValueError("Unsupported binary op")

            if isinstance(node, ast.Compare):
                clauses = []
                lhs = _eval_ast(node.left)
                for cmp_op, comp in zip(node.ops, node.comparators):
                    rhs = _eval_ast(comp)
                    if isinstance(cmp_op, ast.Eq):
                        clauses.append(lhs == rhs)
                    elif isinstance(cmp_op, ast.NotEq):
                        clauses.append(lhs != rhs)
                    elif isinstance(cmp_op, ast.Lt):
                        clauses.append(z3.ULT(lhs, rhs))
                    elif isinstance(cmp_op, ast.LtE):
                        clauses.append(z3.ULE(lhs, rhs))
                    elif isinstance(cmp_op, ast.Gt):
                        clauses.append(z3.UGT(lhs, rhs))
                    elif isinstance(cmp_op, ast.GtE):
                        clauses.append(z3.UGE(lhs, rhs))
                    else:
                        raise ValueError("Unsupported comparison")
                    lhs = rhs
                return z3.And(*clauses) if len(clauses) > 1 else clauses[0]

            raise ValueError(f"Unsupported AST node: {type(node).__name__}")

        added = 0
        for expr_str in expr_strings:
            try:
                tree = ast.parse(expr_str, mode="eval")
                constraint = _eval_ast(tree.body)
                solver.add(constraint)
                added += 1
            except Exception:
                continue

        if added == 0 or not vars_by_index:
            return False

        solver.set("timeout", 5000)
        if solver.check() != z3.sat:
            return False

        model = solver.model()
        chars: list[str] = []
        for idx in sorted(vars_by_index):
            val = model.eval(vars_by_index[idx], model_completion=True).as_long()
            if 32 <= val <= 126:
                chars.append(chr(val))

        solved = "".join(chars)
        if not solved:
            return False

        is_flag = any(pat.search(solved) for pat in ctx.flag_patterns)
        out.findings.append(
            Finding(
                plugin=self.name,
                title="Constraints solved via Z3",
                detail=f"Solved {added} constraint(s): {solved}",
                severity="high" if is_flag else "medium",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=solved,
                step="z3:solve",
                label="z3:solve",
            )
        )
        return True

    def _solve_parity_grid_bundle(
        self,
        artifact: Artifact,
        ctx: SolveContext,
        out: PluginOutput,
    ) -> bool:
        """Reconstruct a 2D byte grid with erasures/corruptions from row/col/anti-diag XOR parities."""
        parent_dir = artifact.source_path.parent if artifact.source_path else None
        if parent_dir is None or not parent_dir.is_dir():
            return False

        scope = f"parity_3axis:{parent_dir}"
        if scope in ctx.analyzed_scopes:
            return False

        row_p_path = parent_dir / "row_parity.csv"
        col_p_path = parent_dir / "col_parity.csv"
        diag_p_path = parent_dir / "diag_parity.csv"
        grid_path = artifact.source_path if (artifact.source_path and artifact.source_path.name.lower() == "grid.csv") else (parent_dir / "grid.csv")
        if not (grid_path.is_file() and row_p_path.is_file() and col_p_path.is_file() and diag_p_path.is_file()):
            return False

        ctx.analyzed_scopes.add(scope)

        def _read_parity(path: Path, key_col: str) -> dict[int, int]:
            table: dict[int, int] = {}
            for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8-sig"))):
                table[int(row[key_col])] = int(row["parity"]) & 0xFF
            return table

        try:
            row_p = _read_parity(row_p_path, "r")
            col_p = _read_parity(col_p_path, "c")
            diag_p = _read_parity(diag_p_path, "d")
            cells_raw: dict[tuple[int, int], int] = {}
            for row in csv.DictReader(io.StringIO(grid_path.read_text(encoding="utf-8-sig"))):
                cells_raw[(int(row["r"]), int(row["c"]))] = int(row["value"])
        except (OSError, KeyError, ValueError):
            return False

        if not cells_raw:
            return False
        nrows = max(r for r, _ in cells_raw) + 1
        ncols = max(c for _, c in cells_raw) + 1
        if nrows > 64 or ncols > 64:
            return False

        erased: list[tuple[int, int]] = []
        cur = [[0] * ncols for _ in range(nrows)]
        for r in range(nrows):
            for c in range(ncols):
                val = cells_raw.get((r, c), -1)
                if val < 0:
                    erased.append((r, c))
                    cur[r][c] = 0
                else:
                    cur[r][c] = val & 0xFF

        if len(erased) > 4:
            return False

        syn_r: dict[int, int] = {}
        syn_c: dict[int, int] = {}
        syn_d: dict[int, int] = {}
        for r in range(nrows):
            xor_v = 0
            for c in range(ncols):
                xor_v ^= cur[r][c]
            syn_r[r] = row_p.get(r, 0) ^ xor_v
        for c in range(ncols):
            xor_v = 0
            for r in range(nrows):
                xor_v ^= cur[r][c]
            syn_c[c] = col_p.get(c, 0) ^ xor_v
        for d in range(nrows + ncols - 1):
            xor_v = 0
            for r in range(nrows):
                c = d - r
                if 0 <= c < ncols:
                    xor_v ^= cur[r][c]
            syn_d[d] = diag_p.get(d, 0) ^ xor_v

        erased_set = set(erased)

        def _solve_gf2(support: list[tuple[int, int]]) -> list[tuple[int, int, int]] | None:
            m_vars = len(support)
            if m_vars == 0:
                if any(syn_r.values()) or any(syn_c.values()) or any(syn_d.values()):
                    return None
                return []

            eqs: list[tuple[int, int]] = []
            for r, target_v in syn_r.items():
                mask = 0
                for j, (sr, _) in enumerate(support):
                    if sr == r:
                        mask |= 1 << j
                if mask or target_v:
                    eqs.append((mask, target_v))
            for c, target_v in syn_c.items():
                mask = 0
                for j, (_, sc) in enumerate(support):
                    if sc == c:
                        mask |= 1 << j
                if mask or target_v:
                    eqs.append((mask, target_v))
            for d, target_v in syn_d.items():
                mask = 0
                for j, (sr, sc) in enumerate(support):
                    if sr + sc == d:
                        mask |= 1 << j
                if mask or target_v:
                    eqs.append((mask, target_v))

            pivots: dict[int, tuple[int, int]] = {}
            for mask, rhs in eqs:
                cur_m, cur_r = mask, rhs
                while cur_m:
                    lsb = cur_m.bit_length() - 1
                    if lsb in pivots:
                        pm, pr = pivots[lsb]
                        cur_m ^= pm
                        cur_r ^= pr
                    else:
                        pivots[lsb] = (cur_m, cur_r)
                        break
                else:
                    if cur_r != 0:
                        return None

            if len(pivots) < m_vars:
                return None

            # Back-substitution over GF(2)
            vals = [0] * m_vars
            for col in sorted(pivots.keys()):
                pm, pr = pivots[col]
                rem = pm ^ (1 << col)
                acc = pr
                while rem:
                    bit = rem.bit_length() - 1
                    acc ^= vals[bit]
                    rem ^= 1 << bit
                vals[col] = acc

            out_triples: list[tuple[int, int, int]] = []
            for (r, c), delta in zip(support, vals):
                if (r, c) not in erased_set and delta == 0:
                    return None
                out_triples.append((r, c, cur[r][c] ^ delta))
            return out_triples

        def _search(chosen: list[tuple[int, int]], k_left: int) -> list[tuple[int, int, int]] | None:
            support = erased + chosen
            sol = _solve_gf2(support)
            if sol is not None:
                return sol
            if k_left == 0:
                return None

            support_set = set(support)
            cov_r = {r for r, _ in support}
            cov_c = {c for _, c in support}
            cov_d = {r + c for r, c in support}

            uncov_r = [r for r, v in syn_r.items() if v != 0 and r not in cov_r]
            uncov_c = [c for c, v in syn_c.items() if v != 0 and c not in cov_c]
            uncov_d = [d for d, v in syn_d.items() if v != 0 and d not in cov_d]

            cands: list[tuple[int, int]]
            ordered_search = False
            if uncov_r:
                r0 = uncov_r[0]
                cands = [(r0, c) for c in range(ncols) if (r0, c) not in support_set]
            elif uncov_c:
                c0 = uncov_c[0]
                cands = [(r, c0) for r in range(nrows) if (r, c0) not in support_set]
            elif uncov_d:
                d0 = uncov_d[0]
                cands = [
                    (r, d0 - r)
                    for r in range(nrows)
                    if 0 <= d0 - r < ncols and (r, d0 - r) not in support_set
                ]
            else:
                ordered_search = True
                cand_set: set[tuple[int, int]] = set()
                for r0, c0 in support:
                    for c in range(ncols):
                        cand_set.add((r0, c))
                    for r in range(nrows):
                        cand_set.add((r, c0))
                for r in cov_r or [0]:
                    for c in cov_c or [0]:
                        cand_set.add((r, c))
                cands = sorted(cand_set - support_set)

            cands.sort(
                key=lambda rc: (
                    (syn_r.get(rc[0], 0) != 0)
                    + (syn_c.get(rc[1], 0) != 0)
                    + (syn_d.get(rc[0] + rc[1], 0) != 0)
                ),
                reverse=True,
            )
            min_rc = chosen[-1] if (ordered_search and chosen) else None
            for rc in cands:
                if min_rc is not None and rc <= min_rc:
                    continue
                hit = _search(chosen + [rc], k_left - 1)
                if hit is not None:
                    return hit
            return None

        reconstructed: list[tuple[int, int, int]] | None = None
        for max_corrupt in range(0, 4):
            reconstructed = _search([], max_corrupt)
            if reconstructed is not None:
                break

        if reconstructed is None:
            return False

        fixed = [row[:] for row in cur]
        corrupted_count = 0
        for r, c, val in reconstructed:
            fixed[r][c] = val
            if (r, c) not in erased_set:
                corrupted_count += 1

        canonical = "\n".join(",".join(str(fixed[r][c]) for c in range(ncols)) for r in range(nrows))
        digest32 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
        prefix = ctx.flag_prefix if ctx.flag_prefix.endswith("{") else f"{ctx.flag_prefix}{{"
        flag_str = f"{prefix}{digest32}}}"

        out.findings.append(
            Finding(
                plugin=self.name,
                title="2D XOR parity grid reconstructed",
                detail=(
                    f"{nrows}x{ncols} grid fixed ({len(erased)} erased, {corrupted_count} corrupted) -> {flag_str}"
                ),
                severity="high",
            )
        )
        out.artifacts.append(
            NewArtifact(
                kind=ArtifactKind.TEXT,
                data=flag_str,
                step="parity:reconstruct",
                label="parity_grid",
            )
        )
        return True

    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        out = PluginOutput()
        if isinstance(artifact.data, bytes):
            text = artifact.data.decode("utf-8", errors="ignore")
        else:
            text = artifact.data

        if not text.strip():
            return out

        self._solve_parity_grid_bundle(artifact, ctx, out)
        self._run_rsa_attacks(text, ctx, out)
        self._run_z3_solver(text, ctx, out)
        return out
