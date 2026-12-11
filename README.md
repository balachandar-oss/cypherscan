# CypherScan (`cypherscan`)

**CypherScan** is a hybrid Python + Rust automated CTF triage and multi-layer solver engine built for **WSL2 Ubuntu Linux**. It combines a breadth-first Python plugin orchestrator (`python/cypherscan/`) with a GIL-releasing Rust core (`src/lib.rs` exposed as `cypherscan._core` via PyO3 + `maturin`).

---

## Architecture

```text
cypherscan/
├── Cargo.toml                  # Rust crate manifest (_core cdylib via PyO3 0.23)
├── pyproject.toml              # Maturin mixed-layout build config (cypherscan._core)
├── requirements.txt            # Python runtime & test dependencies
├── src/
│   └── lib.rs                  # Rust core: XOR, Hamming keysize, Caesar, strings, magic carving
├── python/
│   └── cypherscan/
│       ├── __init__.py
│       ├── __main__.py         # Rich CLI + --self-test
│       ├── classifier.py       # URL / IP / file magic / encoded text classifier
│       ├── engine.py           # BFS SolverEngine (max_depth=5, SHA-256 dedup, solve trace)
│       ├── models.py           # Artifact, Finding, SolveContext, SolveResult dataclasses
│       └── plugins/
│           ├── __init__.py
│           ├── base.py         # BasePlugin interface
│           ├── crypto.py       # Base64/32/58/85, Hex, Bin, URL, Morse, ROT13/47 + Rust XOR/Caesar
│           ├── forensics.py    # Rust string/signature carving + exiftool, binwalk, zsteg
│           ├── web.py          # Headers, cookies/JWT (alg:none), HTML comments, robots/sitemap, .git/HEAD, JS
│           └── binary.py       # ELF static triage via file, checksec, nm/objdump
└── tests/
    └── test_cypherscan.py
```

---

## WSL2 Ubuntu Setup & Build

### 1. System Prerequisites (WSL2 Ubuntu)

```bash
sudo apt update && sudo apt install -y \
    build-essential \
    curl \
    python3 \
    python3-venv \
    python3-dev \
    file \
    binutils \
    exiftool \
    binwalk

# Optional CTF triage tools (gracefully skipped if omitted):
# sudo apt install -y checksec ruby && sudo gem install zsteg
```

### 2. Install Rust Toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

### 3. Create Virtualenv & Build with Maturin

From inside the `cypherscan/` project directory in WSL2:

```bash
python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt

# Compile the Rust core (release mode) and install cypherscan in editable mixed layout
# Note: on Python 3.14+, pass PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 for pyo3 0.23
PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 maturin develop --release
```

---

## Verification & Usage

### Run the Built-in Self-Test (XOR -> Hex -> Base64)

```bash
cypherscan --self-test
# Or:
python -m cypherscan --self-test
```

### Run Unit & Integration Tests

```bash
cargo test --no-default-features
pytest -v
```

### Solve / Triage Targets

```bash
# Raw encoded/encrypted string
cypherscan "JCVjI2U9P34tJiQlPz0="

# Custom flag prefix and recursion depth
cypherscan --flag "picoCTF{" --max-depth 6 ./challenge.bin

# Forensics / ELF binary triage
cypherscan ./suspicious_image.png
cypherscan ./chall_elf

# Web CTF target inspection
cypherscan http://127.0.0.1:8080 --verbose
```

---

## Rust Core API (`cypherscan._core`)

All compute-intensive functions release the Python GIL using `py.allow_threads(...)`:

- `crack_single_byte_xor(data: bytes, flag_prefix: str) -> list[tuple[int, str]]`
- `crack_repeating_xor_keysize(data: bytes, max_keysize: int) -> list[int]`
- `crack_caesar(text: str, flag_prefix: str) -> list[tuple[int, str]]`
- `extract_strings(data: bytes, min_len: int) -> list[str]`
- `carve_signatures(data: bytes) -> list[tuple[int, str]]`
