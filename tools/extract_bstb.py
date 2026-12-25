#!/usr/bin/env python3
"""Offline Tree-sitter ABI 14/15 `parser.c` -> `.bstb` v2 extractor and Blood codegen.

Faithfully targets Blood 0.0.22's 112-byte `.bstb` v2 wire format (`pkg/tree_sitter/table.blood`
and `BTreeSitterLangs/pkg/bts_runtime`), including:
  - 112-byte little-endian header (`"BSTB"`, format v2, ABI 14 or 15)
  - RLE-encoded `large_table`, `small_map`, `small_table`, `symbol_meta` (visible/named/supertype)
  - `sym_names`, `field_names`, `field_map_slices`, `field_map_entries`, `alias_sequences`
  - `lex_modes`, compacted `action_entries` & `actions` (Shift/Reduce/Accept/Recover)
  - `main_lex` & `kw_lex` DFAs with exact first-match-wins interval partitioning over
    `[0, 0x10FFFF]`, `ADVANCE_MAP`, `set_contains` character sets, and cross-state deduplication
  - `ext_symbol_map` / `ext_states`, ABI 15 `reserved_words`, and `primary_state_ids`
  - Zstd compression (via `zstandard` or Node 24 `node:zlib`) + escape-free printable-ASCII
    Base64 `const` Blood codegen (`table_data.blood`)
  - Offline ABI 13 -> 14/15 regeneration via `tree-sitter generate` (`--regenerate` / `--grammar-dir`)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

BSTB_MAGIC = b"BSTB"
BSTB_VERSION = 2
BSTB_HEADER_BYTES = 112

SYM_EOF = 0
SYM_ERROR = 65535
SYM_ERROR_REPEAT = 65534

LEX_NO_TRANS = 65535
LEX_USE_RANGES = 65534
LEX_SKIP_FLAG = 32768
LEX_STATE_MASK = 32767
LEX_NO_ACCEPT = 65535

META_VISIBLE = 1
META_NAMED = 2
META_SUPERTYPE = 4

FLAG_HAS_PRIMARY_STATES = 1

WIRE_SHIFT = 0
WIRE_REDUCE = 1
WIRE_ACCEPT = 2
WIRE_RECOVER = 3
WIRE_SHIFT_EXTRA = 1
WIRE_SHIFT_REPEAT = 2

# Default Blood 0.0.22 `table.blood` limits
MAX_SYMBOLS = 65534
MAX_STATES = 65534
MAX_LEX_STATES = 32766
MAX_LARGE_TABLE_CELLS = 16_777_216
MAX_UNICODE = 0x10FFFF

NODE_ZSTD_COMPRESS_JS = r"""
const zlib = require('node:zlib');
const level = parseInt(process.argv[1] || '19', 10);
let chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', () => {
  const raw = Buffer.concat(chunks);
  const comp = zlib.zstdCompressSync(raw, {
    params: { [zlib.constants.ZSTD_c_compressionLevel]: level }
  });
  const back = zlib.zstdDecompressSync(comp);
  if (!back.equals(raw)) throw new Error('Zstd round-trip verification failed');
  process.stdout.write(comp);
});
"""

NODE_ZSTD_DECOMPRESS_JS = r"""
const zlib = require('node:zlib');
let chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', () => {
  const comp = Buffer.concat(chunks);
  const raw = zlib.zstdDecompressSync(comp);
  process.stdout.write(raw);
});
"""


def zstd_compress(raw: bytes, level: int = 19) -> bytes:
    try:
        import zstandard as zstd  # type: ignore[import-not-found]

        cctx = zstd.ZstdCompressor(level=level)
        comp = cctx.compress(raw)
        dctx = zstd.ZstdDecompressor()
        if dctx.decompress(comp, max_output_size=len(raw) + 64) != raw:
            raise RuntimeError("zstandard round-trip verification failed")
        return comp
    except ModuleNotFoundError:
        pass

    node = shutil.which("node")
    if not node:
        raise RuntimeError("Neither Python `zstandard` nor Node 24 (`node:zlib`) is available for Zstd compression.")
    proc = subprocess.run(
        [node, "-e", NODE_ZSTD_COMPRESS_JS, str(level)],
        input=raw,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node zstd compression failed: {proc.stderr.decode('utf-8', errors='replace')}")
    return proc.stdout


def zstd_decompress(comp: bytes) -> bytes:
    try:
        import zstandard as zstd  # type: ignore[import-not-found]

        return zstd.ZstdDecompressor().decompress(comp)
    except ModuleNotFoundError:
        pass

    node = shutil.which("node")
    if not node:
        raise RuntimeError("Neither Python `zstandard` nor Node 24 (`node:zlib`) is available for Zstd decompression.")
    proc = subprocess.run(
        [node, "-e", NODE_ZSTD_DECOMPRESS_JS],
        input=comp,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node zstd decompression failed: {proc.stderr.decode('utf-8', errors='replace')}")
    return proc.stdout


def regenerate_grammar(grammar_dir: Path, abi: int = 15) -> Path:
    """Regenerates `src/parser.c` in `grammar_dir` using `tree-sitter generate` (supports ABI 13 -> 14/15)."""
    ts_cli = shutil.which("tree-sitter")
    if ts_cli:
        cmd = [ts_cli, "generate", "--abi", str(abi)]
        use_shell = False
    else:
        npx = shutil.which("npx")
        if not npx:
            raise RuntimeError("Neither `tree-sitter` nor `npx` is available to regenerate grammar.")
        cmd = [npx, "-y", "tree-sitter-cli@0.25.3", "generate", "--abi", str(abi)]
        use_shell = os.name == "nt"

    proc = subprocess.run(
        cmd,
        cwd=str(grammar_dir),
        shell=use_shell,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"tree-sitter generate failed (exit {proc.returncode}):\nstdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    parser_c = grammar_dir / "src" / "parser.c"
    if not parser_c.is_file():
        raise FileNotFoundError(f"Expected generated parser.c missing at {parser_c}")
    return parser_c


# ---------------------------------------------------------------------------
# C Literal & Balanced-Brace Helpers
# ---------------------------------------------------------------------------


def unescape_c_string(raw: str) -> bytes:
    """Decodes the inside of a C string literal (without outer quotes) to UTF-8 bytes."""
    out = bytearray()
    i = 0
    n = len(raw)
    simple = {
        "n": 0x0A,
        "r": 0x0D,
        "t": 0x09,
        "\\": 0x5C,
        '"': 0x22,
        "'": 0x27,
        "a": 0x07,
        "b": 0x08,
        "f": 0x0C,
        "v": 0x0B,
        "?": 0x3F,
    }
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8"))
            i += 1
            continue
        i += 1
        if i >= n:
            break
        esc = raw[i]
        if esc in simple:
            out.append(simple[esc])
            i += 1
        elif esc == "x":
            i += 1
            hex_digits = []
            while i < n and len(hex_digits) < 2 and raw[i] in "0123456789abcdefABCDEF":
                hex_digits.append(raw[i])
                i += 1
            out.append(int("".join(hex_digits) or "0", 16))
        elif esc == "u":
            cp = int(raw[i + 1 : i + 5], 16)
            out.extend(chr(cp).encode("utf-8"))
            i += 5
        elif esc == "U":
            cp = int(raw[i + 1 : i + 9], 16)
            out.extend(chr(cp).encode("utf-8"))
            i += 9
        elif "0" <= esc <= "7":
            oct_digits = []
            while i < n and len(oct_digits) < 3 and "0" <= raw[i] <= "7":
                oct_digits.append(raw[i])
                i += 1
            out.append(int("".join(oct_digits), 8) & 0xFF)
        else:
            out.extend(esc.encode("utf-8"))
            i += 1
    return bytes(out)


def parse_c_char_or_int(tok: str) -> int:
    tok = tok.strip()
    if tok.startswith("'") and tok.endswith("'"):
        inner = tok[1:-1]
        bs = unescape_c_string(inner)
        if len(bs) == 1:
            return bs[0]
        return ord(bs.decode("utf-8"))
    if tok.startswith(("0x", "0X")):
        return int(tok, 16)
    return int(tok, 10)


def find_balanced_braces(text: str, open_idx: int) -> int:
    """Given index of `{`, returns index of matching `}`, skipping C strings, char literals, and comments."""
    n = len(text)
    depth = 0
    i = open_idx
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if c == "'":
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == "'":
                    i += 1
                    break
                else:
                    i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError(f"Unbalanced '{{' starting at offset {open_idx}")


def extract_block(text: str, pattern: str) -> tuple[str, re.Match[str]] | None:
    m = re.search(pattern, text)
    if not m:
        return None
    brace = text.find("{", m.end() - 1)
    if brace < 0:
        return None
    end = find_balanced_braces(text, brace)
    return text[brace + 1 : end], m


def strip_c_comments(s: str) -> str:
    # Remove /* ... */ and // ... outside strings/chars
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c in ('"', "'"):
            q = c
            j = i + 1
            while j < n:
                if s[j] == "\\":
                    j += 2
                elif s[j] == q:
                    j += 1
                    break
                else:
                    j += 1
            out.append(s[i:j])
            i = j
        elif c == "/" and i + 1 < n and s[i + 1] == "/":
            nl = s.find("\n", i + 2)
            i = n if nl < 0 else nl
        elif c == "/" and i + 1 < n and s[i + 1] == "*":
            end = s.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Exact Interval Set Algebra over [0, 0x10FFFF] for ts_lex / ts_lex_keywords
# ---------------------------------------------------------------------------

Intervals = list[tuple[int, int]]


def iv_normalize(ivs: Intervals) -> Intervals:
    cleaned = [(max(0, lo), min(MAX_UNICODE, hi)) for lo, hi in ivs if lo <= hi and hi >= 0 and lo <= MAX_UNICODE]
    if not cleaned:
        return []
    cleaned.sort()
    merged: Intervals = [cleaned[0]]
    for lo, hi in cleaned[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi + 1:
            if hi > p_hi:
                merged[-1] = (p_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def iv_union(a: Intervals, b: Intervals) -> Intervals:
    if not a:
        return b
    if not b:
        return a
    return iv_normalize(a + b)


def iv_complement(a: Intervals) -> Intervals:
    a = iv_normalize(a)
    if not a:
        return [(0, MAX_UNICODE)]
    out: Intervals = []
    cur = 0
    for lo, hi in a:
        if cur < lo:
            out.append((cur, lo - 1))
        cur = hi + 1
    if cur <= MAX_UNICODE:
        out.append((cur, MAX_UNICODE))
    return out


def iv_intersect(a: Intervals, b: Intervals) -> Intervals:
    out: Intervals = []
    i = j = 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def iv_subtract(a: Intervals, b: Intervals) -> Intervals:
    if not a or not b:
        return a
    return iv_intersect(a, iv_complement(b))


COND_TOK_RE = re.compile(
    r"""
    \s*(?:
        (?P<op>&&|\|\||<=|>=|==|!=|[()!<>])
        | (?P<char>'(?:\\.|[^'\\])')
        | (?P<hex>0[xX][0-9a-fA-F]+)
        | (?P<int>-?\d+)
        | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
        | (?P<comma>,)
    )
    """,
    re.VERBOSE,
)


class CondParser:
    """Recursive-descent parser turning C `lookahead` boolean expressions into exact `[0, 0x10FFFF]` intervals."""

    def __init__(self, expr: str, char_sets: dict[str, Intervals]):
        self.tokens: list[tuple[str, str]] = []
        pos = 0
        n = len(expr)
        while pos < n:
            m = COND_TOK_RE.match(expr, pos)
            if not m:
                if expr[pos].isspace():
                    pos += 1
                    continue
                raise ValueError(f"Unexpected token in lex condition at {pos}: {expr[pos:pos+40]!r}")
            kind = m.lastgroup or ""
            self.tokens.append((kind, m.group(kind)))
            pos = m.end()
        self.pos = 0
        self.char_sets = char_sets

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def eat(self, expected: str | None = None) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        if expected is not None and tok[1] != expected:
            raise ValueError(f"Expected {expected!r}, got {tok!r}")
        self.pos += 1
        return tok

    def parse(self) -> Intervals:
        res = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"Trailing tokens in lex condition: {self.tokens[self.pos:]}")
        return res

    def parse_or(self) -> Intervals:
        left = self.parse_and()
        while self.peek() == ("op", "||"):
            self.eat("||")
            left = iv_union(left, self.parse_and())
        return left

    def parse_and(self) -> Intervals:
        left = self.parse_unary()
        while self.peek() == ("op", "&&"):
            self.eat("&&")
            left = iv_intersect(left, self.parse_unary())
        return left

    def parse_unary(self) -> Intervals:
        if self.peek() == ("op", "!"):
            self.eat("!")
            return iv_complement(self.parse_unary())
        return self.parse_atom()

    def parse_val(self) -> tuple[str, int | str]:
        tok = self.eat()
        if tok[0] in ("char", "hex", "int"):
            return ("const", parse_c_char_or_int(tok[1]))
        if tok[0] == "ident":
            return ("ident", tok[1])
        raise ValueError(f"Unexpected value token in lex condition: {tok!r}")

    def parse_atom(self) -> Intervals:
        pk = self.peek()
        if pk == ("op", "("):
            self.eat("(")
            res = self.parse_or()
            self.eat(")")
            return res
        if pk and pk[0] == "ident" and pk[1] == "set_contains":
            self.eat("set_contains")
            self.eat("(")
            set_name = self.eat()[1]
            self.eat(",")
            _len_tok = self.eat()
            self.eat(",")
            _lh_tok = self.eat()
            self.eat(")")
            if set_name not in self.char_sets:
                raise ValueError(f"Unknown TSCharacterRange table referenced by set_contains: {set_name}")
            return self.char_sets[set_name]
        if pk and pk[0] == "ident" and pk[1] == "eof":
            self.eat("eof")
            # `eof` is handled before character transitions; treat as empty char set if combined.
            return []

        lhs_kind, lhs_val = self.parse_val()
        op_tok = self.eat()
        if op_tok[0] != "op" or op_tok[1] not in ("==", "!=", "<=", "<", ">=", ">"):
            raise ValueError(f"Expected comparison operator, got {op_tok!r}")
        op = op_tok[1]
        rhs_kind, rhs_val = self.parse_val()

        if lhs_kind == "ident" and lhs_val == "lookahead" and rhs_kind == "const":
            c = int(rhs_val)
            return self._cmp_intervals(op, c)
        if rhs_kind == "ident" and rhs_val == "lookahead" and lhs_kind == "const":
            c = int(lhs_val)
            flipped = {"==": "==", "!=": "!=", "<": ">", "<=": ">=", ">": "<", ">=": "<="}[op]
            return self._cmp_intervals(flipped, c)
        raise ValueError(f"Unsupported lex comparison: {lhs_val} {op} {rhs_val}")

    @staticmethod
    def _cmp_intervals(op: str, c: int) -> Intervals:
        if op == "==":
            return iv_normalize([(c, c)])
        if op == "!=":
            return iv_complement([(c, c)])
        if op == "<":
            return iv_normalize([(0, c - 1)])
        if op == "<=":
            return iv_normalize([(0, c)])
        if op == ">":
            return iv_normalize([(c + 1, MAX_UNICODE)])
        if op == ">=":
            return iv_normalize([(c, MAX_UNICODE)])
        raise ValueError(f"Unknown op {op}")


# ---------------------------------------------------------------------------
# DFA Representation & Extraction
# ---------------------------------------------------------------------------


@dataclass
class DfaData:
    state_count: int
    # Each state: (accept_sym, eof_action, non_ascii_default, range_start, range_len, ascii_start, ascii_len)
    states: list[tuple[int, int, int, int, int, int, int]]
    # Each run: (lo, hi, action)
    ascii_runs: list[tuple[int, int, int]]
    # Each range: (lo, hi, action)
    ranges: list[tuple[int, int, int]]


def parse_character_range_tables(text: str) -> dict[str, Intervals]:
    """Parses `static const TSCharacterRange <name>[] = { {lo, hi}, ... };` tables."""
    tables: dict[str, Intervals] = {}
    for m in re.finditer(r"static\s+(?:const\s+)?TSCharacterRange\s+(\w+)\s*\[\s*\]\s*=\s*\{", text):
        name = m.group(1)
        brace = text.find("{", m.end() - 1)
        end = find_balanced_braces(text, brace)
        body = text[brace + 1 : end]
        ivs: Intervals = []
        for pm in re.finditer(r"\{\s*([^,}]+)\s*,\s*([^,}]+)\s*\}", body):
            lo = parse_c_char_or_int(pm.group(1))
            hi = parse_c_char_or_int(pm.group(2))
            ivs.append((lo, hi))
        tables[name] = iv_normalize(ivs)
    return tables


def parse_dfa_function(
    text: str,
    fn_name: str,
    sym_map: dict[str, int],
    char_sets: dict[str, Intervals],
) -> DfaData:
    """Extracts a complete `LexDfa` from `static bool <fn_name>(TSLexer *lexer, TSStateId state)`."""
    blk = extract_block(text, rf"static\s+bool\s+{re.escape(fn_name)}\s*\([^)]*\)\s*\{{")
    if blk is None:
        return DfaData(0, [], [], [])
    fn_body = strip_c_comments(blk[0])

    # Split by `case N:` labels
    case_matches = list(re.finditer(r"\bcase\s+(\d+)\s*:", fn_body))
    if not case_matches:
        return DfaData(0, [], [], [])

    parsed_cases: dict[int, tuple[int, int, list[int], list[tuple[int, int, int]]]] = {}
    max_state = -1

    for idx, cm in enumerate(case_matches):
        st_id = int(cm.group(1))
        if st_id > max_state:
            max_state = st_id
        start = cm.end()
        end = case_matches[idx + 1].start() if idx + 1 < len(case_matches) else len(fn_body)
        chunk = fn_body[start:end]
        # Stop at END_STATE()
        es = chunk.find("END_STATE()")
        if es >= 0:
            chunk = chunk[:es]

        accept_sym = LEX_NO_ACCEPT
        eof_action = LEX_NO_TRANS
        ascii_tbl = [LEX_NO_TRANS] * 128
        non_ascii_assigned: list[tuple[int, int, int]] = []
        non_ascii_cov: Intervals = []

        def apply_rule(ivs: Intervals, target: int, is_skip: bool) -> None:
            nonlocal non_ascii_cov
            act = target | (LEX_SKIP_FLAG if is_skip else 0)
            for lo, hi in ivs:
                if lo < 128:
                    a_hi = min(hi, 127)
                    for b in range(lo, a_hi + 1):
                        if ascii_tbl[b] == LEX_NO_TRANS:
                            ascii_tbl[b] = act
                if hi >= 128:
                    na_lo = max(lo, 128)
                    rem = iv_subtract([(na_lo, hi)], non_ascii_cov)
                    if rem:
                        for r_lo, r_hi in rem:
                            non_ascii_assigned.append((r_lo, r_hi, act))
                        non_ascii_cov = iv_union(non_ascii_cov, rem)

        # Walk statements in `chunk` in source order
        p = 0
        cn = len(chunk)
        while p < cn:
            while p < cn and chunk[p] in " \t\r\n;{}":
                p += 1
            if p >= cn:
                break
            if chunk.startswith("ACCEPT_TOKEN", p):
                m = re.match(r"ACCEPT_TOKEN\s*\(\s*([^)]+)\s*\)", chunk[p:])
                if not m:
                    raise ValueError(f"Malformed ACCEPT_TOKEN in {fn_name} case {st_id}: {chunk[p:p+40]!r}")
                sym_expr = m.group(1).strip()
                if sym_expr in sym_map:
                    accept_sym = sym_map[sym_expr]
                else:
                    accept_sym = int(sym_expr, 0)
                p += m.end()
            elif chunk.startswith("ADVANCE_MAP", p):
                lp = chunk.find("(", p)
                if lp < 0:
                    raise ValueError(f"Malformed ADVANCE_MAP in {fn_name} case {st_id}")
                depth = 0
                j = lp
                while j < cn:
                    ch = chunk[j]
                    if ch == "'":
                        j += 1
                        while j < cn:
                            if chunk[j] == "\\":
                                j += 2
                            elif chunk[j] == "'":
                                j += 1
                                break
                            else:
                                j += 1
                        continue
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if depth != 0:
                    raise ValueError(f"Malformed ADVANCE_MAP in {fn_name} case {st_id}")
                rp = j
                inner = chunk[lp + 1 : rp]
                items = [t.strip() for t in re.findall(r"'(?:\\.|[^'\\])'|0[xX][0-9a-fA-F]+|\d+", inner)]
                if len(items) % 2 != 0:
                    raise ValueError(f"Odd item count in ADVANCE_MAP in {fn_name} case {st_id}: {len(items)}")
                for k in range(0, len(items), 2):
                    cp = parse_c_char_or_int(items[k])
                    tgt = int(items[k + 1], 0)
                    apply_rule([(cp, cp)], tgt, False)
                p = rp + 1
            elif chunk.startswith("if", p) and (p + 2 < cn and not (chunk[p + 2].isalnum() or chunk[p + 2] == "_")):
                lp = chunk.find("(", p + 2)
                if lp < 0:
                    raise ValueError(f"Malformed if in {fn_name} case {st_id}")
                depth = 0
                j = lp
                while j < cn:
                    ch = chunk[j]
                    if ch == "'":
                        j += 1
                        while j < cn:
                            if chunk[j] == "\\":
                                j += 2
                            elif chunk[j] == "'":
                                j += 1
                                break
                            else:
                                j += 1
                        continue
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                cond_str = chunk[lp + 1 : j].strip()
                p = j + 1
                m_act = re.match(r"\s*(ADVANCE|SKIP)\s*\(\s*(\d+)\s*\)\s*;?", chunk[p:])
                if not m_act:
                    # Skip unrecognized helper statements (e.g. `if (eof) return ...`)
                    semi = chunk.find(";", p)
                    p = cn if semi < 0 else semi + 1
                    continue
                is_skip = m_act.group(1) == "SKIP"
                target = int(m_act.group(2), 10)
                p += m_act.end()
                if cond_str == "eof":
                    if eof_action == LEX_NO_TRANS:
                        eof_action = target | (LEX_SKIP_FLAG if is_skip else 0)
                else:
                    # Handle combined `eof || ...` if any grammar ever emits it
                    if re.search(r"\beof\b", cond_str):
                        if eof_action == LEX_NO_TRANS:
                            eof_action = target | (LEX_SKIP_FLAG if is_skip else 0)
                        cond_clean = re.sub(r"\beof\s*\|\|\s*", "", cond_str)
                        cond_clean = re.sub(r"\s*\|\|\s*eof\b", "", cond_clean).strip()
                        if cond_clean and cond_clean != "eof":
                            ivs = CondParser(cond_clean, char_sets).parse()
                            apply_rule(ivs, target, is_skip)
                    else:
                        ivs = CondParser(cond_str, char_sets).parse()
                        apply_rule(ivs, target, is_skip)
            elif chunk.startswith("ADVANCE(", p) or chunk.startswith("SKIP(", p):
                m_act = re.match(r"(ADVANCE|SKIP)\s*\(\s*(\d+)\s*\)", chunk[p:])
                if m_act:
                    is_skip = m_act.group(1) == "SKIP"
                    target = int(m_act.group(2), 10)
                    apply_rule([(0, MAX_UNICODE)], target, is_skip)
                    p += m_act.end()
                else:
                    p += 1
            else:
                # Advance past unknown token/line
                nl = chunk.find("\n", p)
                p = cn if nl < 0 else nl + 1

        parsed_cases[st_id] = (accept_sym, eof_action, ascii_tbl, non_ascii_assigned)

    state_count = max_state + 1
    states: list[tuple[int, int, int, int, int, int, int]] = []
    ascii_runs: list[tuple[int, int, int]] = []
    ranges: list[tuple[int, int, int]] = []
    ascii_dedup: dict[tuple[tuple[int, int, int], ...], tuple[int, int]] = {}
    range_dedup: dict[tuple[tuple[int, int, int], ...], tuple[int, int]] = {}

    for st_id in range(state_count):
        if st_id not in parsed_cases:
            states.append((LEX_NO_ACCEPT, LEX_NO_TRANS, LEX_NO_TRANS, 0, 0, 0, 0))
            continue
        accept_sym, eof_action, ascii_tbl, non_ascii_raw = parsed_cases[st_id]

        # Build sorted non-overlapping ASCII runs for this state
        st_runs: list[tuple[int, int, int]] = []
        b = 0
        while b < 128:
            act = ascii_tbl[b]
            if act == LEX_NO_TRANS:
                b += 1
                continue
            lo = b
            while b + 1 < 128 and ascii_tbl[b + 1] == act:
                b += 1
            st_runs.append((lo, b, act))
            b += 1

        run_key = tuple(st_runs)
        if run_key in ascii_dedup:
            a_start, a_len = ascii_dedup[run_key]
        else:
            a_start = len(ascii_runs)
            a_len = len(st_runs)
            ascii_runs.extend(st_runs)
            ascii_dedup[run_key] = (a_start, a_len)

        # Build sorted non-overlapping non-ASCII ranges for this state
        non_ascii_raw.sort(key=lambda r: r[0])
        merged_na: list[tuple[int, int, int]] = []
        for lo, hi, act in non_ascii_raw:
            if act == LEX_NO_TRANS:
                continue
            if merged_na and merged_na[-1][2] == act and merged_na[-1][1] + 1 == lo:
                merged_na[-1] = (merged_na[-1][0], hi, act)
            else:
                merged_na.append((lo, hi, act))

        if not merged_na:
            na_default = LEX_NO_TRANS
            r_start, r_len = 0, 0
        elif len(merged_na) == 1 and merged_na[0][0] == 128 and merged_na[0][1] == MAX_UNICODE:
            na_default = merged_na[0][2]
            r_start, r_len = 0, 0
        else:
            na_default = LEX_USE_RANGES
            rng_key = tuple(merged_na)
            if rng_key in range_dedup:
                r_start, r_len = range_dedup[rng_key]
            else:
                r_start = len(ranges)
                r_len = len(merged_na)
                ranges.extend(merged_na)
                range_dedup[rng_key] = (r_start, r_len)

        states.append((accept_sym, eof_action, na_default, r_start, r_len, a_start, a_len))

    return DfaData(state_count=state_count, states=states, ascii_runs=ascii_runs, ranges=ranges)


# ---------------------------------------------------------------------------
# Full `parser.c` -> `.bstb` v2 Serializer
# ---------------------------------------------------------------------------


def parse_enum_values(text: str, enum_name: str, initial: dict[str, int] | None = None) -> dict[str, int]:
    mapping = dict(initial or {})
    blk = extract_block(text, rf"enum\s+{re.escape(enum_name)}\s*\{{")
    if blk is None:
        return mapping
    body = strip_c_comments(blk[0])
    cur = 0
    for item in body.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            k, v = item.split("=", 1)
            k = k.strip()
            v = v.strip()
            cur = mapping[v] if v in mapping else int(v, 0)
            mapping[k] = cur
        else:
            mapping[item] = cur
        cur += 1
    return mapping


def parse_defines(text: str) -> dict[str, int]:
    defs: dict[str, int] = {}
    for m in re.finditer(r"^#define\s+([A-Z0-9_]+)\s+(\d+)\b", text, re.MULTILINE):
        defs[m.group(1)] = int(m.group(2), 10)
    return defs


def resolve_int_or_sym(tok: str, sym_map: dict[str, int]) -> int:
    tok = tok.strip()
    if tok in sym_map:
        return sym_map[tok]
    m_small = re.match(r"SMALL_STATE\s*\(\s*(\d+)\s*\)", tok)
    if m_small:
        return int(m_small.group(1), 10) - sym_map["LARGE_STATE_COUNT"]
    return int(tok, 0)


def parse_string_array(text: str, var_name: str, count: int, sym_map: dict[str, int]) -> list[bytes]:
    out = [b""] * count
    blk = extract_block(text, rf"static\s+const\s+char\s*\*\s*const\s+{re.escape(var_name)}\s*\[[^\]]*\]\s*=\s*\{{")
    if blk is None:
        return out
    body = blk[0]
    for m in re.finditer(r"\[\s*([^\]]+)\s*\]\s*=\s*(NULL|(?:(?:\"(?:\\.|[^\"\\])*\")\s*)+)", body):
        idx = resolve_int_or_sym(m.group(1), sym_map)
        val_raw = m.group(2).strip()
        if val_raw == "NULL":
            val = b""
        else:
            parts = re.findall(r'"((?:\\.|[^"\\])*)"', val_raw)
            val = b"".join(unescape_c_string(p) for p in parts)
        if 0 <= idx < count:
            out[idx] = val
    return out


def parse_symbol_metadata(text: str, total_syms: int, sym_map: dict[str, int]) -> list[int]:
    out = [0] * total_syms
    blk = extract_block(text, r"static\s+const\s+TSSymbolMetadata\s+ts_symbol_metadata\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        return out
    body = strip_c_comments(blk[0])
    meta_re = re.compile(r"\[\s*([^\]]+)\s*\]\s*=\s*\{")
    i = 0
    n = len(body)
    while i < n:
        m = meta_re.search(body, i)
        if not m:
            break
        idx = resolve_int_or_sym(m.group(1), sym_map)
        open_b = m.end() - 1
        close_b = find_balanced_braces(body, open_b)
        entry = body[open_b + 1 : close_b]
        flags = 0
        if re.search(r"\.visible\s*=\s*true\b", entry):
            flags |= META_VISIBLE
        if re.search(r"\.named\s*=\s*true\b", entry):
            flags |= META_NAMED
        if re.search(r"\.supertype\s*=\s*true\b", entry):
            flags |= META_SUPERTYPE
        if 0 <= idx < total_syms:
            out[idx] = flags
        i = close_b + 1
    return out


def parse_field_map_slices(text: str, prod_count: int) -> list[tuple[int, int]]:
    out = [(0, 0)] * prod_count
    blk = extract_block(text, r"static\s+const\s+(?:TSFieldMapSlice|TSMapSlice)\s+ts_field_map_slices\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        return out
    body = strip_c_comments(blk[0])
    for m in re.finditer(r"\[\s*(\d+)\s*\]\s*=\s*\{\s*\.index\s*=\s*(\d+)\s*,\s*\.length\s*=\s*(\d+)\s*\}", body):
        idx = int(m.group(1), 10)
        if 0 <= idx < prod_count:
            out[idx] = (int(m.group(2), 10), int(m.group(3), 10))
    return out


def parse_field_map_entries(text: str, field_map: dict[str, int]) -> list[tuple[int, int, int]]:
    blk = extract_block(text, r"static\s+const\s+TSFieldMapEntry\s+ts_field_map_entries\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        return []
    body = strip_c_comments(blk[0])
    entries: dict[int, tuple[int, int, int]] = {}
    cur = 0
    pos = 0
    n = len(body)
    token_re = re.compile(r"\[\s*(\d+)\s*\]\s*=|\{\s*([^}]+)\s*\}")
    for m in token_re.finditer(body):
        if m.group(1) is not None:
            cur = int(m.group(1), 10)
            continue
        inner = m.group(2).strip()
        parts = [p.strip() for p in inner.split(",") if p.strip()]
        if not parts or parts == ["0"]:
            entries[cur] = (0, 0, 0)
            cur += 1
            continue
        fid = 0
        cidx = 0
        inh = 0
        pos_idx = 0
        for p in parts:
            if "=" in p:
                k, v = [x.strip() for x in p.split("=", 1)]
                if k == ".field_id":
                    fid = field_map[v] if v in field_map else int(v, 0)
                elif k == ".child_index":
                    cidx = int(v, 0)
                elif k == ".inherited":
                    inh = 1 if v == "true" else 0
            else:
                if pos_idx == 0:
                    fid = field_map[p] if p in field_map else int(p, 0)
                elif pos_idx == 1:
                    cidx = int(p, 0)
                elif pos_idx == 2:
                    inh = 1 if p == "true" else 0
                pos_idx += 1
        entries[cur] = (fid, cidx, inh)
        cur += 1
    if not entries:
        return []
    max_idx = max(entries.keys())
    return [entries.get(i, (0, 0, 0)) for i in range(max_idx + 1)]


def parse_alias_sequences(text: str, prod_count: int, max_alias_len: int, sym_map: dict[str, int]) -> list[int]:
    total = prod_count * max_alias_len
    out = [0] * total
    if total == 0:
        return out
    blk = extract_block(text, r"static\s+const\s+TSSymbol\s+ts_alias_sequences\s*\[[^\]]*\]\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        return out
    body = strip_c_comments(blk[0])
    alias_re = re.compile(r"\[\s*(\d+)\s*\]\s*=\s*\{")
    i = 0
    n = len(body)
    while i < n:
        m = alias_re.search(body, i)
        if not m:
            break
        pid = int(m.group(1), 10)
        open_b = m.end() - 1
        close_b = find_balanced_braces(body, open_b)
        row = body[open_b + 1 : close_b]
        for sm in re.finditer(r"\[\s*(\d+)\s*\]\s*=\s*([A-Za-z0-9_]+)", row):
            col = int(sm.group(1), 10)
            sym = resolve_int_or_sym(sm.group(2), sym_map)
            if 0 <= pid < prod_count and 0 <= col < max_alias_len:
                out[pid * max_alias_len + col] = sym
        i = close_b + 1
    return out


def parse_primary_state_ids(text: str, state_count: int) -> list[int] | None:
    blk = extract_block(text, r"static\s+const\s+TSStateId\s+ts_primary_state_ids\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        return None
    body = strip_c_comments(blk[0])
    out = [0] * state_count
    for m in re.finditer(
        r"\[\s*(?:STATE\s*\(\s*(\d+)\s*\)|(\d+))\s*\]\s*=\s*(?:STATE\s*\(\s*(\d+)\s*\)|(\d+))",
        body,
    ):
        idx = int(m.group(1) or m.group(2), 10)
        val = int(m.group(3) or m.group(4), 10)
        if 0 <= idx < state_count:
            out[idx] = val
    return out


def parse_lex_modes(text: str, state_count: int) -> list[tuple[int, int, int]]:
    out = [(0, 0, 0)] * state_count
    blk = extract_block(text, r"static\s+const\s+(?:TSLexMode|TSLexerMode)\s+ts_lex_modes\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        raise ValueError("Missing ts_lex_modes in parser.c")
    body = strip_c_comments(blk[0])
    lex_mode_re = re.compile(r"\[\s*(?:STATE\s*\(\s*(\d+)\s*\)|(\d+))\s*\]\s*=\s*\{")
    i = 0
    n = len(body)
    while i < n:
        m = lex_mode_re.search(body, i)
        if not m:
            break
        idx = int(m.group(1) or m.group(2), 10)
        open_b = m.end() - 1
        close_b = find_balanced_braces(body, open_b)
        entry = body[open_b + 1 : close_b]
        lm = 0
        em = 0
        rws = 0
        m_lm = re.search(r"\.lex_state\s*=\s*([^,}]+)", entry)
        if m_lm:
            raw = m_lm.group(1).strip()
            if "-1" in raw:
                lm = LEX_NO_ACCEPT
            else:
                lm = int(raw, 0) & 0xFFFF
        elif "-1" in entry or "END_OF_NON_TERMINAL_EXTRA" in entry:
            lm = LEX_NO_ACCEPT
        m_em = re.search(r"\.external_lex_state\s*=\s*(\d+)", entry)
        if m_em:
            em = int(m_em.group(1), 10)
        m_rws = re.search(r"\.reserved_word_set_id\s*=\s*(\d+)", entry)
        if m_rws:
            rws = int(m_rws.group(1), 10)
        if 0 <= idx < state_count:
            out[idx] = (lm, em, rws)
        i = close_b + 1
    return out


def parse_parse_actions(
    text: str,
    sym_map: dict[str, int],
) -> tuple[dict[int, int], list[tuple[int, int, int]], list[tuple[int, int, int, int, int]]]:
    """Parses `ts_parse_actions[]` into `(c_idx_to_eid, action_entries, actions)`."""
    blk = extract_block(text, r"static\s+const\s+TSParseActionEntry\s+ts_parse_actions\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        raise ValueError("Missing ts_parse_actions in parser.c")
    body = strip_c_comments(blk[0])

    entry_re = re.compile(
        r"\[\s*(\d+)\s*\]\s*=\s*\{\s*\.entry\s*=\s*\{\s*\.count\s*=\s*(\d+)\s*,\s*\.reusable\s*=\s*(true|false)\s*\}\s*\}"
    )
    matches = list(entry_re.finditer(body))
    c_idx_to_eid: dict[int, int] = {}
    action_entries: list[tuple[int, int, int]] = []
    actions: list[tuple[int, int, int, int, int]] = []

    act_re = re.compile(r"(SHIFT_REPEAT|SHIFT_EXTRA|SHIFT|REDUCE|ACCEPT_INPUT|RECOVER)\s*\(([^)]*)\)")

    for i, m in enumerate(matches):
        c_idx = int(m.group(1), 10)
        count = int(m.group(2), 10)
        reusable = 1 if m.group(3) == "true" else 0
        seg_start = m.end()
        seg_end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        seg = body[seg_start:seg_end]

        eid = len(action_entries)
        c_idx_to_eid[c_idx] = eid
        act_start = len(actions)

        found_actions = list(act_re.finditer(seg))
        if len(found_actions) != count:
            raise ValueError(
                f"ts_parse_actions[{c_idx}] declared count={count} but parsed {len(found_actions)} actions in {seg[:120]!r}"
            )
        for am in found_actions:
            kind_name = am.group(1)
            args_str = am.group(2).strip()
            if kind_name == "SHIFT":
                st = int(args_str, 0)
                actions.append((WIRE_SHIFT, 0, st, 0, 0))
            elif kind_name == "SHIFT_REPEAT":
                st = int(args_str, 0)
                actions.append((WIRE_SHIFT, WIRE_SHIFT_REPEAT, st, 0, 0))
            elif kind_name == "SHIFT_EXTRA":
                actions.append((WIRE_SHIFT, WIRE_SHIFT_EXTRA, 0, 0, 0))
            elif kind_name == "ACCEPT_INPUT":
                actions.append((WIRE_ACCEPT, 0, 0, 0, 0))
            elif kind_name == "RECOVER":
                actions.append((WIRE_RECOVER, 0, 0, 0, 0))
            elif kind_name == "REDUCE":
                parts = [p.strip() for p in args_str.split(",") if p.strip()]
                sym = resolve_int_or_sym(parts[0], sym_map)
                cc = int(parts[1], 0)
                dp = 0
                pid = 0
                # Handle both positional 4-arg REDUCE(sym, cc, dyn_prec, prod_id) and named/short forms
                pos_extra = []
                for p in parts[2:]:
                    if "=" in p:
                        k, v = [x.strip() for x in p.split("=", 1)]
                        if "prec" in k:
                            dp = int(v, 0)
                        elif "prod" in k:
                            pid = int(v, 0)
                    else:
                        pos_extra.append(int(p, 0))
                if len(pos_extra) >= 1:
                    dp = pos_extra[0]
                if len(pos_extra) >= 2:
                    pid = pos_extra[1]
                actions.append((WIRE_REDUCE, cc & 0xFF, sym & 0xFFFF, pid & 0xFFFF, dp & 0xFFFF))

        action_entries.append((act_start, count, reusable))

    return c_idx_to_eid, action_entries, actions


def parse_large_table(
    text: str,
    large_state_count: int,
    symbol_count: int,
    sym_map: dict[str, int],
    c_idx_to_eid: dict[int, int],
) -> list[int]:
    cells = [0] * (large_state_count * symbol_count)
    blk = extract_block(text, r"static\s+const\s+uint16_t\s+ts_parse_table\s*\[[^\]]*\]\s*\[[^\]]*\]\s*=\s*\{")
    if blk is None:
        return cells
    body = strip_c_comments(blk[0])

    # Iterate `[state] = { ... }` or `[STATE(state)] = { ... }` rows efficiently
    row_re = re.compile(r"\[\s*(?:STATE\s*\(\s*(\d+)\s*\)|(\d+))\s*\]\s*=\s*\{")
    entry_re = re.compile(r"\[\s*([A-Za-z0-9_]+)\s*\]\s*=\s*(ACTIONS|STATE)\s*\(\s*(\d+)\s*\)")

    i = 0
    n = len(body)
    while i < n:
        m = row_re.search(body, i)
        if not m:
            break
        st = int(m.group(1) or m.group(2), 10)
        open_b = m.end() - 1
        close_b = find_balanced_braces(body, open_b)
        row_off = st * symbol_count
        for em in entry_re.finditer(body, open_b + 1, close_b):
            sym = resolve_int_or_sym(em.group(1), sym_map)
            kind = em.group(2)
            raw_v = int(em.group(3), 10)
            val = c_idx_to_eid[raw_v] if kind == "ACTIONS" else raw_v
            cells[row_off + sym] = val
        i = close_b + 1
    return cells


def rle_encode_zeros(cells: list[int]) -> list[int]:
    out: list[int] = []
    i = 0
    n = len(cells)
    while i < n:
        v = cells[i]
        if v == 0:
            run = 0
            while i < n and cells[i] == 0 and run < 65535:
                run += 1
                i += 1
            out.append(0)
            out.append(run)
        else:
            out.append(v)
            i += 1
    return out


def parse_small_table(
    text: str,
    small_state_count: int,
    large_state_count: int,
    sym_map: dict[str, int],
    c_idx_to_eid: dict[int, int],
) -> tuple[list[int], list[int]]:
    if small_state_count == 0:
        return [], []
    # Map
    smap = [0] * small_state_count
    mblk = extract_block(text, r"static\s+const\s+uint32_t\s+ts_small_parse_table_map\s*\[[^\]]*\]\s*=\s*\{")
    if mblk is not None:
        mbody = strip_c_comments(mblk[0])
        for m in re.finditer(r"\[\s*(?:SMALL_STATE\s*\(\s*(\d+)\s*\)|(\d+))\s*\]\s*=\s*(\d+)", mbody):
            idx = int(m.group(1), 10) - large_state_count if m.group(1) else int(m.group(2), 10)
            if 0 <= idx < small_state_count:
                smap[idx] = int(m.group(3), 10)

    # Table
    tblk = extract_block(text, r"static\s+const\s+uint16_t\s+ts_small_parse_table\s*\[[^\]]*\]\s*=\s*\{")
    if tblk is None:
        return smap, []
    tbody = strip_c_comments(tblk[0])
    out: list[int] = []
    tok_re = re.compile(
        r"\[\s*(\d+)\s*\]\s*=|(ACTIONS|STATE)\s*\(\s*(\d+)\s*\)|([A-Za-z_][A-Za-z0-9_]*)|(\d+)"
    )
    cur = 0
    for m in tok_re.finditer(tbody):
        if m.group(1) is not None:
            cur = int(m.group(1), 10)
            if len(out) < cur:
                out.extend([0] * (cur - len(out)))
            continue
        if m.group(2) is not None:
            kind = m.group(2)
            raw_v = int(m.group(3), 10)
            val = c_idx_to_eid[raw_v] if kind == "ACTIONS" else raw_v
        elif m.group(4) is not None:
            val = resolve_int_or_sym(m.group(4), sym_map)
        else:
            val = int(m.group(5), 10)
        if cur < len(out):
            out[cur] = val
        else:
            out.append(val)
        cur += 1
    return smap, out


def parse_external_scanner(
    text: str,
    ext_token_count: int,
    sym_map: dict[str, int],
) -> tuple[int, list[int], list[int]]:
    if ext_token_count == 0:
        return 0, [], []

    ext_tok_enum = parse_enum_values(text, "ts_external_scanner_symbol_identifiers")
    if not ext_tok_enum:
        ext_tok_enum = parse_enum_values(text, "ts_external_token_identifiers")
    ext_sym_map = [0] * ext_token_count
    sblk = extract_block(text, r"static\s+const\s+TSSymbol\s+ts_external_scanner_symbol_map\s*\[[^\]]*\]\s*=\s*\{")
    if sblk is not None:
        sbody = strip_c_comments(sblk[0])
        for m in re.finditer(r"\[\s*([^\]]+)\s*\]\s*=\s*([A-Za-z0-9_]+)", sbody):
            k = m.group(1).strip()
            idx = ext_tok_enum[k] if k in ext_tok_enum else int(k, 0)
            ext_sym_map[idx] = resolve_int_or_sym(m.group(2), sym_map)

    m_dim = re.search(
        r"static\s+const\s+bool\s+ts_external_scanner_states\s*\[\s*(\d+)\s*\]\s*\[[^\]]*\]\s*=\s*\{",
        text,
    )
    if not m_dim:
        raise ValueError("EXTERNAL_TOKEN_COUNT > 0 but missing ts_external_scanner_states")
    ext_state_count = int(m_dim.group(1), 10)
    open_b = text.find("{", m_dim.end() - 1)
    close_b = find_balanced_braces(text, open_b)
    ebody = strip_c_comments(text[open_b + 1 : close_b])
    ext_states = [0] * (ext_state_count * ext_token_count)
    ext_row_re = re.compile(r"\[\s*(\d+)\s*\]\s*=\s*\{")
    i = 0
    n = len(ebody)
    while i < n:
        rm = ext_row_re.search(ebody, i)
        if not rm:
            break
        est = int(rm.group(1), 10)
        ob = rm.end() - 1
        cb = find_balanced_braces(ebody, ob)
        row = ebody[ob + 1 : cb]
        for fm in re.finditer(r"\[\s*([^\]]+)\s*\]\s*=\s*(true|false)", row):
            k = fm.group(1).strip()
            tidx = ext_tok_enum[k] if k in ext_tok_enum else int(k, 0)
            ext_states[est * ext_token_count + tidx] = 1 if fm.group(2) == "true" else 0
        i = cb + 1
    return ext_state_count, ext_sym_map, ext_states


def parse_reserved_words(text: str, max_rw_size: int, sym_map: dict[str, int]) -> tuple[int, list[int]]:
    if max_rw_size == 0:
        return 0, []
    m_dim = re.search(
        r"static\s+const\s+TSSymbol\s+ts_reserved_words\s*\[\s*(\d+)\s*\]\s*\[[^\]]*\]\s*=\s*\{",
        text,
    )
    if not m_dim:
        return 0, []
    rw_set_count = int(m_dim.group(1), 10)
    open_b = text.find("{", m_dim.end() - 1)
    close_b = find_balanced_braces(text, open_b)
    rbody = strip_c_comments(text[open_b + 1 : close_b])
    out = [0] * (rw_set_count * max_rw_size)
    rw_row_re = re.compile(r"\[\s*(\d+)\s*\]\s*=\s*\{")
    i = 0
    n = len(rbody)
    while i < n:
        rm = rw_row_re.search(rbody, i)
        if not rm:
            break
        sid = int(rm.group(1), 10)
        ob = rm.end() - 1
        cb = find_balanced_braces(rbody, ob)
        row = rbody[ob + 1 : cb]
        col = 0
        for item in row.split(","):
            item = item.strip()
            if not item:
                continue
            if "=" in item:
                km = re.match(r"\[\s*(\d+)\s*\]\s*=\s*([A-Za-z0-9_]+)", item)
                if km:
                    col = int(km.group(1), 10)
                    out[sid * max_rw_size + col] = resolve_int_or_sym(km.group(2), sym_map)
                    col += 1
            else:
                if col < max_rw_size:
                    out[sid * max_rw_size + col] = resolve_int_or_sym(item, sym_map)
                col += 1
        i = cb + 1
    return rw_set_count, out


@dataclass
class ExtractedBstb:
    name: str
    abi_version: int
    symbol_count: int
    alias_count: int
    token_count: int
    external_token_count: int
    external_lex_state_count: int
    state_count: int
    large_state_count: int
    lex_state_count: int
    kw_lex_state_count: int
    raw_bytes: bytes


def extract_bstb_from_parser_c(
    parser_c_path: Path,
    lang_name: str | None = None,
    allow_extended_ceilings: bool = False,
) -> ExtractedBstb:
    text = parser_c_path.read_text(encoding="utf-8")
    defs = parse_defines(text)

    abi_version = defs["LANGUAGE_VERSION"]
    if abi_version not in (14, 15):
        raise ValueError(
            f"Unsupported tree-sitter LANGUAGE_VERSION={abi_version} in {parser_c_path} (expected 14 or 15; pass --regenerate)"
        )

    state_count = defs["STATE_COUNT"]
    large_state_count = defs["LARGE_STATE_COUNT"]
    symbol_count = defs["SYMBOL_COUNT"]
    alias_count = defs.get("ALIAS_COUNT", 0)
    token_count = defs["TOKEN_COUNT"]
    external_token_count = defs.get("EXTERNAL_TOKEN_COUNT", 0)
    field_count = defs.get("FIELD_COUNT", 0)
    max_alias_seq_len = defs.get("MAX_ALIAS_SEQUENCE_LENGTH", 0)
    production_id_count = defs.get("PRODUCTION_ID_COUNT", 0)
    max_rw_size = defs.get("MAX_RESERVED_WORD_SET_SIZE", 0)

    # Resolve language name from TSLanguage struct if not explicitly provided
    tsl_blk = extract_block(text, r"static\s+const\s+TSLanguage\s+language\s*=\s*\{")
    tsl_body = tsl_blk[0] if tsl_blk else ""
    if not lang_name:
        m_name = re.search(r'\.name\s*=\s*"([^"]+)"', tsl_body)
        if m_name:
            lang_name = m_name.group(1)
        else:
            m_fn = re.search(r"const\s+TSLanguage\s*\*\s*tree_sitter_([A-Za-z0-9_]+)\s*\(", text)
            lang_name = m_fn.group(1) if m_fn else parser_c_path.parent.parent.name

    sym_map = parse_enum_values(
        text,
        "ts_symbol_identifiers",
        {
            "ts_builtin_sym_end": SYM_EOF,
            "ts_builtin_sym_error": SYM_ERROR,
            "ts_builtin_sym_error_repeat": SYM_ERROR_REPEAT,
            "LARGE_STATE_COUNT": large_state_count,
        },
    )
    field_map = parse_enum_values(text, "ts_field_identifiers")

    total_syms = symbol_count + alias_count
    sym_names = parse_string_array(text, "ts_symbol_names", total_syms, sym_map)
    field_names = parse_string_array(text, "ts_field_names", field_count + 1, field_map)
    symbol_meta = parse_symbol_metadata(text, total_syms, sym_map)
    field_map_slices = parse_field_map_slices(text, production_id_count)
    field_map_entries = parse_field_map_entries(text, field_map)
    alias_sequences = parse_alias_sequences(text, production_id_count, max_alias_seq_len, sym_map)
    primary_state_ids = parse_primary_state_ids(text, state_count)
    lex_modes = parse_lex_modes(text, state_count)

    c_idx_to_eid, action_entries, actions = parse_parse_actions(text, sym_map)
    large_cells = parse_large_table(text, large_state_count, symbol_count, sym_map, c_idx_to_eid)
    large_rle = rle_encode_zeros(large_cells)
    small_count = state_count - large_state_count
    small_map, small_table = parse_small_table(text, small_count, large_state_count, sym_map, c_idx_to_eid)

    char_sets = parse_character_range_tables(text)
    main_lex = parse_dfa_function(text, "ts_lex", sym_map, char_sets)

    has_kw_lex = ".keyword_lex_fn" in tsl_body and "ts_lex_keywords" in tsl_body
    kw_lex = parse_dfa_function(text, "ts_lex_keywords", sym_map, char_sets) if has_kw_lex else DfaData(0, [], [], [])
    kw_cap = 0
    m_kw = re.search(r"\.keyword_capture_token\s*=\s*([A-Za-z0-9_]+)", tsl_body)
    if m_kw:
        kw_cap = resolve_int_or_sym(m_kw.group(1), sym_map)

    ext_lex_state_count, ext_symbol_map, ext_states = parse_external_scanner(text, external_token_count, sym_map)
    rw_set_count, reserved_words = parse_reserved_words(text, max_rw_size, sym_map)
    if rw_set_count == 0:
        max_rw_size = 0

    # Validate table ceilings matching Blood 0.0.22 `table.blood`
    if total_syms > MAX_SYMBOLS:
        raise ValueError(f"{lang_name}: symbol_count+alias_count ({total_syms}) > {MAX_SYMBOLS}")
    if state_count < 2 or state_count > MAX_STATES:
        raise ValueError(f"{lang_name}: state_count ({state_count}) out of 2..={MAX_STATES}")
    if not allow_extended_ceilings:
        if main_lex.state_count > MAX_LEX_STATES or kw_lex.state_count > MAX_LEX_STATES:
            raise ValueError(
                f"{lang_name}: lex_state_count ({main_lex.state_count}/{kw_lex.state_count}) > {MAX_LEX_STATES}"
            )
        if large_state_count * symbol_count > MAX_LARGE_TABLE_CELLS:
            raise ValueError(
                f"{lang_name}: large_table cells ({large_state_count * symbol_count}) > {MAX_LARGE_TABLE_CELLS}"
            )

    flags = FLAG_HAS_PRIMARY_STATES if primary_state_ids is not None else 0

    out = bytearray()
    out.extend(BSTB_MAGIC)
    out.extend(
        struct.pack(
            "<27I",
            BSTB_VERSION,
            abi_version,
            symbol_count,
            alias_count,
            token_count,
            external_token_count,
            ext_lex_state_count,
            state_count,
            large_state_count,
            field_count,
            production_id_count,
            max_alias_seq_len,
            main_lex.state_count,
            len(main_lex.ascii_runs),
            len(main_lex.ranges),
            kw_lex.state_count,
            len(kw_lex.ascii_runs),
            len(kw_lex.ranges),
            kw_cap,
            rw_set_count,
            max_rw_size,
            len(action_entries),
            len(actions),
            len(field_map_entries),
            len(small_table),
            len(large_rle),
            flags,
        )
    )
    assert len(out) == BSTB_HEADER_BYTES

    name_bytes = lang_name.encode("utf-8")
    out.extend(struct.pack("<H", len(name_bytes)))
    out.extend(name_bytes)

    if large_rle:
        out.extend(struct.pack(f"<{len(large_rle)}H", *large_rle))
    if small_map:
        out.extend(struct.pack(f"<{len(small_map)}I", *small_map))
    if small_table:
        out.extend(struct.pack(f"<{len(small_table)}H", *small_table))

    out.extend(bytes(symbol_meta))

    for s in sym_names:
        out.extend(struct.pack("<H", len(s)))
        out.extend(s)
    for s in field_names:
        out.extend(struct.pack("<H", len(s)))
        out.extend(s)

    for idx_v, len_v in field_map_slices:
        out.extend(struct.pack("<HH", idx_v, len_v))
    for fid, cidx, inh in field_map_entries:
        out.extend(struct.pack("<HBB", fid, cidx, inh))

    if alias_sequences:
        out.extend(struct.pack(f"<{len(alias_sequences)}H", *alias_sequences))

    for lm, em, rws in lex_modes:
        out.extend(struct.pack("<HHH", lm, em, rws))

    for start_v, cnt_v, reus_v in action_entries:
        out.extend(struct.pack("<IBBBB", start_v, cnt_v, reus_v, 0, 0))
    for kind_v, flags_v, a_v, b_v, dp_v in actions:
        out.extend(struct.pack("<BBHHH", kind_v, flags_v, a_v, b_v, dp_v))

    for dfa in (main_lex, kw_lex):
        for acc, eof_a, na_def, rstart, rlen, astart, alen in dfa.states:
            out.extend(struct.pack("<HHHHIIII", acc, eof_a, na_def, 0, rstart, rlen, astart, alen))
        for lo, hi, act in dfa.ascii_runs:
            out.extend(struct.pack("<BBH", lo, hi, act))
        for lo, hi, act in dfa.ranges:
            out.extend(struct.pack("<IIHH", lo, hi, act, 0))

    if external_token_count > 0:
        out.extend(struct.pack(f"<{len(ext_symbol_map)}H", *ext_symbol_map))
        out.extend(bytes(ext_states))

    if reserved_words:
        out.extend(struct.pack(f"<{len(reserved_words)}H", *reserved_words))

    if primary_state_ids is not None:
        out.extend(struct.pack(f"<{len(primary_state_ids)}H", *primary_state_ids))

    return ExtractedBstb(
        name=lang_name,
        abi_version=abi_version,
        symbol_count=symbol_count,
        alias_count=alias_count,
        token_count=token_count,
        external_token_count=external_token_count,
        external_lex_state_count=ext_lex_state_count,
        state_count=state_count,
        large_state_count=large_state_count,
        lex_state_count=main_lex.state_count,
        kw_lex_state_count=kw_lex.state_count,
        raw_bytes=bytes(out),
    )


def emit_blood_table_module(
    extracted: ExtractedBstb,
    namespace: str,
    zstd_level: int = 19,
) -> tuple[str, bytes]:
    """Compresses `.bstb` with Zstd and emits escape-free printable-ASCII Base64 Blood code."""
    comp = zstd_compress(extracted.raw_bytes, level=zstd_level)
    b64 = base64.b64encode(comp).decode("ascii")
    # Strict escape-free printable-ASCII check: RFC 4648 Standard Base64 uses only [A-Za-z0-9+/=].
    assert all(ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for ch in b64)

    src = (
        "// GENERATED by tools/extract_bstb.py — DO NOT EDIT BY HAND.\n"
        f"// Grammar: {extracted.name} | ABI v{extracted.abi_version} | "
        f"raw .bstb v2: {len(extracted.raw_bytes)} B | Zstd L{zstd_level}: {len(comp)} B | "
        f"Base64: {len(b64)} B\n\n"
        f"namespace {namespace}\n\n"
        f'/// Canonical Tree-sitter language name embedded in the `.bstb` header.\n'
        f'pub const LANG_NAME: str = "{extracted.name}"\n\n'
        f"/// Tree-sitter grammar ABI version (14 or 15).\n"
        f"pub const BSTB_ABI_VERSION: u32 = {extracted.abi_version}u32\n\n"
        f"/// Uncompressed `.bstb` v2 byte length.\n"
        f"pub const BSTB_RAW_LEN: u64 = {len(extracted.raw_bytes)}u64\n\n"
        f"/// Zstd-compressed `.bstb` v2 byte length.\n"
        f"pub const BSTB_ZSTD_LEN: u64 = {len(comp)}u64\n\n"
        f"/// Escape-free printable-ASCII Standard Base64 encoding of the Zstd-compressed `.bstb` v2 table.\n"
        f'pub const TABLE_ZSTD_B64: str = "{b64}"\n'
    )
    return src, comp


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract Tree-sitter ABI 14/15 parser.c to .bstb v2 and Blood source.")
    ap.add_argument("--parser-c", type=Path, help="Path to existing parser.c")
    ap.add_argument("--grammar-dir", type=Path, help="Path to grammar directory containing grammar.js")
    ap.add_argument("--regenerate", action="store_true", help="Run `tree-sitter generate` (upgrades ABI 13 -> 14/15)")
    ap.add_argument("--abi", type=int, default=15, help="Target ABI when regenerating (default: 15)")
    ap.add_argument("--name", type=str, default=None, help="Override canonical language name")
    ap.add_argument("--namespace", type=str, default=None, help="Blood namespace for --out-blood")
    ap.add_argument("--out-bstb", type=Path, default=None, help="Write raw uncompressed .bstb v2 binary")
    ap.add_argument("--out-zstd", type=Path, default=None, help="Write Zstd-compressed .bstb.zst binary")
    ap.add_argument("--out-blood", type=Path, default=None, help="Write Blood table_data.blood module")
    ap.add_argument("--zstd-level", type=int, default=19, help="Zstd compression level (default: 19)")
    ap.add_argument("--allow-extended-ceilings", action="store_true", help="Allow lex/table counts above default caps")
    args = ap.parse_args()

    parser_c = args.parser_c
    if args.grammar_dir:
        candidate = args.grammar_dir / "src" / "parser.c"
        needs_regen = args.regenerate or not candidate.is_file()
        if not needs_regen:
            defs = parse_defines(candidate.read_text(encoding="utf-8"))
            if defs.get("LANGUAGE_VERSION", 0) < 14:
                needs_regen = True
        parser_c = regenerate_grammar(args.grammar_dir, abi=args.abi) if needs_regen else candidate

    if not parser_c or not parser_c.is_file():
        raise SystemExit("Provide --parser-c <file> or --grammar-dir <dir>.")

    extracted = extract_bstb_from_parser_c(
        parser_c,
        lang_name=args.name,
        allow_extended_ceilings=args.allow_extended_ceilings,
    )

    if args.out_bstb:
        args.out_bstb.parent.mkdir(parents=True, exist_ok=True)
        args.out_bstb.write_bytes(extracted.raw_bytes)

    comp: bytes | None = None
    if args.out_blood:
        ns = args.namespace or f"bts_lang_{extracted.name}"
        blood_src, comp = emit_blood_table_module(extracted, namespace=ns, zstd_level=args.zstd_level)
        args.out_blood.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out_blood, "w", encoding="utf-8", newline="\n") as f:
            f.write(blood_src)

    if args.out_zstd:
        if comp is None:
            comp = zstd_compress(extracted.raw_bytes, level=args.zstd_level)
        args.out_zstd.parent.mkdir(parents=True, exist_ok=True)
        args.out_zstd.write_bytes(comp)

    summary = {
        "name": extracted.name,
        "abi": extracted.abi_version,
        "symbols": extracted.symbol_count,
        "aliases": extracted.alias_count,
        "tokens": extracted.token_count,
        "ext_tokens": extracted.external_token_count,
        "ext_states": extracted.external_lex_state_count,
        "states": extracted.state_count,
        "large_states": extracted.large_state_count,
        "lex_states": extracted.lex_state_count,
        "kw_lex_states": extracted.kw_lex_state_count,
        "raw_bytes": len(extracted.raw_bytes),
        "zstd_bytes": len(comp) if comp is not None else None,
    }
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
