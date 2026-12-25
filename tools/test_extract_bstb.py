#!/usr/bin/env python3
"""Self-test for `tools/extract_bstb.py` and `tools/gen_golden_sexps.py`.

Verifies end-to-end `.bstb` v2 extraction, full Blood `0.0.22` `table.blood` wire validation,
Zstd + escape-free printable-ASCII Base64 round-trip, and upstream `libtree-sitter` golden
S-expression generation against BOTH:
  1. Real `json` grammar (ABI 14, scanner-free)
  2. Real `blood` grammar (`../../blood/editors/tree-sitter/`, ABI 15, external scanner + keyword lex)
"""

from __future__ import annotations

import base64
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import extract_bstb as ex
import gen_golden_sexps as golden

JSON_GRAMMAR_URL = "https://raw.githubusercontent.com/tree-sitter/tree-sitter-json/v0.24.8/src/parser.c"
JSON_PARSER_H_URL = "https://raw.githubusercontent.com/tree-sitter/tree-sitter-json/v0.24.8/src/tree_sitter/parser.h"


def verify_bstb_v2_wire(data: bytes, expected_name: str, expected_abi: int) -> dict[str, int]:
    """Mirrors every header, bounds, RLE, DFA, and EOF validation in Blood 0.0.22 `table.blood`."""
    assert len(data) >= ex.BSTB_HEADER_BYTES, f"too short: {len(data)}"
    assert data[:4] == b"BSTB", f"bad magic: {data[:4]!r}"
    fields = struct.unpack_from("<27I", data, 4)
    (
        fmt_ver,
        abi_version,
        symbol_count,
        alias_count,
        token_count,
        ext_token_count,
        ext_lex_state_count,
        state_count,
        large_state_count,
        field_count,
        production_id_count,
        max_alias_seq_len,
        lex_state_count,
        lex_ascii_run_count,
        lex_range_count,
        kw_lex_state_count,
        kw_lex_ascii_run_count,
        kw_lex_range_count,
        keyword_capture_token,
        rw_set_count,
        max_rw_size,
        action_entry_count,
        action_item_count,
        fme_count,
        small_table_len,
        large_rle_len,
        flags,
    ) = fields

    assert fmt_ver == 2, f"expected fmt_ver=2, got {fmt_ver}"
    assert abi_version == expected_abi, f"expected ABI {expected_abi}, got {abi_version}"
    assert symbol_count > 0 and 0 < token_count <= symbol_count
    total_syms = symbol_count + alias_count
    assert total_syms <= ex.MAX_SYMBOLS
    assert 2 <= state_count <= ex.MAX_STATES
    assert large_state_count <= state_count
    assert large_state_count * symbol_count <= ex.MAX_LARGE_TABLE_CELLS
    assert field_count < 65535 and production_id_count <= 65536
    assert lex_state_count <= ex.MAX_LEX_STATES and kw_lex_state_count <= ex.MAX_LEX_STATES
    assert keyword_capture_token == 0 or keyword_capture_token < token_count
    if ext_token_count > 0:
        assert ext_lex_state_count > 0
    assert action_entry_count > 0
    assert (flags & ~ex.FLAG_HAS_PRIMARY_STATES) == 0

    pos = ex.BSTB_HEADER_BYTES

    def take(n: int) -> bytes:
        nonlocal pos
        assert pos + n <= len(data), f"EOF at pos={pos}, need={n}, len={len(data)}"
        sl = data[pos : pos + n]
        pos += n
        return sl

    (name_len,) = struct.unpack("<H", take(2))
    name = take(name_len).decode("utf-8")
    assert name == expected_name, f"name mismatch: {name!r} != {expected_name!r}"

    # RLE large_table
    rle_words = struct.unpack(f"<{large_rle_len}H", take(large_rle_len * 2)) if large_rle_len else ()
    large_cells: list[int] = []
    i = 0
    while i < len(rle_words):
        v = rle_words[i]
        i += 1
        if v == 0:
            assert i < len(rle_words), "truncated zero run"
            cnt = rle_words[i]
            i += 1
            assert cnt > 0, "zero-length zero run"
            large_cells.extend([0] * cnt)
        else:
            large_cells.append(v)
    expected_large = large_state_count * symbol_count
    assert len(large_cells) == expected_large, f"RLE len {len(large_cells)} != {expected_large}"
    for st in range(large_state_count):
        base = st * symbol_count
        for sym in range(token_count):
            assert large_cells[base + sym] < action_entry_count
        for sym in range(token_count, symbol_count):
            assert large_cells[base + sym] < state_count

    small_count = state_count - large_state_count
    small_map = struct.unpack(f"<{small_count}I", take(small_count * 4)) if small_count else ()
    small_table = struct.unpack(f"<{small_table_len}H", take(small_table_len * 2)) if small_table_len else ()
    for sm_idx in small_map:
        assert sm_idx < small_table_len
        groups = small_table[sm_idx]
        cur = sm_idx + 1
        for _ in range(groups):
            val = small_table[cur]
            nsyms = small_table[cur + 1]
            cur += 2
            for j in range(nsyms):
                sym = small_table[cur + j]
                assert sym < symbol_count
                if sym < token_count:
                    assert val < action_entry_count
                else:
                    assert val < state_count
            cur += nsyms

    _sym_meta = take(total_syms)
    for _ in range(total_syms):
        (slen,) = struct.unpack("<H", take(2))
        take(slen)
    for _ in range(field_count + 1):
        (slen,) = struct.unpack("<H", take(2))
        take(slen)

    for _ in range(production_id_count):
        idx_v, len_v = struct.unpack("<HH", take(4))
        assert idx_v + len_v <= fme_count
    for _ in range(fme_count):
        fid, _cidx, _inh = struct.unpack("<HBB", take(4))
        assert fid <= field_count

    alias_len = production_id_count * max_alias_seq_len
    if alias_len:
        aliases = struct.unpack(f"<{alias_len}H", take(alias_len * 2))
        assert all(a < total_syms for a in aliases)

    lex_modes: list[tuple[int, int, int]] = []
    for _ in range(state_count):
        lm, em, rws = struct.unpack("<HHH", take(6))
        assert lm == ex.LEX_NO_ACCEPT or lm < lex_state_count
        if ext_token_count > 0:
            assert em < ext_lex_state_count
        else:
            assert em == 0
        assert rws == 0 or rws < rw_set_count
        lex_modes.append((lm, em, rws))

    for _ in range(action_entry_count):
        start_v, cnt_v, _reus, _p0, _p1 = struct.unpack("<IBBBB", take(8))
        assert start_v + cnt_v <= action_item_count
    for _ in range(action_item_count):
        kind_v, flags_v, a_v, b_v, _dp_v = struct.unpack("<BBHHH", take(8))
        if kind_v == ex.WIRE_SHIFT:
            extra = (flags_v & ex.WIRE_SHIFT_EXTRA) != 0
            assert extra or a_v < state_count
        elif kind_v == ex.WIRE_REDUCE:
            assert a_v < symbol_count
            assert (production_id_count == 0 and b_v == 0) or b_v < production_id_count
        else:
            assert kind_v in (ex.WIRE_ACCEPT, ex.WIRE_RECOVER)

    def verify_dfa(sc: int, rc: int, uc: int, check_modes: bool) -> None:
        if sc == 0:
            assert rc == 0 and uc == 0
            return
        states = []
        for _ in range(sc):
            acc, eof_a, na_def, _pad, rstart, rlen, astart, alen = struct.unpack("<HHHHIIII", take(24))
            assert acc == ex.LEX_NO_ACCEPT or acc < symbol_count
            assert eof_a == ex.LEX_NO_TRANS or (eof_a & ex.LEX_STATE_MASK) < sc
            assert na_def in (ex.LEX_NO_TRANS, ex.LEX_USE_RANGES) or (na_def & ex.LEX_STATE_MASK) < sc
            assert rstart + rlen <= uc
            assert alen <= 128 and astart + alen <= rc
            states.append((acc, rstart, rlen, astart, alen))
        runs = [struct.unpack("<BBH", take(4)) for _ in range(rc)]
        for lo, hi, act in runs:
            assert lo <= hi < 128
            assert act == ex.LEX_NO_TRANS or (act & ex.LEX_STATE_MASK) < sc
        for _acc, _rs, _rl, astart, alen in states:
            prev_hi = -1
            for k in range(alen):
                lo, hi, _ = runs[astart + k]
                assert lo > prev_hi, f"overlapping/unsorted ASCII runs: {lo} <= {prev_hi}"
                prev_hi = hi
        ranges = [struct.unpack("<IIHH", take(12)) for _ in range(uc)]
        for lo, hi, act, _pad in ranges:
            assert lo <= hi
            assert act == ex.LEX_NO_TRANS or (act & ex.LEX_STATE_MASK) < sc
        for _acc, rstart, rlen, _as, _al in states:
            prev_hi = -1
            for k in range(rlen):
                lo, hi, _, _ = ranges[rstart + k]
                assert lo > prev_hi, f"overlapping/unsorted Unicode ranges: {lo} <= {prev_hi}"
                prev_hi = hi
        if check_modes:
            for lm, _em, _rws in lex_modes:
                if lm != ex.LEX_NO_ACCEPT:
                    acc = states[lm][0]
                    assert acc == ex.LEX_NO_ACCEPT or acc < symbol_count, (
                        f"lex_mode start state {lm} accepts out-of-bounds symbol {acc}"
                    )

    verify_dfa(lex_state_count, lex_ascii_run_count, lex_range_count, check_modes=True)
    verify_dfa(kw_lex_state_count, kw_lex_ascii_run_count, kw_lex_range_count, check_modes=False)

    if ext_token_count > 0:
        ext_map = struct.unpack(f"<{ext_token_count}H", take(ext_token_count * 2))
        assert all(s < token_count for s in ext_map)
        take(ext_lex_state_count * ext_token_count)

    rw_total = rw_set_count * max_rw_size
    if rw_total > 0:
        rws_arr = struct.unpack(f"<{rw_total}H", take(rw_total * 2))
        assert all(s < token_count for s in rws_arr)

    if flags & ex.FLAG_HAS_PRIMARY_STATES:
        ps = struct.unpack(f"<{state_count}H", take(state_count * 2))
        assert all(s < state_count for s in ps)

    assert pos == len(data), f"trailing bytes: {len(data) - pos}"
    return {
        "abi": abi_version,
        "states": state_count,
        "symbols": symbol_count,
        "lex_states": lex_state_count,
        "kw_lex_states": kw_lex_state_count,
        "raw_bytes": len(data),
    }


def find_blood_grammar_dir(repo_root: Path) -> Path:
    candidates = [
        repo_root.parent.parent / "blood" / "editors" / "tree-sitter",
        repo_root.parent / "blood" / "editors" / "tree-sitter",
        repo_root.parent.parent.parent / "blood" / "editors" / "tree-sitter",
    ]
    for c in candidates:
        if (c / "grammar.js").is_file():
            return c
    raise FileNotFoundError("Could not locate `../../blood/editors/tree-sitter/grammar.js`")


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    tmp = Path(tempfile.mkdtemp(prefix="bts_extract_selftest_"))
    try:
        # 1. Test real `json` grammar (ABI 14)
        json_dir = tmp / "json"
        (json_dir / "src" / "tree_sitter").mkdir(parents=True)
        cache_json = repo_root / "artifacts-temp" / "inspect_grammars" / "json" / "src" / "parser.c"
        if cache_json.is_file():
            shutil.copy2(cache_json, json_dir / "src" / "parser.c")
        else:
            (json_dir / "src" / "parser.c").write_bytes(urllib.request.urlopen(JSON_GRAMMAR_URL, timeout=30).read())
        (json_dir / "src" / "tree_sitter" / "parser.h").write_bytes(
            urllib.request.urlopen(JSON_PARSER_H_URL, timeout=30).read()
        )

        json_ext = ex.extract_bstb_from_parser_c(json_dir / "src" / "parser.c", lang_name="json")
        json_info = verify_bstb_v2_wire(json_ext.raw_bytes, expected_name="json", expected_abi=14)
        json_blood, json_zst = ex.emit_blood_table_module(json_ext, namespace="bts_lang_json")
        # Round-trip Base64 -> Zstd -> raw .bstb
        b64_line = [ln for ln in json_blood.splitlines() if ln.startswith("pub const TABLE_ZSTD_B64")][0]
        b64_val = b64_line.split('"', 2)[1]
        assert ex.zstd_decompress(base64.b64decode(b64_val)) == json_ext.raw_bytes
        print(f"[PASS] json (ABI 14): {json_info}, zstd={len(json_zst)} B, b64={len(b64_val)} B")

        # Verify golden S-exp generation on json
        sample_json = tmp / "sample.json"
        sample_json.write_text('{"k": [1, true, null, "hi"]}\n', encoding="utf-8", newline="\n")
        json_gold = golden.generate_corpus_goldens("json", [sample_json], grammar_dir=json_dir)
        assert json_gold[0]["sexp"].startswith("(document (object (pair"), json_gold[0]["sexp"]
        print(f"[PASS] gen_golden_sexps json: {json_gold[0]['sexp']}")

        # 2. Test real `blood` grammar (`../../blood/editors/tree-sitter/`, ABI 15)
        blood_src = find_blood_grammar_dir(repo_root)
        blood_dir = tmp / "blood"
        shutil.copytree(blood_src, blood_dir)
        cache_blood_pc = repo_root / "artifacts-temp" / "inspect_grammars" / "blood" / "src" / "parser.c"
        if cache_blood_pc.is_file():
            shutil.copy2(cache_blood_pc, blood_dir / "src" / "parser.c")
            shutil.copytree(
                cache_blood_pc.parent / "tree_sitter",
                blood_dir / "src" / "tree_sitter",
                dirs_exist_ok=True,
            )
            blood_pc = blood_dir / "src" / "parser.c"
        else:
            blood_pc = ex.regenerate_grammar(blood_dir, abi=15)

        blood_ext = ex.extract_bstb_from_parser_c(blood_pc, lang_name="blood")
        blood_info = verify_bstb_v2_wire(blood_ext.raw_bytes, expected_name="blood", expected_abi=15)
        assert blood_ext.external_token_count == 9
        assert blood_ext.kw_lex_state_count > 0
        blood_mod, blood_zst = ex.emit_blood_table_module(blood_ext, namespace="bts_lang_blood")
        b64_line_b = [ln for ln in blood_mod.splitlines() if ln.startswith("pub const TABLE_ZSTD_B64")][0]
        b64_val_b = b64_line_b.split('"', 2)[1]
        assert ex.zstd_decompress(base64.b64decode(b64_val_b)) == blood_ext.raw_bytes
        print(f"[PASS] blood (ABI 15): {blood_info}, zstd={len(blood_zst)} B, b64={len(b64_val_b)} B")

        # Verify golden S-exp generation on blood
        sample_blood = tmp / "sample.blood"
        sample_blood.write_text('namespace demo\npub fn add(a: u64, b: u64) -> u64 { a + b }\n', encoding="utf-8", newline="\n")
        blood_gold = golden.generate_corpus_goldens("blood", [sample_blood], grammar_dir=blood_dir)
        assert blood_gold[0]["sexp"].startswith("(source_file"), blood_gold[0]["sexp"]
        print(f"[PASS] gen_golden_sexps blood: {blood_gold[0]['sexp'][:120]}...")

        # 3. Verify emitted Blood `table_data.blood` compiles and round-trips through Blood `std.compress.zstd`
        blood_cli = shutil.which("blood")
        if blood_cli:
            bproj = tmp / "blood_zstd_probe"
            (bproj / "src").mkdir(parents=True)
            (bproj / "package.blood").write_text(
                'Package {\n    name: "bstb_zstd_probe"\n    version: "0.0.0"\n    caps: []\n}\n',
                encoding="utf-8",
                newline="\n",
            )
            (bproj / "src" / "json_table.blood").write_text(
                json_blood.replace("namespace bts_lang_json", "namespace bstb_zstd_probe.json_tbl"),
                encoding="utf-8",
                newline="\n",
            )
            (bproj / "src" / "blood_table.blood").write_text(
                blood_mod.replace("namespace bts_lang_blood", "namespace bstb_zstd_probe.blood_tbl"),
                encoding="utf-8",
                newline="\n",
            )
            (bproj / "src" / "probe_tests.blood").write_text(
                "namespace bstb_zstd_probe\n\n"
                'test "json and blood emitted .bstb tables round-trip through std.compress.zstd" {\n'
                "    let j_zst: Vec<u8> = std.enc.base64_decode_vec(bstb_zstd_probe.json_tbl.TABLE_ZSTD_B64, .Standard)?\n"
                "    assert j_zst.len() == bstb_zstd_probe.json_tbl.BSTB_ZSTD_LEN\n"
                "    let j_raw: Vec<u8> = std.compress.zstd.decompress(j_zst, std.compress.zstd.DEFAULT_MAX_OUT)?\n"
                "    assert j_raw.len() == bstb_zstd_probe.json_tbl.BSTB_RAW_LEN\n"
                "    assert j_raw[0] == 'B' && j_raw[1] == 'S' && j_raw[2] == 'T' && j_raw[3] == 'B'\n"
                "    assert std.bytes.load_u32_le(j_raw, 4) == 2u32\n"
                "    assert std.bytes.load_u32_le(j_raw, 8) == 14u32\n\n"
                "    let b_zst: Vec<u8> = std.enc.base64_decode_vec(bstb_zstd_probe.blood_tbl.TABLE_ZSTD_B64, .Standard)?\n"
                "    assert b_zst.len() == bstb_zstd_probe.blood_tbl.BSTB_ZSTD_LEN\n"
                "    let b_raw: Vec<u8> = std.compress.zstd.decompress(b_zst, std.compress.zstd.DEFAULT_MAX_OUT)?\n"
                "    assert b_raw.len() == bstb_zstd_probe.blood_tbl.BSTB_RAW_LEN\n"
                "    assert b_raw[0] == 'B' && b_raw[1] == 'S' && b_raw[2] == 'T' && b_raw[3] == 'B'\n"
                "    assert std.bytes.load_u32_le(b_raw, 4) == 2u32\n"
                "    assert std.bytes.load_u32_le(b_raw, 8) == 15u32\n"
                "}\n",
                encoding="utf-8",
                newline="\n",
            )
            proc = subprocess.run(
                [blood_cli, "test", "--db", str(bproj / ".blood" / "probe")],
                cwd=str(bproj),
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"Blood std.compress.zstd round-trip failed:\n{proc.stdout}\n{proc.stderr}"
            print("[PASS] Blood 0.0.22 std.enc.base64_decode_vec + std.compress.zstd.decompress round-trip (json + blood)")

        print("ALL EXTRACTOR & GOLDEN SELF-TESTS PASSED.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
