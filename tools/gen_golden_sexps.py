#!/usr/bin/env python3
"""Deterministic upstream `libtree-sitter` golden S-expression fixture generator.

Compiles any Tree-sitter grammar's `src/parser.c` (+ optional `src/scanner.c` / `src/scanner.cc`)
into a temporary native shared library using Clang, loads it directly into `py-tree-sitter`
(upstream `libtree-sitter`), and emits deterministic S-expression golden fixtures (`str(root_node)`)
matching `ts_node_string` / `pkg/tree_sitter/sexp.blood`.
"""

from __future__ import annotations

import argparse
import ctypes
import importlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

import tree_sitter


def compile_grammar_shared_lib(grammar_dir: Path, lang_name: str, out_dir: Path) -> Path:
    """Compiles `src/parser.c` (+ optional `src/scanner.c`) into a shared library."""
    src_dir = grammar_dir / "src"
    parser_c = src_dir / "parser.c"
    if not parser_c.is_file():
        raise FileNotFoundError(f"Missing {parser_c}")

    sources = [parser_c]
    scanner_c = src_dir / "scanner.c"
    scanner_cc = src_dir / "scanner.cc"
    use_cxx = False
    if scanner_c.is_file():
        sources.append(scanner_c)
    elif scanner_cc.is_file():
        sources.append(scanner_cc)
        use_cxx = True

    ext = ".dll" if platform.system() == "Windows" else (".dylib" if platform.system() == "Darwin" else ".so")
    out_lib = out_dir / f"ts_{lang_name}{ext}"

    compiler = shutil.which("clang++" if use_cxx else "clang") or shutil.which("cc")
    if not compiler:
        raise RuntimeError("Clang (or cc) is required to compile grammar shared library for golden S-exp generation.")

    cmd = [compiler, "-shared", "-O2", "-I", str(src_dir)]
    if platform.system() != "Windows":
        cmd.append("-fPIC")
    else:
        cmd.append(f"-Wl,/EXPORT:tree_sitter_{lang_name}")
    cmd.extend(str(s) for s in sources)
    cmd.extend(["-o", str(out_lib)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed compiling {lang_name} shared library:\ncmd: {' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return out_lib


def load_ts_language(
    lang_name: str,
    grammar_dir: Path | None = None,
    shared_lib: Path | None = None,
    py_module: str | None = None,
) -> tuple[tree_sitter.Language, Path | None]:
    """Loads a `tree_sitter.Language` from a Python wheel, prebuilt shared lib, or compiled `grammar_dir`."""
    tmp_dir: Path | None = None
    if py_module:
        mod = importlib.import_module(py_module)
        fn = getattr(mod, "language", None)
        if fn is None:
            raise AttributeError(f"Module {py_module} does not expose `language()`")
        return tree_sitter.Language(fn()), None

    if shared_lib is None:
        if grammar_dir is None:
            raise ValueError("Provide --grammar-dir, --shared-lib, or --py-module")
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"ts_golden_{lang_name}_"))
        shared_lib = compile_grammar_shared_lib(grammar_dir, lang_name, tmp_dir)

    dll = ctypes.CDLL(str(shared_lib))
    sym_name = f"tree_sitter_{lang_name}"
    fn = getattr(dll, sym_name)
    fn.restype = ctypes.c_void_p
    fn.argtypes = []
    ptr = fn()
    if not ptr:
        raise RuntimeError(f"{sym_name}() returned NULL")
    return tree_sitter.Language(ptr), tmp_dir


def parse_to_sexp(lang: tree_sitter.Language, source: bytes) -> str:
    parser = tree_sitter.Parser(lang)
    tree = parser.parse(source)
    return str(tree.root_node)


def generate_corpus_goldens(
    lang_name: str,
    corpus_files: list[Path],
    grammar_dir: Path | None = None,
    shared_lib: Path | None = None,
    py_module: str | None = None,
) -> list[dict[str, str]]:
    lang, tmp_dir = load_ts_language(lang_name, grammar_dir=grammar_dir, shared_lib=shared_lib, py_module=py_module)
    try:
        rows: list[dict[str, str]] = []
        for path in sorted(corpus_files):
            raw = path.read_bytes()
            sexp = parse_to_sexp(lang, raw)
            rows.append(
                {
                    "file": path.name,
                    "source": raw.decode("utf-8", errors="replace"),
                    "sexp": sexp,
                }
            )
        return rows
    finally:
        if tmp_dir and tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate deterministic libtree-sitter golden S-expression fixtures.")
    ap.add_argument("--lang", required=True, help="Canonical tree-sitter C symbol suffix (e.g. json, blood, rust)")
    ap.add_argument("--grammar-dir", type=Path, default=None, help="Grammar directory with src/parser.c")
    ap.add_argument("--shared-lib", type=Path, default=None, help="Prebuilt shared library exporting tree_sitter_<lang>")
    ap.add_argument("--py-module", type=str, default=None, help="Installed py-tree-sitter grammar module name")
    ap.add_argument("--input", type=Path, action="append", default=[], help="Input source file(s) to parse")
    ap.add_argument("--corpus-dir", type=Path, default=None, help="Directory of source files to parse")
    ap.add_argument("--out-json", type=Path, default=None, help="Write deterministic JSON golden fixture list")
    args = ap.parse_args()

    files = list(args.input)
    if args.corpus_dir:
        for p in sorted(args.corpus_dir.iterdir()):
            if p.is_file():
                files.append(p)
    if not files:
        raise SystemExit("Provide at least one --input <file> or --corpus-dir <dir>.")

    rows = generate_corpus_goldens(
        args.lang,
        files,
        grammar_dir=args.grammar_dir,
        shared_lib=args.shared_lib,
        py_module=args.py_module,
    )

    payload = json.dumps({"language": args.lang, "cases": rows}, indent=2, ensure_ascii=False) + "\n"
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out_json, "w", encoding="utf-8", newline="\n") as f:
            f.write(payload)
        print(f"wrote {args.out_json} ({len(rows)} golden case(s))")
    else:
        print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
