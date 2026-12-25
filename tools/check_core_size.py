#!/usr/bin/env python3
"""Deterministic capability, hygiene, LF, and wasm32 DCE audit for BTreeSitterLangs."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORBIDDEN_CODE_PATTERNS = [
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("std.Unsafe", re.compile(r"\bstd\.Unsafe\b")),
    ("nsh", re.compile(r"(?<![A-Za-z0-9])nsh(?![A-Za-z0-9])", re.IGNORECASE)),
    ("btinto", re.compile(r"btinto", re.IGNORECASE)),
]

PROHIBITED_DEPS = [
    "tree_sitter",
    "bfont",
    "bsvg",
    "tinto_core",
]

# A minimal wasm32 consumer importing only `bts_core` (+ `bts_lang_json` when present)
# must stay well below the multi-megabyte size of unreferenced grammars (`markdown`, `yaml`, `c_sharp`).
MAX_WASM32_JSON_BYTES = 1_500_000


def discover_packages(repo_root: Path) -> list[Path]:
    pkg_dir = repo_root / "pkg"
    if not pkg_dir.is_dir():
        return []
    return sorted(p for p in pkg_dir.iterdir() if p.is_dir() and (p / "package.blood").is_file())


def audit_manifests(repo_root: Path, packages: list[Path]) -> list[str]:
    errors: list[str] = []
    if not packages:
        errors.append("No member packages found under pkg/")
        return errors
    for pkg in packages:
        manifest = pkg / "package.blood"
        rel = manifest.relative_to(repo_root).as_posix()
        raw = manifest.read_bytes()
        if b"\r\n" in raw:
            errors.append(f"CRLF line endings found in {rel}")
        text = raw.decode("utf-8")
        if re.search(r"\ballow_ffi\b", text):
            errors.append(f"Forbidden `allow_ffi` found in {rel}")
        if re.search(r"^\s*batches\s*:", text, re.MULTILINE):
            errors.append(f"Forbidden `batches:` found in workspace member {rel}")
        if not re.search(r"^\s*caps:\s*\[\s*\]\s*$", text, re.MULTILINE):
            errors.append(f"Pure library {rel} must declare `caps: []`")
        for dep in PROHIBITED_DEPS:
            if re.search(rf'name:\s*"{re.escape(dep)}"', text):
                errors.append(f"Prohibited dependency `{dep}` found in {rel}")
    return errors


def audit_hygiene(repo_root: Path) -> list[str]:
    errors: list[str] = []
    pkg_dir = repo_root / "pkg"
    for path in sorted(pkg_dir.rglob("*.blood")):
        rel = path.relative_to(repo_root).as_posix()
        raw = path.read_bytes()
        if b"\r\n" in raw:
            errors.append(f"CRLF line endings in {rel}")
        text = raw.decode("utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for label, pat in FORBIDDEN_CODE_PATTERNS:
                if pat.search(line):
                    errors.append(f"Forbidden `{label}` in {rel}:{line_no}: {line.strip()}")
    return errors


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(cwd), text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def probe_wasm32_dce(repo_root: Path) -> tuple[int, list[str]]:
    probe_root = Path(tempfile.mkdtemp(prefix="bts_wasm_probe_"))
    try:
        pkg_dir = probe_root / "pkg"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        has_json = (repo_root / "pkg" / "bts_lang_json" / "package.blood").is_file()
        copied = ["bts_runtime", "bts_core"] + (["bts_lang_json"] if has_json else [])
        for name in copied:
            shutil.copytree(
                repo_root / "pkg" / name,
                pkg_dir / name,
                ignore=shutil.ignore_patterns(".blood", "__pycache__", "tests", "benches"),
            )
        lockfile = repo_root / "package.lock"
        if lockfile.is_file():
            shutil.copy2(lockfile, probe_root / "package.lock")

        probe_pkg = pkg_dir / "_wasm_probe"
        (probe_pkg / "src").mkdir(parents=True, exist_ok=True)
        members = [f'"pkg/{n}"' for n in copied] + ['"pkg/_wasm_probe"']
        deps = ['Dep { name: "bts_core" }'] + (['Dep { name: "bts_lang_json" }'] if has_json else [])
        body = (
            '    let _ = bts_lang_json.bundle()\n    bts_core.VERSION.len()\n'
            if has_json and "pub fn bundle(" in (repo_root / "pkg" / "bts_lang_json" / "src" / "lib.blood").read_text(encoding="utf-8")
            else '    bts_core.VERSION.len()\n'
        )

        (probe_root / "workspace.blood").write_text(
            'Workspace {\n    members: [\n        ' + "\n        ".join(members) + '\n    ]\n    toolchain: "0.0.22"\n}\n',
            encoding="utf-8",
            newline="\n",
        )
        (probe_pkg / "package.blood").write_text(
            'Package {\n    name: "bts_wasm_probe"\n    version: "0.0.0"\n    caps: []\n    ffi: Ffi { symbols: ["bts_probe"] }\n    deps: [\n        ' + "\n        ".join(deps) + '\n    ]\n}\n',
            encoding="utf-8",
            newline="\n",
        )
        (probe_pkg / "src" / "main.blood").write_text(
            f'namespace bts_wasm_probe\n\n@export("bts_probe")\npub fn probe() -> u64 {{\n{body}}}\n',
            encoding="utf-8",
            newline="\n",
        )

        db_dir = probe_root / "store"
        wasm_out = probe_root / "bts_probe.wasm"
        run_cmd(
            [
                "blood",
                "--db",
                str(db_dir),
                "build",
                "--release",
                "--target",
                "wasm32-unknown-unknown",
                "--emit",
                "cdylib",
                "-o",
                str(wasm_out),
                "bts_wasm_probe.probe",
            ],
            cwd=probe_root,
        )
        raw = wasm_out.read_bytes()
        leaks: list[str] = []
        for marker in (b"bts_lang_markdown", b"bts_lang_yaml", b"bts_lang_c_sharp"):
            if marker in raw:
                leaks.append(marker.decode("ascii"))
        return len(raw), leaks
    finally:
        shutil.rmtree(probe_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify BTreeSitterLangs manifests, hygiene, and wasm32 DCE.")
    parser.add_argument("--skip-wasm", action="store_true", help="Skip wasm32-unknown-unknown cdylib build check.")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    packages = discover_packages(repo_root)
    errors: list[str] = []

    print("[1/3] Auditing BTreeSitterLangs manifests (`caps: []`, zero `allow_ffi`, no `batches:`, no prohibited deps)...")
    m_errs = audit_manifests(repo_root, packages)
    errors.extend(m_errs)
    if not m_errs:
        print(f"  OK: {len(packages)} package(s) pass manifest audit.")

    print("[2/3] Auditing `pkg/**/*.blood` for forbidden tokens and LF endings...")
    h_errs = audit_hygiene(repo_root)
    errors.extend(h_errs)
    if not h_errs:
        print("  OK: 0 forbidden tokens and clean LF endings.")

    if not args.skip_wasm:
        print("[3/3] Probing minimal `wasm32-unknown-unknown --emit cdylib` DCE build...")
        try:
            wasm_bytes, leaks = probe_wasm32_dce(repo_root)
            print(f"  Wasm32 cdylib: {wasm_bytes:,} B (limit: {MAX_WASM32_JSON_BYTES:,} B, leaked grammars: {len(leaks)})")
            if leaks:
                errors.append(f"Unreferenced grammar markers linked into minimal wasm32 probe: {', '.join(leaks)}")
            if wasm_bytes > MAX_WASM32_JSON_BYTES:
                errors.append(f"Wasm32 cdylib {wasm_bytes:,} B exceeds limit {MAX_WASM32_JSON_BYTES:,} B")
        except Exception as exc:
            errors.append(f"Wasm32 probe failed: {exc}")
    else:
        print("[3/3] Wasm32 probe skipped (--skip-wasm).")

    if errors:
        print("\nFAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("\nALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
