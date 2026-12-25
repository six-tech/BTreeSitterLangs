# BTreeSitterLangs — Agent Rules & Architecture

Pure-Blood (`caps: []`, zero `unsafe`, zero FFI) pluggable incremental GLR Tree-sitter runtime (`pkg/bts_runtime`), unified 56+2 language registry / highlighter / folder (`pkg/bts_core`), and 23 modular per-language `.bstb` v2 + pure-Blood `ExternalScanner` + `highlights.scm` + MIT `folds.scm` packages (`pkg/bts_lang_*`, `pkg/bts_wave1`, `pkg/bts_all`).

## Mandatory Blood Skill Rule

**ALWAYS load and follow the Blood and BloodPort skills before writing, editing, or debugging ANY `.blood` or `package.blood` file:**
- Load the installed `blood` skill (`blood/SKILL.md` + `references/{language,errors,traps}.md`) and `bloodport` skill (`bloodport/SKILL.md` + `references/{rust-to-blood-patterns,blood-0022-traps-and-targets}.md`).
- Use the native `blood` CLI:
  - `blood guide <topic>` (`std`, `language`, `ownership`, `effects`, `packages`, `traps`, `perf`)
  - `blood map --sig pkg/bts_core/src/` / `blood show --docs <sym>`
  - Inner loop: `blood --db .blood/worker-<name> test -k '<pat>' <file>` (always pass `--db` per parallel worker; omit `--db` on `blood pkg *`; use default `.blood/store` for final verification)
  - Finish gate: `blood check`, `blood lint --json pkg/` (**0 findings**), `blood test --all-reaching` and `blood test --release --all-reaching` (**0 failed, 0 skipped, 0 refused**).

## Blood Language Rules (Never Violate)

- **Visibility:** Always write explicit `pub` on exported items/fields and `priv` on internal items/fields. Never leave new definitions bare.
- **Idiomatic Blood:**
  - `let i: u64 = 0; i += 1` (never `let mut`).
  - `@derive(Copy, std.Eq)` on plain `<= 64`-byte value structs/enums (never `copy struct`).
  - `f(mut x)` / `f(move x)` explicit at call sites (dot-call `mut` is automatic).
  - Trailing `needs { ... } fails { ... }` AFTER `-> ReturnType`.
  - `.Some(x)`, `.None`, `.Ok(x)`, `.Err(e)` (never `Option.Some { value: x }`).
  - `//` and `///` comments ONLY (`/* */` is a syntax error).
  - No `as` casts — use `.to_u64()`, `.to_i64()`, `.to_u32()`, `.to_u8()`.
  - Zero `unsafe`, zero C/Rust FFI (`allow_ffi: false`), zero `caps: [.Random]` leakage, zero dependency on `../../blood/pkg/tree_sitter`, `BFont`, `BSvg`, or `Tinto`.
  - Never call `str.clear()` in pure code/tests (use `""` or `std.bytes.Bytes.clear()`).
  - Use `std.SecureMap.with_key(SipKey)` for untrusted keys.
  - Bake `> 20 KB` static `.bstb` Zstd blobs as escape-free printable-ASCII Base64 `const` strings (`TABLE_ZSTD_B64`) decoded via `std.enc.base64_decode_vec` + `std.compress.zstd.decompress`.
  - Keep every library `package.blood` strictly `caps: []` with NO `batches:` and NO `main`.

## GLR External Scanner Determinism Law

- Every stateful `ExternalScanner` MUST implement deterministic `serialize(mut buf)` / `deserialize(bytes)` (`0..=65535` bytes) with zero global/static mutable state so GLR forks and incremental COW edits match fresh `libtree-sitter` parses byte-for-byte.

## Workspace & Module Map

- `tools/extract_bstb.py` — Offline ABI 14/15 `parser.c` -> `.bstb` v2 extractor + Zstd compression + printable-ASCII Blood `table_data.blood` codegen + ABI 13 -> 14/15 regeneration helper.
- `tools/gen_golden_sexps.py` — Deterministic upstream `libtree-sitter` golden S-expression fixture generator.
- `tools/test_extract_bstb.py` — Extractor self-test verifying real `json` and `blood` grammars against the 112-byte `.bstb` v2 specification.
- `tools/check_core_size.py` — Manifest `caps: []`, zero-`unsafe`/zero-`nsh` hygiene, and `wasm32` DCE audit (proving minimal `bts_core` + `bts_lang_json` links 0 bytes of unreferenced languages).
- `pkg/bts_runtime` (`namespace bts_runtime`, `caps: []`, `deps: []`): Pure `caps: []` incremental GLR parser + `TSQuery` (`query_new_with_key`) + pluggable `ExternalScanner`.
- `pkg/bts_core` (`namespace bts_core`, `caps: []`, `deps: [bts_runtime, syntax]`): Frozen `types.blood` (`HighlightToken`, `FoldRange`, `TextPoint`, `TextEdit`, `HighlightSpan`), 56+2 `LanguageRegistry`, time-sliced `Highlighter`, and `normalize_folds`.
- `pkg/bts_lang_<name>` (`caps: []`): Modular per-language packages (11 Wave 1 + 12 Wave 2), bundled by `pkg/bts_wave1` and `pkg/bts_all`.

## Verification Standard

- Gate: `python tools/test_extract_bstb.py`, `blood check`, `blood lint --json pkg/` (`0` findings), `blood test --all-reaching`, `blood test --release --all-reaching`, and `python tools/check_core_size.py`.

## Releases (BloodyRelease)

Configured by `bloody-release.toml` (`version_group = "bts"`, tag `vX.Y.Z` owned by `bts_core`). Use Conventional Commits (`feat:`, `fix:`, `perf:`, `feat!:`).
