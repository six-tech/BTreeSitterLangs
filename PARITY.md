# BTreeSitterLangs — Parity & Provenance Ledger

Pure-Blood (`caps: []`, zero `unsafe`, zero FFI) pluggable incremental GLR Tree-sitter runtime (`pkg/bts_runtime`), unified 56+2 language registry/highlighter/folder (`pkg/bts_core`), and 23 modular grammar packages (`pkg/bts_lang_*`, `pkg/bts_wave1`, `pkg/bts_all`) replacing legacy `syntect`, `two-face`, and C `onig_sys`.

## Runtime & Core Provenance

| Component | Source / Reference | Version / Pin | License | Role |
| --- | --- | --- | --- | --- |
| `pkg/bts_runtime` | Adapted from `anomalyco/blood` (`pkg/tree_sitter`) | Blood `0.0.22` | Apache-2.0 / MIT | Pure `caps: []` runtime with open `ExternalScanner` dispatch & `SipKey`-seeded `Query` (removes `.Random` cap and closed `ScannerKind`) |
| `syntax` (`.Blood` dep) | `anomalyco/blood` (`pkg/syntax`) | Blood `0.0.22` | Apache-2.0 / MIT | Zero-cost fallback line lexer for unregistered languages |
| `tools/extract_bstb.py` | Clean-room `.bstb` v2 extractor targeting Blood `0.0.22` `table.blood` | `0.1.0` | MIT / Apache-2.0 | Offline ABI 14/15 `parser.c` -> Zstd Base64 `table_data.blood` codegen + ABI 13 -> 14/15 regen |
| `tools/gen_golden_sexps.py` | Offline `libtree-sitter` oracle (`py-tree-sitter` 0.25.2 + Clang) | `0.1.0` | MIT / Apache-2.0 | Deterministic upstream S-expression golden fixture generation |

## 23-Language Grammar Provenance & Wave Plan

All 23 languages ship MIT-authored `folds.scm` (retaining upstream MIT `swift` `folds.scm`) and verify byte-for-byte S-expression equality against upstream `libtree-sitter`.

### Wave 1 (11 Studio / Core Languages — `pkg/bts_wave1`)

| Language | Package | Upstream Grammar | License | Scanner / Notes | Status |
| --- | --- | --- | --- | --- | --- |
| `json` | `pkg/bts_lang_json` | `tree-sitter/tree-sitter-json` (`v0.24.8` / `ee35a6e`) | MIT | Scanner-free (ABI 14, 1,172 B zstd); MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `blood` | `pkg/bts_lang_blood` | `anomalyco/blood` (`editors/tree-sitter/` @ `94f5591d`) | Apache-2.0 / MIT | 9 ext stateless + `kw_lex` (ABI 15, 121,199 B zstd); MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `wgsl` | `pkg/bts_lang_wgsl` | `szebniok/tree-sitter-wgsl` (`40259f3c`) | MIT | 1 ext nested `/* */` scanner; regenerated offline ABI 13 -> 14 (10,093 B zstd); upstream MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `css` | `pkg/bts_lang_css` | `tree-sitter/tree-sitter-css` (`v0.25.0` / `dda5cfc`) | MIT | 3 ext stateless scanner (ABI 15, 13,155 B zstd); MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `javascript` | `pkg/bts_lang_javascript` | `tree-sitter/tree-sitter-javascript` (`v0.25.0` / `44c892e`) | MIT | 8 ext stateless scanner (ABI 15, 35,565 B zstd); MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `typescript` | `pkg/bts_lang_typescript` | `tree-sitter/tree-sitter-typescript` (`v0.23.2` / `f975a62`) | MIT | 10 ext stateless scanner (ABI 14, 100,210 B zstd); combined JS+TS `highlights.scm` + MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `tsx` | `pkg/bts_lang_tsx` | `tree-sitter/tree-sitter-typescript` (`v0.23.2` / `f975a62`, `tsx/`) | MIT | 10 ext stateless scanner (ABI 14, 102,677 B zstd); combined JS+TS+JSX `highlights.scm` + MIT `folds.scm`; 4/4 tests pass | [x] Wave 1B |
| `html` | `pkg/bts_lang_html` | `tree-sitter/tree-sitter-html` (`v0.23.2` / `5a5ca85`) | MIT | 9 ext stateful tag-stack scanner (`<= 1024 B`, ABI 14, 2,524 B zstd); MIT `folds.scm`; 5/5 tests pass | [x] Wave 1B |
| `rust` | `pkg/bts_lang_rust` | `tree-sitter/tree-sitter-rust` (`v0.24.2` / `77a3747`) | MIT | 11 ext stateful raw-hash scanner (`1 B`, ABI 15, 83,158 B zstd); MIT `folds.scm`; 5/5 tests pass | [x] Wave 1B |
| `markdown_inline` | `pkg/bts_lang_markdown_inline` | `tree-sitter-grammars/tree-sitter-markdown` (`v0.5.4` / `41ff24a`) | MIT | 15 ext stateful GLR scanner (`4 B`, ABI 15, 36,410 B zstd); MIT `folds.scm`; 5/5 tests pass | [x] Wave 1B |
| `markdown` | `pkg/bts_lang_markdown` | `tree-sitter-grammars/tree-sitter-markdown` (`v0.5.4` / `41ff24a`) | MIT | 47 ext stateful GLR block scanner (`<= 259 B`, ABI 15, 33,025 B zstd); MIT `folds.scm`; 5/5 tests pass | [x] Wave 1B |

### Wave 2 (12 General-Purpose Languages — `pkg/bts_all`)

| Language | Package | Upstream Grammar | License | Scanner / Notes | Status |
| --- | --- | --- | --- | --- | --- |
| `c` | `pkg/bts_lang_c` | `tree-sitter/tree-sitter-c` (`v0.24.2` / `b780e47f`) | MIT | Scanner-free (ABI 15, 49,472 B zstd); MIT `folds.scm`; 3/3 tests pass | [x] Wave 1C |
| `go` | `pkg/bts_lang_go` | `tree-sitter/tree-sitter-go` (`v0.25.0` / `1547678a`) | MIT | Scanner-free (ABI 15, 30,314 B zstd); MIT `folds.scm`; 3/3 tests pass | [x] Wave 1C |
| `diff` | `pkg/bts_lang_diff` | `tree-sitter-grammars/tree-sitter-diff` (`v0.2.0` / `ada384ac`) | MIT | Scanner-free (ABI 15, 5,015 B zstd); MIT `folds.scm`; 3/3 tests pass | [x] Wave 1C |
| `toml` | `pkg/bts_lang_toml` | `tree-sitter-grammars/tree-sitter-toml` (`v0.7.0` / `64b56832`) | MIT | 5 ext stateless scanner (ABI 14, 4,136 B zstd); MIT `folds.scm`; 3/3 tests pass | [x] Wave 1C |
| `sql` | `pkg/bts_lang_sql` | `DerekStride/tree-sitter-sql` `gh-pages` (`v0.3.13` / `df94628d`) | MIT | 3 ext stateful dollar-quote scanner (`<= 1024 B`, ABI 15, 32,865 states, 503,643 B zstd); fits stock ceilings; MIT `folds.scm`; 4/4 tests pass | [x] Wave 1C |
| `cpp` | `pkg/bts_lang_cpp` | `tree-sitter/tree-sitter-cpp` (`v0.23.4` / `f41e1a04`) | MIT | 2 ext stateful raw-string scanner (`<= 64 B`, ABI 14, 177,953 B zstd); combined C+C++ MIT `highlights.scm` + MIT `folds.scm`; 4/4 tests pass | [x] Wave 1C |
| `kotlin` | `pkg/bts_lang_kotlin` | `tree-sitter-grammars/tree-sitter-kotlin` (`v1.1.0` / `77dd60ea`) + `fwcd/tree-sitter-kotlin` (`d6af96d2`) | MIT | 11 ext stateless scanner (ABI 14, 179,557 B zstd); adapted MIT `highlights.scm` + MIT `folds.scm`; 3/3 tests pass | [x] Wave 1C |
| `python` | `pkg/bts_lang_python` | `tree-sitter/tree-sitter-python` (`v0.25.0` / `293fdc02`) | MIT | 12 ext stateful indent/delimiter/f-string scanner (`<= 1024 B`, ABI 15, 49,409 B zstd); MIT `folds.scm`; 4/4 tests pass | [x] Wave 1C |
| `swift` | `pkg/bts_lang_swift` | `alex-pinkus/tree-sitter-swift` (`0.7.4-with-generated-files` / `82bb3a53`) | MIT | 34 ext stateful raw-string/operator/directive scanner (`4 B`, ABI 14, 232,710 B zstd); upstream MIT `folds.scm`; 6/6 tests pass | [x] Wave 1C |
| `bash` | `pkg/bts_lang_bash` | `tree-sitter/tree-sitter-bash` (`v0.25.1` / `a06c2e44`) | MIT | 29 ext stateful heredoc/extglob/regex/expansion scanner (`<= 65,535 B`, ABI 15, 127,978 B zstd); MIT `folds.scm`; 6/6 tests pass | [x] Wave 1C |
| `yaml` | `pkg/bts_lang_yaml` | `tree-sitter-grammars/tree-sitter-yaml` (`v0.7.2` / `77080264`) | MIT | 113 ext stateful indent-stack/block-scalar/core-schema scanner (`<= 65,535 B`, ABI 14, 22,421 B zstd); MIT `folds.scm`; 6/6 tests pass | [x] Wave 1C |
| `c_sharp` | `pkg/bts_lang_c_sharp` | `tree-sitter/tree-sitter-c-sharp` (`v0.25.1` / `5d0a9d99`) | MIT | 35 ext stateful interp/raw-string/preproc/lambda/generic scanner (`1,533 B`, ABI 15, 200,395 B zstd); MIT `folds.scm`; 6/6 tests pass | [x] Wave 1C |
| `all (23)` | `pkg/bts_all` | Wave 1 (11) + Wave 2A (8) + Wave 2B (4) | MIT / Apache-2.0 | Lazy 23-language bundle (`register_all` / `new_all_registry`, `caps: []`); 4/4 end-to-end tests pass across all 23 languages | [x] Wave 1C |

## Explicit Permanent Exclusions

- Never depend on `../../blood/pkg/tree_sitter` directly (carries `caps: [.Random]` and closed `ScannerKind`).
- Zero dependency on `BFont`, `BSvg`, or `Tinto`.

## Wave Checklist

- [x] **Wave 0 (`REQ-01`, `REQ-02`, `REQ-03`, `REQ-04`):** Repo scaffold, frozen `bts_core/src/types.blood`, `.bstb` v2 extractor + golden S-exp generator verified on real `json` & `blood` grammars.
- [x] **Wave 1A (`REQ-15`, `REQ-16`, `REQ-17`):** `pkg/bts_runtime` (`caps: []` + pluggable `ExternalScanner`) + `pkg/bts_core` (56+2 registry, `Highlighter`, `normalize_folds`).
- [x] **Wave 1B (`REQ-18`, `REQ-19`, `REQ-20`):** 11 Wave 1 languages + `pkg/bts_wave1`.
- [x] **Wave 1C (`REQ-21`, `REQ-22`):** 12 Wave 2 languages + `pkg/bts_all`.
