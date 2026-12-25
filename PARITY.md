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
| `json` | `pkg/bts_lang_json` | `tree-sitter/tree-sitter-json` (`v0.24.8`) | MIT | Scanner-free (ABI 14); verified by `tools/test_extract_bstb.py` | [ ] Wave 1B |
| `blood` | `pkg/bts_lang_blood` | `anomalyco/blood` (`editors/tree-sitter/`) | Apache-2.0 / MIT | 9 ext tokens + `kw_lex` (ABI 15); verified by `tools/test_extract_bstb.py` | [ ] Wave 1B |
| `wgsl` | `pkg/bts_lang_wgsl` | `szebniok/tree-sitter-wgsl` | MIT | Scanner-free; offline regenerated ABI 13 -> 14/15 via `extract_bstb.py --regenerate` | [ ] Wave 1B |
| `css` | `pkg/bts_lang_css` | `tree-sitter/tree-sitter-css` | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `javascript` | `pkg/bts_lang_javascript` | `tree-sitter/tree-sitter-javascript` | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `typescript` | `pkg/bts_lang_typescript` | `tree-sitter/tree-sitter-typescript` | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `tsx` | `pkg/bts_lang_tsx` | `tree-sitter/tree-sitter-typescript` (`tsx/`) | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `html` | `pkg/bts_lang_html` | `tree-sitter/tree-sitter-html` | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `rust` | `pkg/bts_lang_rust` | `tree-sitter/tree-sitter-rust` | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `markdown_inline` | `pkg/bts_lang_markdown_inline` | `tree-sitter-grammars/tree-sitter-markdown` (`v0.5.4`) | MIT | Pure-Blood `ExternalScanner` | [ ] Wave 1B |
| `markdown` | `pkg/bts_lang_markdown` | `tree-sitter-grammars/tree-sitter-markdown` (`v0.5.4`) | MIT | 47 ext tokens stateful GLR `ExternalScanner` | [ ] Wave 1B |

### Wave 2 (12 General-Purpose Languages — `pkg/bts_all`)

| Track | Languages | Notes | Status |
| --- | --- | --- | --- |
| Wave 2A (8) | `c`, `go`, `diff`, `toml`, `sql`, `cpp`, `kotlin`, `python` | `sql` (32,865 states) ceiling verified; `fwcd/tree-sitter-kotlin` MIT `highlights.scm` | [ ] Wave 1C |
| Wave 2B (4 + bundle) | `swift`, `bash`, `yaml` (113 ext), `c_sharp`, `pkg/bts_all` | Full GLR-serializable stateful scanners; upstream MIT `swift` `folds.scm` retained | [ ] Wave 1C |

## Explicit Permanent Exclusions

- Never depend on `../../blood/pkg/tree_sitter` directly (carries `caps: [.Random]` and closed `ScannerKind`).
- Zero dependency on `BFont`, `BSvg`, or `Tinto`.

## Wave Checklist

- [x] **Wave 0 (`REQ-01`, `REQ-02`, `REQ-03`, `REQ-04`):** Repo scaffold, frozen `bts_core/src/types.blood`, `.bstb` v2 extractor + golden S-exp generator verified on real `json` & `blood` grammars.
- [ ] **Wave 1A (`REQ-15`, `REQ-16`, `REQ-17`):** `pkg/bts_runtime` (`caps: []` + pluggable `ExternalScanner`) + `pkg/bts_core` (56+2 registry, `Highlighter`, `normalize_folds`).
- [ ] **Wave 1B (`REQ-18`, `REQ-19`, `REQ-20`):** 11 Wave 1 languages + `pkg/bts_wave1`.
- [ ] **Wave 1C (`REQ-21`, `REQ-22`):** 12 Wave 2 languages + `pkg/bts_all`.
