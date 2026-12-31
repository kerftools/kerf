# RFC 2: Ring 0 `kerf-kernel`, 25 Harvested Splicery Proofs & Non-Overlapping Verification Matrix

- **Status:** Accepted
- **Date:** 2026-12-31
- **Depends on:** [RFC 1](2026-12-31-model-and-completeness-basis.md) (`K1–K6`, `M3`, `H1–H5`)
- **Scope:** Right-sized architecture of `crates/kerf-kernel` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 deps, `~540` prod SLOC split cleanly across $\le 400$ SLOC submodules under `max_file_prod_sloc = 500`), Charon/Aeneas extraction & **25 proven `splicery-splice` Lean 4 theorems (`K3`)** calibrated via single-session `Tauten.Calibrate`, zero-ratchet `tauten.v2.toml` contract, surgical `#[cfg(kani)]` + 7 adversarial `libFuzzer` targets, **5 differential downstream-consumer suites (`H5`)**, and non-overlapping boundary exclusions.

---

## 1. Right-Sized Verification Allocation (No Speculative Proof Padding!)

A core discipline of `kerf` is assigning **each verification tool to the exact boundary where it provides non-vacuous assurance**, refusing proof theater over unvalidated parser interfaces:

1. **Ring 0 Deductive Lean 4 Proofs (`crates/kerf-kernel` $\to$ `proofs/`):**
   - Contains **exclusively** the battle-tested `splicery-splice` parallel byte-splice kernel (`K3`, `~540` prod SLOC total) and its **25 total-correctness Lean 4 theorems**.
   - **Why `span`, `automaton`, `tree_context`, and `classify` are NOT in Ring 0 Lean 4:**
     - Root `(line, col)` lookup (`K1`) is a single monotonic `LineIndex` binary search + `E0106` `\r\n` guard (no relative `compose_loc` addition proofs needed), checked exhaustively on bounded slices by `#[cfg(kani)]`.
     - True linear-time unanchored search (`K2`) delegates to vetted `regex-automata` lazy DFA / PikeVM in Ring 1 plus a tiny stack-bounded (`<= 64`) single-pass balanced-delimiter scanner, verified by `#[cfg(kani)]` + linear-step fuzzing rather than a toy prefix `AutomatonSpec`.
     - Tree-Context equality $C_G[\cdot]$ (`K4`) and Non-Trivia Token-Stream equality (`K5`) depend directly on full concrete-syntax ASTs and language-specific lexical rules (`INDENT`/`DEDENT`, Go/JS ASI newlines, heredocs, YAML `&anchor`s), where the real risk is **parser/consumer disagreement**—caught decisively by **differential conformance suites against real downstream consumers (`H5`)** and adversarial syntax-injection / token-fusion fuzzers!
   - **Future Ring-0 Admission Rule:** New Ring-0 modules and Lean 4 theorems are added **only** if a genuine pure `#![no_std]` algorithmic invariant emerges *after* the Ring-1 codecs pass differential consumer validation.

2. **Charon / Aeneas Coding Rules for `crates/kerf-kernel`:**
   - `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `external_deps = []`, `effects = []`, zero floats, zero panics.
   - Zero `#[derive(...)]` in translated modules (`Clone`, `Copy`, `PartialEq`, `Eq`, `Debug` live solely in `src/convenience.rs`, excluded via `[package.metadata.charon]`).
   - Explicit `while` loops and `match` arms (zero closures, iterator combinators, `?`, `RangeInclusive::contains`, `==` on `Option`, or `as` casts); plain integer literal caps (`16_777_216`, `4096`, `32`) with subtraction-from-cap checks (`amount > CAP - used`).

---

## 2. Clean Submodule Split of `crates/kerf-kernel` (Compact Advisory Scale Band)

Total workspace and crate SLOC figures in `kerf` are **flexible advisory scale bands, never hard total-SLOC CI gates**: real modularity is enforced by Tauten's per-function cognitive complexity (`max_cognitive_complexity = 20`), nesting depth (`max_nesting_depth = 4`), and per-file `max_file_prod_sloc = 500`. Keeping Ring 0 compact (advisory `~500–600` SLOC band) ensures `< 2 minute` Lean 4 builds and `Tauten.Calibrate` runs, and splitting `splicery-splice` (`409` SLOC + `110` SLOC `convenience.rs`) across four small submodules gives every file wide headroom below `max_file_prod_sloc = 500`:

| Module | Advisory Band | Exported Types & Pure Functions (`split = "module"`) |
| :--- | :---: | :--- |
| `src/lib.rs` | `~25` SLOC | `#![no_std]`, `#![forbid(unsafe_code)]`, `extern crate alloc`, public module exports. |
| `src/types.rs` | `~90` SLOC | `CAPTURE_BYTES = 32`, `MAX_SPLICES = 4096`, `MAX_PAYLOAD_BYTES = 16_777_216`, `MAX_CANDIDATE_BYTES = 16_777_216`, `Cut`, `Piece`, `Edit`, `Refusal`, `Rendered`. |
| `src/validate.rs` | `~170` SLOC | `same_capture`, `is_continuation`, `char_boundary`, `check_cut`, `check_edit`, `piece_len`, `replacement_len`, `insert_by_start`, `sort_by_start`, `compatible`, `check_canonical`, `prepare`. |
| `src/render.rs` | `~145` SLOC | `materialize`, `same_bytes`, `render`, `apply_at`. |
| `src/convenience.rs` | `~110` SLOC | Hand-written `Clone`, `Copy`, `PartialEq`, `Eq`, `Debug` impls (excluded from Charon translation). |

---

## 3. The 25 Required Lean 4 Theorems (`proofs/Audit.lean`, `K3`)

Every theorem is proved directly over `proofs/Extracted/KerfKernel/*.lean`, audited to depend only on `{propext, Classical.choice, Quot.sound}` (zero `sorryAx`, `Lean.ofReduceBool`, `native_decide`, `bv_decide`), and calibrated via single-session in-Lean `Tauten.Calibrate` (`runCalibrationMulti`, `failures = 0`, **`< 2 minutes`** wall clock):

1. `same_capture_spec` — 32-byte capture digest equality holds iff all 32 bytes match.
2. `char_boundary_spec` — `char_boundary B i` holds iff `i == B.len()` or `i < B.len() /\ !(0x80 <= B[i] <= 0xBF)`.
3. `check_cut_spec` — `check_cut` accepts iff capture matches, `lo <= hi <= len`, and (if `text`) both ends are UTF-8 boundaries.
4. `check_edit_spec` — `check_edit` accepts iff target and all `Piece::Copy` cuts are valid.
5. `replacement_len_spec` — computes exact sum of piece widths or refuses `PayloadTooLarge` iff `> 16_777_216`.
6. `insert_by_start_spec` — ordered insertion preserves multiset and start-offset sort invariant.
7. `sort_by_start_spec` — returns a permutation of `0..edits.len()` sorted by `target.lo`.
8. `compatible_spec` — `left.hi <= right.lo` and touching (`left.hi == right.lo`) requires both spans nonempty.
9. `check_canonical_spec` — accepts iff every adjacent pair in `order` satisfies `compatible`.
10. `isChain_iff_pairwise_disjoint` — adjacent `compatible` on start-sorted cuts is equivalent to pairwise disjointness.
11. `prepare_spec` — characterizes `Ok(order)` and every `Refusal` variant soundly.
12. `prepare_ok_iff` — `prepare` returns `Ok` iff the batch is admissible.
13. `prepare_order_perm` — accepted `order` is a permutation of `0..edits.len()`.
14. `admissible_perm` — batch admissibility is invariant under edit permutation.
15. `prepare_order_independent` — any two permutations of admissible edits yield identical canonical edit sequences and rendered bytes.
16. `materialize_spec` — concatenates `Piece`s in authored order reading every `Copy` from immutable original `B`.
17. `same_bytes_spec` — `same_bytes a b == true <-> a = b`.
18. `render_spec` — copies every untouched complement gap verbatim from `B` and places materialized replacements in canonical order; `no_change <-> bytes = B`.
19. `prepared_ready` — for `order` from `prepare`, `render` never fails with `OutOfBounds` or `Overlap` (only `CandidateTooLarge` iff output `> 16_777_216`).
20. `prepare_render` — end-to-end composition of `prepare` followed by `render`.
21. `spliced_length` — `rendered.bytes.len() + sum(target_widths) == B.len() + sum(replacement_lens)`.
22. `spliced_single` — 1-edit batch yields `B[..lo] ++ replacement ++ B[hi..]`.
23. `prepare_empty` — empty batch is always admissible.
24. `render_empty` — empty batch renders `B` unchanged with `no_change == true`.
25. `apply_at_spec` — `apply_at` replaces `width` bytes at `lo` without `lo + width` overflow or returns `None`.

---

## 4. Zero-Ratchet `tauten.v2.toml` Blueprint

```toml
[components.kerf_kernel]
match = ["kerf_kernel"]
effects = []
allowed_deps = []
external_deps = []

[components.kerf_grammars]
match = ["kerf_grammars"]
effects = []
allowed_deps = ["kerf_kernel"]
external_deps = ["regex_automata", "regex_syntax", "serde", "serde_json", "sha2", "tauten", "thiserror"]

[components.kerf_cli]
match = ["kerf_cli"]
effects = []
allowed_deps = ["kerf_kernel", "kerf_grammars"]
external_deps = ["annotate_snippets", "clap", "serde", "serde_json", "sha2", "tauten", "thiserror"]

[components.host_pure]
match = ["kerf::path_norm::**"]
effects = []
allowed_deps = ["kerf_kernel", "kerf_cli"]
external_deps = ["tauten"]

[components.kerf_bin]
match = ["kerf"]
effects = ["fs.read", "fs.write"]
allowed_deps = ["kerf_kernel", "kerf_grammars", "kerf_cli", "host_pure"]
external_deps = ["clap", "rustix", "sha2", "tauten", "thiserror"]

[components.kerf_basis_tests]
match = ["kerf_basis_tests"]
effects = []
allowed_deps = []
external_deps = ["serde", "toml", "tauten"]

[dependencies_policy]
deny = ["openssl", "openssl-sys", "native-tls", "fancy-regex", "pcre2"]

[proofs]
crate = "crates/kerf-kernel"
extracted = "proofs/Extracted"
split = "module"

[protocol]
deny_join_handle_drop = true
deny_extern_c_unwind = true

[startup]
enabled = true
strict_ambient = true
deny_test_mocks_in_prod = true

[persisted]
lock_file = "tauten-persisted.lock"
require_boundary_annotations = true
exempt_types = []

[modules]
require_component_coverage = true

[structure]
max_cognitive_complexity = 20
max_nesting_depth = 4
max_file_prod_sloc = 500
max_struct_fields = 12
max_enum_variants = 16
max_inherent_methods = 16
deny_panics = true
deny_indexing = true
allow_expect = false
```

*(Note: `[dependencies_policy].deny` is identical in `AGENTS.md` and `tauten.v2.toml`.)*

`tests/tauten-planted/` (separate non-workspace Cargo manifest) plants violations of `TAU-E001` (direct & transitive, including an attempted `std::process::Command` and `std::time::Instant`), `TAU-M002`, `TAU-M004`, `TAU-M005`, `TAU-S050`, `TAU-P002`, `TAU-R006` (dropped `AtomicFileTx`), `TAU-A020`, and `TAU-U003`, asserting exact diagnostic parity.

---

## 5. Surgical `#[cfg(kani)]`, 7 `libFuzzer` Targets & 5 Differential Consumer Suites (`H5`)

### 5.1 Surgical `#[cfg(kani)]` Harnesses (Ring 1 & `host_pure` Boundaries)
1. `kani_line_index_utf8_crlf` — proves `LineIndex::loc_at` handles UTF-8 multi-byte scalars, LF (`\n`), and CRLF (`\r\n`) deterministically and `check_no_split_crlf` rejects every cut offset strictly between `\r` and `\n` (`E0106`, $N \le 16$).
2. `kani_span_runs_monotonic` — proves `SpanRuns` virtual-to-root byte mapping on prefix-stripped containers (`> ` blockquotes, `\t` `<<-` heredocs) emits strictly disjoint, ordered, in-bounds root intervals ($N \le 16$).
3. `kani_balanced_scanner_linear_steps` — proves `.kerf`'s single-pass `balanced(open, close)` stack matcher (`depth <= 64`) inspects each input byte at most once ($O(|B|)$) without per-offset quadratic restart ($N \le 16$).
4. `kani_path_norm_root_containment` — proves `host_pure::path_norm` rejects absolute escapes, `..` traversal escaping `--root`, empty segments, and NUL bytes cleanly before Ring 3 `openat(..., O_NOFOLLOW | O_DIRECTORY)` traversal.

### 5.2 Seven Adversarial `cargo fuzz` Targets (`fuzz/fuzz_targets/`)
1. `fuzz_md` — arbitrary bytes (incl. $10^5$ unclosed backticks & nested blockquotes/tables) into `kerf_grammars::md::parse`: asserts zero panics, valid UTF-8 `[lo, hi)` bounds, `SpanRuns` containment, and linear execution time.
2. `fuzz_sh` — arbitrary bytes (nested `$(...)`, backticks, `<(...)`, unclosed quotes/heredocs) into `kerf_grammars::sh::parse`: asserts zero panics, stack depth $\le 64$, valid `argv_spans`, and root-span containment.
3. `fuzz_toml` — arbitrary bytes into `kerf_grammars::toml::parse`: asserts zero panics, valid UTF-8 spans, and 1:1 accept/value parity with Cargo's `toml` crate (`H5`).
4. `fuzz_yaml_json` — arbitrary bytes (including Billion Laughs `&a [*a, *a]` alias graphs!) into `kerf_grammars::yaml::parse`: asserts $O(n)$ memory/time (zero alias expansion), zero panics, and strict RFC 8259 parity with `serde_json` under `--json` (`H5`).
5. `fuzz_diff_classify` — arbitrary `(B_old, B_new, lang)` & targeted lexical-boundary mutations:
   - **Trivia-invariance direction:** inserting comments or non-significant whitespace at token-preserving boundaries yields `semantic_change == false`.
   - **Soundness direction (no token-fusion or ASI false negatives!):** any mutation that alters `non_trivia(lex_L(B))` — including deleting whitespace to fuse `/ *p` $\to$ `/*p`, changing `' '` $\to$ `'\n'` across JS/Go ASI boundaries (`return a` $\to$ `return\na`), or changing Python/YAML `INDENT`/`DEDENT` depth — **must** produce `semantic_change == true`!
6. `fuzz_kerf_scan_linear` — arbitrary `(kerf_pattern_src, input_bytes)` pairs (including unanchored `TODO(TODO(TODO(...` and deep unclosed `balanced(...)`): asserts compile-time totality checks (`E0301–E0305`) and linear $O(|G|\cdot|B|)$ scan time with zero quadratic retry.
7. `fuzz_splice_tree_context_injection` — arbitrary `(doc, SpliceOp, adversarial_payload)` triples across `toml`, `json`, `yaml`, `sh`, and `md` (`ReplaceNode`, `InsertChild`, `DeleteNode`): asserts `C_G(B) == C_G(B')` rejects 100% of sibling-key injections (`"\"1.0\"\nmalicious = true"`), heredoc-escape injections (`"EOF\nrm -rf ~\ncat <<EOF"`), and silent YAML `&anchor` mutations (`E0505`), while conserving 100% of untouched complement bytes on accepted edits.

### 5.3 Five Mandatory Differential Consumer Conformance Suites (`H5`, Dev/CI Gate)
Every built-in format codec is gated in CI (`tests/differential_*.rs`, dev-only dependencies/container tools—never linked into the static production `kerf` binary) against real downstream ecosystem consumers:
1. **`kerf toml` vs `toml` (`v0.8+`, Cargo's TOML 1.0 parser):** 100% accept/reject & projected JSON value parity + post-splice re-parse parity.
2. **`kerf yaml --json` vs `serde_json`:** RFC 8259 JSONTestSuite (`y_*`, `n_*`) parity + post-splice JSON tree equality outside edited hole $\square_k$.
3. **`kerf md` vs `pulldown-cmark` & CommonMark 0.31.2 / GFM spec corpus:** fence boundaries, ATX/Setext headings, GFM tables, and blockquote/list `SpanRuns` payload parity.
4. **`kerf sh` vs `bash -n` & `shfmt -tojson` (in Docker `test` image):** command word boundaries (`argv_spans`), heredoc termination (`<<EOF` vs `<<-EOF` vs `<<'EOF'`), nested `$(...)`, and post-splice AST context parity.
5. **`kerf yaml` vs `saphyr` & official YAML 1.2 Test Suite:** block/flow scalar & mapping boundaries, multi-doc `---`/`...`, and `&anchor`/`*alias` preservation.

### 5.4 Alloy 6 Executable Relational Specification (`models/relational/KerfSpliceContext.als` + `mutants/*.als`)
Before and alongside Rust implementation, [`models/relational/KerfSpliceContext.als`](../../models/relational/KerfSpliceContext.als) formalizes `kerf`'s three bounded relational/graph boundaries (`bounded-model`; Ring-0 byte-splice arithmetic `K3` is verified deductively by Splicery's 25 Lean 4 theorems in `proofs/`, not Alloy):
1. **Structural Tree-Context Equality $C_G(B) == C_G(B')$ & Ancestor-Aware YAML `&anchor` Guard (`K4`, Ring 1):** Verifies `TreeContextBlocksSiblingHeredocAndAnchorAttacks` (`UNSAT`) across `ReplaceNode`, `InsertChild`, and `DeleteNode`, proving hole-plugged context isomorphism blocks injected sibling keys, preserves enclosing heredoc delimiters, and prevents silent YAML `&anchor` rebinding (`E0505`) across direct targets, **anchored ancestors (`target.*parent` / `insertParent.*parent`)**, and `InsertChild`.
2. **Non-Trivia Token-Stream Sequence Equality (`K5`, Ring 1):** Verifies `TokenStreamEqualityPreservesExactNonTriviaSequence` (`UNSAT`), proving order-preserving bijection over `CodeOrString + SignificantNlOrIndent` preserves the exact $k$-th non-trivia `(tclass, lexeme)` sequence and rejects lex errors, defeating `/ *p` $\to$ `/*p` token fusion and JS/Go/Python ASI/indent drift.
3. **Ring-3 Host `--root` + Component-Wise `O_NOFOLLOW` Path Containment (`H1`, `E0104`/`E0105`):** Verifies `Ring3HostWalkNeverEscapesRootOrFollowsSymlink` (`UNSAT`), proving component-by-component `O_NOFOLLOW | O_DIRECTORY` resolution from `root_fd` never traverses an intermediate or leaf symlink and resolves strictly to a `RegularFile` inside `--root`.
4. **`TAU-A105` Two-Law Calibration (`models/relational/mutants/M01..M16_*.als`):** Zero inline `Mutant_*` predicates in `KerfSpliceContext.als`; calibrated by 2 `HappyPath*` witnesses (`SAT`), `3/3` `fact`-stripped Non-Tautology Probes (`SAT`), and **16 true single-line perturbation mutants** (`M01..M16_*.als`, including `M01` anchored-ancestor bypass and `M02` `InsertChild`-under-anchor bypass — all `16/16` `SAT` running the byte-identical `assert <Inv>`).

### 5.5 Explicit Non-Overlap Exclusions (Why No TLA+/TLC or Loom)
- **No TLA+ / TLC:** `kerf` has zero background daemons and zero cross-process lock protocols (`AtomicFileTx` single-file power-loss durability is verified via `#[tauten::must_finish]` + `MemFs::explore_cuts`).
- **No Loom:** `kerf` is single-threaded deterministic streaming with `#![forbid(unsafe_code)]` and zero lock-free `Atomic*` CAS loops.
