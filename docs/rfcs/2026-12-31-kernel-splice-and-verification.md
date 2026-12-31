# RFC 2: Ring 0 `kerf-kernel`, Harvested Splicery Proofs & Non-Overlapping Verification Matrix

- **Status:** Accepted
- **Date:** 2026-12-31
- **Depends on:** [RFC 1](2026-12-31-model-and-completeness-basis.md) (`K1–K6`, `M3`)
- **Scope:** Exact architecture of `crates/kerf-kernel` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 deps, `~1,800` prod SLOC across 4 pure calculi), Charon/Aeneas extraction & **40 Lean 4 headline theorems** (`< 2 min` single-session `Tauten.Calibrate`), zero-ratchet `tauten.v2.toml` contract, surgical `#[cfg(kani)]` + 7 `libFuzzer` targets, and non-overlapping boundary exclusions.

---

## 1. Ring 0 Design Rules (`crates/kerf-kernel`)

`crates/kerf-kernel` holds **every pure decision calculus** of `kerf`. It compiles with `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero Cargo dependencies (`external_deps = []`), zero floats, zero panics, and `effects = []`.

To translate cleanly through Charon + Aeneas (`cargo tauten proofs extract`, `split = "module"`) without emitting unmodeled external axioms:

1. **No derives in translated modules:** `Clone`, `Copy`, `PartialEq`, `Eq`, and `Debug` implementations live exclusively in `src/convenience.rs`, excluded via `[package.metadata.charon]`.
2. **Explicit loops & `match`:** Zero closures, zero iterator combinators, zero `?` operator, zero `RangeInclusive::contains`, zero `==`/`!=` on `Option`, and zero `as` casts.
3. **Literal caps & subtraction bounds:** Constants are plain integer literals (`16_777_216`, `4096`, `1024`, `64`), and capacity checks always take the overflow-free form `amount > CAP - used`.
4. **Namespace hygiene:** No parameter or local variable shadows a module name (`span`, `automaton`, `splice`, `classify`, `convenience`) or Lean keyword (`given`, `name`, `end`, `where`, `match`).

---

## 2. The Four Pure Ring-0 Calculi (`~1,800` SLOC)

### 2.1 `span.rs` (`~280` SLOC) — Sub-Slice Coordinate & Boundary Calculus (`K1`)

```rust
pub struct Span {
    pub lo: usize,
    pub hi: usize,
}

/// 1-based line and 1-based UTF-8 scalar column in a root byte buffer.
pub struct Loc {
    pub line: u32,
    pub col: u32,
}

/// Root-buffer anchor for a sub-slice `B[span.lo .. span.hi]`.
pub struct SliceAnchor {
    pub span: Span,
    pub base_loc: Loc,
}
```

- `is_continuation(byte: u8) -> bool` (`byte >= 0x80 && byte <= 0xBF`) and `char_boundary(input: &[u8], i: usize) -> bool`.
- `loc_at(input: &[u8], offset: usize) -> Option<Loc>`: scans `input[..offset]` in $O(n)$ (with Ring 1 caching monotonic line-start tables and checked against `loc_at`), advancing `line += 1, col = 1` on `\n` and incrementing `col += 1` on every non-continuation byte other than `\r` immediately preceding `\n` (or treating `\r` uniformly as 1 scalar column before `\n` reset—pinned identically across `loc_at` and `compose_loc`).
- `lift_span(anchor: &SliceAnchor, rel: &Span) -> Option<Span>`: checks `rel.lo <= rel.hi` and `rel.hi <= anchor.span.hi - anchor.span.lo`, returning `Span { lo: anchor.span.lo + rel.lo, hi: anchor.span.lo + rel.hi }`.
- `compose_loc(base: &Loc, rel: &Loc) -> Option<Loc>`: validates `base.line >= 1 && base.col >= 1 && rel.line >= 1 && rel.col >= 1`; when `rel.line == 1`, returns `(base.line, base.col + (rel.col - 1))` (checked `u32`); when `rel.line > 1`, returns `(base.line + (rel.line - 1), rel.col)` (checked `u32`).
- `compose_anchor(outer: &SliceAnchor, inner: &SliceAnchor) -> Option<SliceAnchor>`: associative anchor composition for nested `--in` lenses.

### 2.2 `automaton.rs` (`~480` SLOC) — Static Totality Checker & Bounded-Stack Runner (`K2`)

```rust
pub const MAX_STACK_DEPTH: usize = 64;
pub const MAX_GRAMMAR_STATES: usize = 1024;
pub const MAX_CAPTURE_SLOTS: usize = 32;
pub const MAX_INPUT_BYTES: usize = 16_777_216;

pub enum StackOp {
    None,
    Push { tag: u16, width: u16 },
    PopMatch { tag: u16, min_exact: bool },
}

pub struct Transition {
    pub byte_lo: u8,
    pub byte_hi: u8,
    pub consume: bool,
    pub stack_op: StackOp,
    pub capture_slot: Option<u8>,
    pub next_state: usize,
}

pub struct StateDef {
    pub accepting: bool,
    pub transitions: Vec<Transition>,
}

pub struct AutomatonSpec {
    pub start_state: usize,
    pub states: Vec<StateDef>,
}

pub enum GrammarRefusal {
    EmptyStates,
    InvalidStateTarget,
    InvalidCaptureSlot,
    AmbiguousBranch,
    NullableCycle,
    StackDepthExceeded,
}
```

- `check_totality(spec: &AutomatonSpec) -> Result<(), GrammarRefusal>`:
  1. Verifies `1 <= spec.states.len() <= MAX_GRAMMAR_STATES` and `spec.start_state < spec.states.len()`.
  2. Verifies every `Transition` has `byte_lo <= byte_hi`, `next_state < spec.states.len()`, and `capture_slot < MAX_CAPTURE_SLOTS`.
  3. Verifies **branch determinism**: within any `StateDef`, distinct transitions have strictly disjoint `[byte_lo, byte_hi]` intervals (and at most one `consume == false` epsilon edge when no consuming edge overlaps, or disjoint guarded lookahead).
  4. Verifies **epsilon acyclicity (`NullableCycle` refusal)**: topological rank assignment over `consume == false` edges guarantees every non-consuming chain terminates in $< |G|$ steps before consuming a byte.
  5. Verifies **static stack bound** (plus runtime guard `depth < MAX_STACK_DEPTH` on dynamically repeated balanced delimiters, failing closed rather than overflowing).
- `fence_closes(open_tag: u16, open_width: u16, close_tag: u16, close_width: u16, exact: bool) -> bool`: proves CommonMark fence width closure (`close_tag == open_tag && (if exact { close_width == open_width } else { close_width >= open_width })`).
- `run_bounded(spec: &AutomatonSpec, input: &[u8]) -> Result<Vec<MatchRecord>, RunRefusal>`: executes with explicit step fuel derived from `spec.states.len() * (input.len() + 1)`—and Lean proves the fuel guard is **never exhausted** on any `check_totality`-accepted `AutomatonSpec`!

### 2.3 `splice.rs` (`~680` SLOC) — Harvested `splicery-splice` (`K3`) + Sibling Shift Bijection (`K4`)

Harvests `splicery-splice`'s exact types and functions (`CAPTURE_BYTES = 32`, `MAX_SPLICES = 4096`, `MAX_PAYLOAD_BYTES = 16_777_216`, `MAX_CANDIDATE_BYTES = 16_777_216`, `Cut`, `Piece`, `Edit`, `Refusal`, `Rendered`, `same_capture`, `is_continuation`, `char_boundary`, `check_cut`, `check_edit`, `piece_len`, `replacement_len`, `insert_by_start`, `sort_by_start`, `compatible`, `check_canonical`, `prepare`, `materialize`, `same_bytes`, `render`, `apply_at`) and extends `Rendered` / `splice.rs` with the **`K4` Sibling-Conservation Calculus**:

```rust
/// Canonical pre- and post-splice byte coordinates for one applied edit.
pub struct EditedSpan {
    pub orig: Span,
    pub post: Span,
}

/// Grammar-lowered summary of a parsed sibling node outside edited targets.
pub struct TaggedSpan {
    pub span: Span,
    pub kind_tag: u32,
    pub value_digest: [u8; CAPTURE_BYTES],
}

pub enum SiblingRefusal {
    OverlapsEditedTarget,
    CoordinateOverflow,
    CountMismatch,
    SpanDrift,
    KindMismatch,
    ValueDrift,
}
```

- `shift_complement_span(edits: &[EditedSpan], u: &Span) -> Result<Span, SiblingRefusal>`: for canonical `edits` from `render`, checks that `u` is strictly disjoint from every `edits[k].orig` (`u.hi <= edits[k].orig.lo` or `u.lo >= edits[k].orig.hi`) and shifts `[u.lo, u.hi)` by the exact cumulative net delta of all `k` with `edits[k].orig.hi <= u.lo` (written via non-negative cursor tracking so `usize` arithmetic never wraps through signed deltas!).
- `check_sibling_bijection(pre: &[TaggedSpan], post: &[TaggedSpan], edits: &[EditedSpan]) -> Result<(), SiblingRefusal>`: verifies `pre.len() == post.len()` and for each `j` in `0..pre.len()`, `shift_complement_span(edits, &pre[j].span) == Ok(post[j].span)`, `pre[j].kind_tag == post[j].kind_tag`, and `same_capture(&pre[j].value_digest, &post[j].value_digest)`.

### 2.4 `classify.rs` (`~360` SLOC) — Full-Blob Token-Partition Diff Intersection (`K5`)

```rust
pub enum TokenClass {
    Code,
    StringLit,
    Comment,
    Whitespace,
    Unknown,
}

pub struct TokenSpan {
    pub lo: usize,
    pub hi: usize,
    pub class: TokenClass,
}

pub struct ClassCounts {
    pub code: usize,
    pub string_lit: usize,
    pub comment: usize,
    pub whitespace: usize,
    pub unknown: usize,
    pub semantic_change: bool,
}
```

- `check_partition(blob_len: usize, tokens: &[TokenSpan]) -> bool`: returns `true` iff `blob_len == 0 && tokens.is_empty()`, or `tokens[0].lo == 0`, `tokens[last].hi == blob_len`, every `lo < hi`, and `tokens[k].hi == tokens[k + 1].lo`.
- `check_disjoint_sorted(blob_len: usize, ranges: &[Span]) -> bool`: verifies sorted non-overlapping changed byte intervals within `0..blob_len`.
- `intersect_changes(blob_len: usize, tokens: &[TokenSpan], changes: &[Span]) -> Result<ClassCounts, ClassifyRefusal>`: two-pointer $O(|T| + |C|)$ sweep accumulating exact overlap byte counts `[max(t.lo, c.lo), min(t.hi, c.hi))` per `TokenClass`, setting `semantic_change = !(code == 0 && string_lit == 0 && unknown == 0)`.
- `combine_verdicts(old_c: &ClassCounts, new_c: &ClassCounts) -> Result<ClassCounts, ClassifyRefusal>`: checked sum across both full blobs so **pure code deletions** (`old_c.code > 0, new_c.code == 0`) and **pure code additions** (`old_c.code == 0, new_c.code > 0`) both yield `semantic_change == true`!

---

## 3. All 40 Required Lean 4 Headline Theorems (`proofs/Audit.lean`)

Every theorem is proved directly over `proofs/Extracted/KerfKernel/*.lean`, audited to use only `{propext, Classical.choice, Quot.sound}` (zero `sorryAx`, `Lean.ofReduceBool`, `native_decide`, `bv_decide`), and calibrated via single-session `Tauten.Calibrate` (`runCalibrationMulti`, `failures = 0`, **`< 2 minutes`** wall clock):

### Group A — Harvested `splicery-splice` Theorems (`K3`, 25 Theorems)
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

### Group B — Span-Composition Theorems (`K1`, `proofs/Kernel/Span.lean`, 4 Theorems)
26. `lift_span_bounds` — `lift_span anchor rel = Some r -> anchor.lo <= r.lo /\ r.lo <= r.hi /\ r.hi <= anchor.hi`.
27. `lift_span_slice_eq` — for valid `anchor` in `B`, `B[r.lo..r.hi] = (B[anchor.lo..anchor.hi])[rel.lo..rel.hi]`.
28. `lift_span_functorial` — identity (`lift_span id_anchor s = Some s`) and associativity (`compose_anchor` commutes with two-step `lift_span`).
29. `compose_loc_eq_root_loc` — for valid UTF-8 `B`, `base = loc_at(B, p.lo)` and `rel = loc_at(B[p.lo..p.hi], off)` imply `compose_loc base rel = loc_at(B, p.lo + off)`.

### Group C — Linear-Time Automaton & Fence-Stack Theorems (`K2`, `proofs/Kernel/Automaton.lean`, 4 Theorems)
30. `check_totality_sound` — `check_totality spec = Ok ()` iff all target states/slots are in-bounds, branch intervals are pairwise disjoint, and epsilon edges form a strict DAG.
31. `step_deterministic_and_decreases_measure` — every valid step from an admitted `AutomatonSpec` is deterministic and strictly decreases $\mu(i, \text{eps\_rank}) = (|B| - i) \cdot (|G| + 1) + \text{rank}(q)$.
32. `run_bounded_total_linear` — on any `check_totality`-accepted `spec` and `B` (`|B| <= 16 MiB`), `run_bounded` never exhausts step fuel, maintains `stack.len() <= 64`, and emits only spans `0 <= lo <= hi <= B.len()`.
33. `fence_closes_iff_width_ge` — an outer delimiter frame of width $w_{\text{open}}$ (`exact = false`) is never popped by an inner delimiter of width $w_{\text{close}} < w_{\text{open}}$.

### Group D — `PutGet` Sibling-Conservation Theorems (`K4`, `proofs/Kernel/Sibling.lean`, 3 Theorems)
34. `shift_preserves_width_and_bytes` — for any complement span `u` disjoint from canonical `edits`, `shift_complement_span` yields `u'` with `u'.hi - u'.lo == u.hi - u.lo` and `rendered.bytes[u'.lo..u'.hi] == B[u.lo..u.hi]`.
35. `shift_strictly_monotone_injective` — `u1.hi <= u2.lo` on complement spans implies `shift(u1).hi <= shift(u2).lo` (strictly order-preserving injection).
36. `check_sibling_bijection_iff` — `check_sibling_bijection pre post edits = Ok ()` iff `post` has the exact same cardinality as `pre` and every `post[j]` equals `(shift(pre[j].span), pre[j].kind_tag, pre[j].value_digest)` (zero injected or mutated siblings).

### Group E — Full-Blob Diff Classification Theorems (`K5`, `proofs/Kernel/Classify.lean`, 4 Theorems)
37. `check_partition_covers_exact` — `check_partition len tokens == true` iff `tokens` partitions `[0, len)` into nonempty contiguous pairwise-disjoint intervals.
38. `intersect_conserves_changed_bytes` — for valid partition `tokens` and canonical `changes`, `code + string_lit + comment + whitespace + unknown == sum_{c in changes} (c.hi - c.lo)`.
39. `semantic_false_iff_only_trivia` — `combine_verdicts(old_c, new_c)` sets `semantic_change == false` iff `old_c.code == 0 /\ old_c.string_lit == 0 /\ old_c.unknown == 0 /\ new_c.code == 0 /\ new_c.string_lit == 0 /\ new_c.unknown == 0`.
40. `unknown_fallback_fails_closed` — any non-empty changed range intersecting `TokenClass::Unknown` forces `semantic_change == true`.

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
external_deps = ["serde", "serde_json", "sha2", "tauten", "thiserror"]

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

`tests/tauten-planted/` (separate non-workspace Cargo manifest) plants violations of `TAU-E001` (direct & transitive, including an attempted `std::process::Command` and `std::time::Instant`), `TAU-M002`, `TAU-M004`, `TAU-M005`, `TAU-S050`, `TAU-P002`, `TAU-R006` (dropped `AtomicFileTx`), `TAU-A020`, and `TAU-U003`, asserting exact diagnostic parity.

---

## 5. Surgical `#[cfg(kani)]`, 7 `libFuzzer` Targets & Non-Overlap Exclusions

### 5.1 Surgical `#[cfg(kani)]` Harnesses (Ring 1 & Ring 3 Boundaries)
1. `kani_utf8_line_index_parity` — proves Ring 1's fast monotonic `LineIndex::loc_at` agrees 1:1 with Ring 0's `kerf_kernel::span::loc_at` across all bounded UTF-8 & `\r\n`/`\n` byte slices ($N \le 16$).
2. `kani_lexer_partition_exact` — proves every built-in full-blob language lexer (`diff --classify`) produces a gap-free exact partition (`check_partition(B.len(), &tokens) == true`) on arbitrary bounded byte sequences ($N \le 12$).
3. `kani_kerf_compiler_totality` — proves Ring 1's `.kerf` AST $\to$ `AutomatonSpec` lowerer never emits out-of-bounds state transitions or panics.
4. `kani_path_norm_no_parent_escape` — proves `host_pure::path_norm` splits `(parent_dir, basename)` cleanly without NUL bytes or trailing-slash confusion.

### 5.2 Seven Adversarial `cargo fuzz` Targets (`fuzz/fuzz_targets/`)
1. `fuzz_md` — arbitrary bytes into `kerf_grammars::md::parse`: asserts zero panics, all emitted spans `0 <= lo <= hi <= B.len()` on UTF-8 boundaries, and linear step bound.
2. `fuzz_sh` — arbitrary bytes (nested `$(...)`, backticks, unclosed heredocs) into `kerf_grammars::sh::parse`: asserts zero panics, stack depth $\le 64$, and root-span containment.
3. `fuzz_toml` — arbitrary bytes into `kerf_grammars::toml::parse` + differential value agreement on valid documents.
4. `fuzz_yaml_json` — arbitrary bytes (including deeply chained `&a [*a, *a]` alias graphs!) into `kerf_grammars::yaml::parse`: asserts $O(n)$ memory/time (zero alias expansion) and zero panics.
5. `fuzz_diff_classify` — arbitrary `(B_old, B_new, lang)` triples: asserts `check_partition == true`, exact changed-byte conservation, and `semantic_change == false` under whitespace/comment-only mutations.
6. `fuzz_kerf_grammar_redos` — arbitrary `(grammar_src, input_bytes)` pairs: compiles `.kerf` grammar and asserts that every accepted grammar finishes within `states * (input.len() + 1)` transitions (zero ReDoS!).
7. `fuzz_splice_putget_injection` — arbitrary `(doc, target_node, malicious_replacement)` triples across `toml`, `yaml`, `json`, `sh`, `md`: asserts `PutGet` + `check_sibling_bijection` rejects 100% of sibling-injecting or syntax-breaking replacements while conserving 100% of complement bytes on accepted edits.

### 5.3 Explicit Non-Overlap Exclusions (Why No TLA+/TLC, Alloy, or Loom)
- **No TLA+ / TLC:** `kerf` has zero long-lived background daemons, zero multi-file `flock` protocols, and zero cross-process shared mutable indexes. Single-file atomic replacement (`temp + fsync + O_NOFOLLOW verify + renameat + fsync(dir)`) is verified exhaustively by `#[tauten::must_finish]` `AtomicFileTx` + `MemFs::explore_cuts` crash-cut replay against `RealFs`.
- **No Alloy 6:** `kerf` is a stateless syntactic lens with zero relational database or open-schema citation graph (graph reasoning lives in `tally` and `duckdb`).
- **No Loom:** `kerf` is single-threaded deterministic batch streaming with zero `unsafe` or lock-free `Atomic*` CAS loops.
