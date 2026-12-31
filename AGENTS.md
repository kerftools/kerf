> **`kerf` is a pure, linear-time, span-indexed parsing and byte-splicing lens CLI that maps concrete-syntax files (Markdown, Bash, TOML, YAML, Unified Diffs, and declarative $O(n)$ micro-grammars) to schema-locked streaming JSONL carrying exact root-file `collet.loc.v1` and `[lo, hi)` byte spans — and applies digest-verified, comment-preserving, `PutGet`-checked parallel byte splices back to disk with zero query DSL and zero `net`/`process`/`clock` authority.**

# AGENTS.md — Working Agreements & Iron Laws for `kerf`

Read this file, the [RFC Registry](docs/rfcs/README.md), and [The Living Model](docs/model/README.md) before modifying anything. `kerf` is a compact (`~9,500` prod Rust SLOC), formally verified machine-plane ($\mathcal{M}$) lens built to stay permanently linear-time, `Files`-only, and immune to query-DSL or TUI bloat.

---

## 1. The Five Iron Laws (Non-Negotiable)

### Iron Law 1 — NO "Accept RFCs by Default" & Mandatory Basis Irredundancy
- **No agent may mark an RFC `Accepted` unilaterally.** Every new RFC, CLI subcommand, CLI flag, persisted JSONL schema, or Ring-0 kernel calculus change requires **explicit owner sign-off**.
- **Basis Admission Gate:** Any proposed command or mode must name a concrete failing workflow in [`docs/basis/tasks.toml`](docs/basis/tasks.toml) (`T01–T24`) that it moves from `FAIL` $\to$ `PASS` at $k \le 3$ (under Collet closures **C1–C5**) **and** pass the `tests/basis.rs` **deletion-irredundancy check** (removing any owned `kerf_*` tool must break $\ge 1$ task in `T01–T24`).
- If `jq`, `duckdb`, Collet (`seam`, `stride pick`, `reel`), `strop`, `tally`, `rg`/`fd`/`sd`, or shell `/dev/fd/*` redirection already composes with `kerf` in $k \le 3$ stages, **refuse the feature**.

### Iron Law 2 — Reject the Codomain Fallacy; Zero Query DSL, Zero TUI, Zero Heuristics
- **Grammar $G$ precedes Schema $S(G)$:** Never implement `"Unstructured Bytes + Desired Output Schema → Values"` extraction or heuristic guessing. Every parser is defined by a concrete total grammar $G$ that deterministically derives its `draft-2020-12` JSON Schema $S(G)$ via `kerf schema`.
- **Zero embedded query language:** Never add JMESPath, JSONPath, jq-lite, SQL-lite, or custom `--filter expr` evaluators inside `kerf`. `--select` on `kerf md` and `kerf toml` selects coarse structural node families only; predicate filtering and reshaping belong permanently to `jq` and `duckdb`.
- **Zero TUI / zero PTY:** `kerf` is a pure $\mathcal{M}$-plane codec and never opens `/dev/tty` or renders alternate-screen views, preserving Collet $\mathcal{B}_2$'s `|Tier 1| = 4` interactive TTY theorem.

### Iron Law 3 — Permanent Minimal Physical Authority (`Files`-Only) & Static Linear Time
- **Zero `"net"`, zero `"process"`, zero `"clock"`, zero `"unsafe"` workspace-wide:**
  - `#![forbid(unsafe_code)]` on **every** crate in the workspace (`kerf-kernel`, `kerf-grammars`, `kerf-cli`, `kerf`, `kerf-basis-tests`).
  - `kerf` **never spawns child processes** (not `/usr/bin/git`, not `sh`, not external tree-sitter CLIs). `kerf diff --classify` takes full blobs via `--old`/`--new` or `--old-dir`/`--new-dir` through `FsRead` (including shell `/dev/fd/*` process substitutions) and refuses hunk-only `--classify` streams fail-closed (`E0402`).
  - `kerf` **never reads a clock**—timeouts are never a substitute for static $O(|G|\cdot|B|)$ complexity proofs (`K2`).
- **No backtracking regexes or PEGs:** Never depend on `fancy-regex`, `pcre2`, `pest`, or unbounded recursive combinators. Every built-in codec and admitted `.kerf` grammar executes in $O(|G|\cdot|B|)$ time with delimiter stack depth $\le 64$.

### Iron Law 4 — Zero-Ratchet Tauten v2.11 Discipline
- **Zero debt, zero ratchets, zero baselines.** Never create `tauten-structure-ratchet.toml`, `tauten-modules-ratchet.toml`, or `tauten-baseline.json`. Never widen an `effects` budget or `external_deps` allowlist to silence a violation.
- Pin `ghcr.io/tauten-dev/tauten-cli:v2.11.1` and `ghcr.io/tauten-dev/tauten-lean:v2.11.1` by immutable digest in Dockerfiles.
- `[dependencies_policy] deny = ["openssl", "openssl-sys", "native-tls"]` — static Linux x86_64 `musl` binary only (`PLATFORM-LINUX-X64`).
- No `unwrap`, `expect`, `panic!`, slice indexing `s[i]`, unchecked arithmetic, wildcard arms over internal enums, `todo!`, `dbg!`, or `#[allow]` outside tests (`overflow-checks = true` in release). Rare non-kernel lint exceptions must use `#[expect(lint, reason = "...")]`; Ring 0 has **none** (except documented Charon translation attributes if required by Aeneas, audited by gate).
- Prove the gate is live via non-workspace `tests/tauten-planted/` asserting exact detection of `TAU-E001` (direct & transitive), `TAU-M002`, `TAU-M004`, `TAU-M005`, `TAU-S050`, `TAU-P002`, `TAU-R006`, `TAU-A020`, and `TAU-U003`.

### Iron Law 5 — Quantitative Budgets
- **Total 4-ring workspace budget:** **`~9,500` prod Rust SLOC**:
  - Ring 0 `crates/kerf-kernel`: **`~1,800` prod SLOC** across **4 pure `#![no_std]` calculi**:
    1. `span` (`~280` SLOC — `K1` root-coordinate & sub-slice composition)
    2. `automaton` (`~480` SLOC — `K2` static totality checker & bounded stack $\le 64$ runner)
    3. `splice` (`~680` SLOC — `K3` harvested `splicery-splice` kernel + `K4` sibling span-shift bijection)
    4. `classify` (`~360` SLOC — `K5` full-blob token-partition diff intersection)
  - Ring 1 `crates/kerf-grammars`: **`~4,600` prod SLOC** (`md`, `sh`, `toml`, `yaml`/`json`, `diff` + language lexers, `.kerf` compiler, `schema` deriver, `PutGet` validator, `#[tauten::persisted]` wire types)
  - Ring 2 `crates/kerf-cli`: **`~2,100` prod SLOC** (ports + crash-exploring `MemFs`, 8 subcommand drivers, `Output`, diagnostics)
  - Ring 3 `crates/kerf`: **`~1,000` prod SLOC** (`#[tauten::startup]` `Files`-only `RealFs` + `#[tauten::must_finish]` `AtomicFileTx`; pure path/stat helpers isolated in `host_pure`)
- **CLI surface:** **8 orthogonal subcommands** (`md`, `sh`, `toml`, `yaml`, `diff`, `scan`, `splice`, `schema`).
- **Binary & cold-start budget:** **`~2 MB`** stripped static `x86_64-unknown-linux-musl` binary; **`< 1.5 ms`** p95 cold start (`kerf schema md >/dev/null`).
- **Input & splice safety caps:** `MAX_INPUT_BYTES = 16_777_216` (`16 MiB`), `MAX_SPLICES = 4096`, `MAX_STACK_DEPTH = 64`.
- **Lean 4 proof + `Tauten.Calibrate` wall-clock budget:** **`< 2 minutes`** end-to-end across all 40 headline theorems.

---

## 2. Strict 4-Ring Workspace Architecture

Dependencies point strictly **inward** (`require_component_coverage = true`, closed `allowed_deps` and `external_deps`):

| Ring | Crate / Component | Effects (`tauten.v2.toml`) | Allowed Deps | Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| **Ring 0** | `crates/kerf-kernel` | `[]` (`external_deps = []`) | `[]` | `#![no_std]`, `#![forbid(unsafe_code)]`, `extern crate alloc`, 0 deps; 4 pure calculi (`span`, `automaton`, `splice`, `classify`) extracted via Charon+Aeneas (`split = "module"`) & proved in Lean 4 (`proofs/`). |
| **Ring 1** | `crates/kerf-grammars` | `[]` | `["kerf_kernel"]` | Total $O(n)$ built-in codecs (`md`, `sh`, `toml`, `yaml`/`json`, `diff` + full-blob lexers), `.kerf` compiler, `draft-2020-12` JSON Schema deriver, `PutGet` & sibling-conservation validator, `#[tauten::persisted]` JSONL & `collet.loc.v1` wire records. |
| **Ring 2** | `crates/kerf-cli` | `[]` | `["kerf_kernel", "kerf_grammars"]` | Narrow ports (`FsRead`, `Fs`), crash-exploring `MemFs` fake, `clap` definitions & drivers for the 8 subcommands (`fn(args, ports, out) -> Result<Outcome, Report>`), `Output` stream abstraction, structured `Diagnostic` rendering (`annotate-snippets` + JSON). Never names `std::fs` or `crates/kerf`. |
| **Ring 3** | `crates/kerf` (`host_pure` + binary) | `["fs.read", "fs.write"]` (**zero `net`, `process`, `clock`, `env` mutation!**); `host_pure` locked to `[]` | `["kerf_kernel", "kerf_grammars", "kerf_cli", "host_pure"]` | `#[tauten::startup]` `main.rs` minting **only `Files`** (`tauten::cap::{ReadDir, ReadStream, WriteDir}` / descriptor-contained `*at` `RealFs`), `#[tauten::must_finish]` `AtomicFileTx`, and `Output` wiring. |

### Tauten v2.11 Trigger Table

| When you write… | Use | Enforced by |
| :--- | :--- | :--- |
| File reads or atomic splices in Ring 2 (`kerf-cli`) | Narrow port trait (`&dyn FsRead` for all 7 read commands + `splice --diff/--check`; `&mut dyn Fs` only for `splice --in-place`) | `TAU-E001` |
| Host filesystem access in Ring 3 (`crates/kerf`) | Narrow `Files` capability minted once in `#[tauten::startup]` `main` | `TAU-S050`, `TAU-S051`, `TAU-E001` |
| Atomic `--in-place` file commit | `#[tauten::must_finish]` `AtomicFileTx` (`temp -> write -> fsync -> O_NOFOLLOW digest check -> renameat -> fsync(dir)`) | `TAU-R006` |
| Any streaming JSONL output record, `kerf.splice.{req,rep}.v1`, or `collet.loc.v1` | `#[tauten::persisted]` + `cargo tauten persisted --record` (`tauten-persisted.lock`) | `TAU-P001`, `TAU-P002` |
| Bounded stack depth (`<= 64`), line/col (`>= 1`), or 64-hex SHA-256 boundary | `#[tauten::refined(expr, serde)]` | Compiler + `TAU-P001` |
| Decision, coordinate, automaton, splice, or diff-intersection math | Pure function in `crates/kerf-kernel` proved in Lean 4; elsewhere `#[tauten::pure]` | `proofs` gate, `TAU-E001` |

---

## 3. Non-Overlapping Formal Verification Matrix

Every failure class has **one** authoritative verifier — zero duplicate shadow models, zero unused tools (see [Verification Boundaries](docs/model/verification-boundaries.md) and [RFC 2](docs/rfcs/2026-12-31-kernel-splice-and-verification.md)):

| # | Verifier | Exact Boundary Owned | Non-Vacuity / Calibration Rule |
| :--- | :--- | :--- | :--- |
| **1** | **Tauten v2.11 (`cargo tauten check`)** | Ring purity (`effects = []` on Rings 0–2, `host_pure`, `kerf-basis-tests`), `Files`-only Ring 3 (zero `net`/`process`/`clock`), `#![forbid(unsafe_code)]`, inward DAG, `tauten-persisted.lock`, `#[tauten::must_finish]`, `[structure]` ceilings | Zero ratchets/baselines + `tests/tauten-planted/` must trigger every planted rule ID |
| **2** | **Lean 4 (`proofs/`, Charon/Aeneas + `Tauten.Calibrate`)** | Unbounded functional correctness & termination of all 4 Ring-0 `kerf-kernel` calculi (**40 headline theorems**: 25 harvested from `splicery-splice` + 15 for `span` `K1`, `automaton` `K2`, `splice` sibling bijection `K4`, and `classify` `K5`) | Zero `sorry`/`native_decide`/`bv_decide`; axioms $\subseteq \{\text{propext}, \text{Classical.choice}, \text{Quot.sound}\}$; `CALIBRATE_SUMMARY ... failures=0` in **`< 2 min`** |
| **3** | **Surgical `#[cfg(kani)]` + `cargo fuzz`** | Bounded bit-precise safety, zero-panic totality, linear-time anti-ReDoS (`K2`), and `PutGet` anti-syntax-injection (`K4`) across all Ring-1 parsers (`md`, `sh`, `toml`, `yaml`/`json`, `diff`, `.kerf` compiler) | Zero panics/OOB/exponential blowups across 7 dedicated fuzz targets + Kani harnesses |
| **4** | **Crash-Exploring Fakes (`MemFs` vs `RealFs`)** | Single-writer power-loss crash atomicity, `O_NOFOLLOW` symlink refusal, stale-SHA256 TOCTOU refusal, and zero-write `no_change` conservation on `AtomicFileTx` | Exhaustive `MemFs::explore_cuts` yields `{B_old, B_new}` only; shared conformance suite passes on `MemFs` and `RealFs` |
| **5** | **Executable Basis Gate (`tests/basis.rs`)** | Workflow completeness across `T01–T24` at $k \le 3$ (Collet C1–C5) + 100% deletion irredundancy across all 8 CLI subcommands | Pure `effects = []` compile-time `include_str!` BFS; `24/24` PASS; removing any `kerf_*` tool breaks $\ge 2$ tasks |

*(Note: TLA+/TLC, Alloy, and Loom are **intentionally omitted** because `kerf` has zero background daemons, zero multi-process lock protocols, zero relational state stores, and zero lock-free atomic CAS concurrency.)*

### Writing Charon/Aeneas-Clean Ring 0 Rust (`crates/kerf-kernel`)
- Never shadow kernel module names (`span`, `automaton`, `splice`, `classify`, `convenience`) or Lean keywords (`given`, `match`, `end`, `where`, `name`) with local variables or parameters.
- Never use `==`/`!=` or `#[derive(PartialEq)]` on structs holding `Option`, or `?` on `Option` or `Result` inside translated modules (use explicit `match` and `same_*` byte/field loops, matching `splicery-splice`).
- Never use closures, iterator combinators, `as` casts, `RangeInclusive::contains`, or negated range bounds. Use explicit `while` loops, literal caps (`16_777_216`), and subtraction-from-cap checks (`amount > CAP - used`).
- Keep hand-written `Clone`, `Copy`, `PartialEq`, `Eq`, and `Debug` impls in `convenience.rs` excluded via `[package.metadata.charon]`.

---

## 4. Diagnostics, Workflow & The Survival Rule

- **Spec $\to$ Proof $\to$ Code:** Update the governing contract in `docs/rfcs/` and `docs/model/` first, extract and prove Ring-0 decisions in `proofs/` (`Audit.lean` `Tauten.Calibrate`), then wire Ring 1–3 code and tests tagged with axiom and basis task IDs (`K1..K6`, `T01..T24`).
- **Permanent Diagnostic Codes (`E01xx–E06xx`):** Every user-visible refusal is a structured `Diagnostic` with a permanent code, root-file byte span, actionable help line, and golden stderr + JSON fixtures enforced by an `every_code` test.
- **The Survival Rule:** An artifact stays in the repository only if it is (1) a machine-checked proof about shipped code, (2) a test guarding user-visible behavior or `T01–T24` basis completeness, or (3) a counterexample/fuzz corpus input that calibrates a check or caught a real bug. No committed logs, receipts, or scratch dumps.
- **Zero-Leftover Decommissioning:** Evolve in place; delete superseded code paths, error codes, fixtures, and spec prose in the same PR.
