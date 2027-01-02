> **`kerf` is a linear-time, span-indexed concrete-syntax projector (`get`) paired with a digest-pinned parallel byte-splice applier (`splice`) offering optional structural Tree-Context post-validation (`--grammar G`) — designed as a `Files`-only static Linux `musl` binary with zero query DSL and zero `net`/`process`/`clock` authority.**

# AGENTS.md — Working Agreements & Iron Laws for `kerf`

Read this file, the [RFC Registry](docs/rfcs/README.md), and [The Living Model](docs/model/README.md) before modifying anything. `kerf` is currently in the **Design & Specification Phase** (`1.0-M1`–`1.0-M5` tracked in Issues `#1`–`#18`): a lean, single-binary machine-plane ($\mathcal{M}$) projector and byte-splicer built to stay permanently linear-time, `Files`-only, and immune to query-DSL or TUI bloat.

---

## 1. The Five Iron Laws (Non-Negotiable)

### Iron Law 1 — NO "Accept RFCs by Default" & Non-Circular Basis Irredundancy
- **No agent may mark an RFC `Accepted` unilaterally.** Every new RFC, CLI subcommand, CLI flag, persisted JSONL schema, or Ring-0 kernel change requires **explicit owner sign-off**.
- **Basis Admission Gate:** Any proposed command or mode must name a concrete failing workflow in [`docs/basis/tasks.toml`](docs/basis/tasks.toml) (`T01–T24`) over shared non-circular carriers (`<= 32` carriers, modeling real competing tools `taplo`, `yq`, `shfmt`, `ast-grep`, `difftastic`, `rg`, `sd` honestly) that it moves from `FAIL` $\to$ `PASS` at $k \le 3$ **and** pass the **deletion-irredundancy check** (`python3 scripts/check_basis.py` and `tests/basis.rs`: removing **any** owned `kerf_*` subcommand must break **$\ge 1$** task in `T01–T24`).
- **What the task table shows today:** it is an earlier claim under repair, not evidence, and a pass in it does not show that a command is needed. A proposal also names the task of the decision brief that it serves; the flow's objective checks will replace the table.
- If `jq`, `duckdb`, Collet (`seam`, `stride pick`, `reel`), `strop`, `tally`, `rg`/`fd`/`sd`, or shell `/dev/fd/*` redirection already composes with `kerf` soundly in $k \le 3$ stages, **refuse the feature**.

### Iron Law 2 — Reject the Codomain Fallacy; Zero Query DSL, Zero TUI, Zero Heuristics
- **Grammar $G$ precedes Schema $S(G)$:** Never implement `"Unstructured Bytes + Desired Output Schema → Values"` extraction or heuristic guessing. Every projector is defined by a concrete total recognizer $G$ that deterministically derives its `draft-2020-12` JSON Schema $S(G)$ via `kerf schema`.
- **Zero embedded query language:** Never add JMESPath, JSONPath, jq-lite, SQL-lite, or custom `--filter` / `--set` evaluators inside `kerf`. `--select` on `kerf md` and `kerf toml` selects coarse structural node families only; predicate filtering and splice-request construction belong permanently to `jq` and `duckdb`.
- **Zero TUI / zero PTY:** `kerf` is a pure $\mathcal{M}$-plane codec and never opens `/dev/tty` or renders alternate-screen views, preserving Collet $\mathcal{B}_2$'s `|Tier 1| = 4` interactive TTY theorem.

### Iron Law 3 — Permanent Minimal Physical Authority (`Files`-Only) & Linear-Time Execution
- **Zero `"net"`, zero `"process"`, zero `"clock"`, zero `"unsafe"` workspace-wide:**
  - `#![forbid(unsafe_code)]` on **every** crate in the workspace (`kerf-kernel`, `kerf-grammars`, `kerf-cli`, `kerf`, `kerf-basis-tests`).
  - `kerf` **never spawns child processes** (not `git`, not `sh`, not external tree-sitter CLIs). `kerf diff --classify` reads full blobs via `--old`/`--new` or `--old-dir`/`--new-dir` through `FsRead` (including shell `/dev/fd/*` process substitutions) and refuses hunk-only `--classify` streams fail-closed (`E0402`).
  - `kerf` **never reads a clock**—timeouts are never a substitute for linear-time execution (`K2`).
- **Linear-time `regex-automata` + bounded stack $\le 64$ (no backtracking regexes or PEGs):** `regex-automata` and `regex-syntax` are permitted in `kerf-grammars` for guaranteed $O(|G|\cdot|B|)$ single-pass unanchored DFA/PikeVM scanning; `fancy-regex`, `pcre2`, `pest`, and unbounded recursive combinators are permanently banned.

### Iron Law 4 — Zero-Ratchet Tauten v2.11 Discipline
- **Zero debt, zero ratchets, zero baselines.** Never create `tauten-structure-ratchet.toml`, `tauten-modules-ratchet.toml`, or `tauten-baseline.json`. Never widen an `effects` budget or `external_deps` allowlist to silence a violation.
- Pin `ghcr.io/tauten-dev/tauten-cli:v2.11.1` and `ghcr.io/tauten-dev/tauten-lean:v2.11.1` by immutable digest in Dockerfiles.
- `[dependencies_policy] deny = ["openssl", "openssl-sys", "native-tls", "fancy-regex", "pcre2"]` — static Linux x86_64 `musl` binary only (`PLATFORM-LINUX-X64`), matching RFC 2 `tauten.v2.toml` identically.
- No `unwrap`, `expect`, `panic!`, slice indexing `s[i]`, unchecked arithmetic, wildcard arms over internal enums, `todo!`, `dbg!`, or `#[allow]` outside tests (`overflow-checks = true` in release). Rare non-kernel lint exceptions must use `#[expect(lint, reason = "...")]`; Ring 0 has **none**.
- Prove the gate is live via non-workspace `tests/tauten-planted/` asserting exact detection of `TAU-E001` (direct & transitive), `TAU-M002`, `TAU-M004`, `TAU-M005`, `TAU-S050`, `TAU-P002`, `TAU-R006`, `TAU-A020`, and `TAU-U003`.

### Iron Law 5 — Modularity Ceilings, Safety Caps & Advisory Scale Bands
- **Hard per-function & per-file modularity ceilings (enforced by `tauten.v2.toml` `[structure]`, never total-crate SLOC failure walls!):**
  - `max_cognitive_complexity = 20`, `max_nesting_depth = 4`, `max_file_prod_sloc = 500`, `max_struct_fields = 12`, `max_enum_variants = 16`, `max_inherent_methods = 16`.
  - **Advisory architectural scale bands (flexible targets, NOT hard CI gates):** Keep `kerf` in a lean single-binary range (`~7,000–10,000` prod SLOC advisory band across the 4 rings), keeping Ring 0 `crates/kerf-kernel` compact (`~500–600` SLOC advisory band split across small submodules `types.rs`, `validate.rs`, `render.rs`, `convenience.rs` well under `max_file_prod_sloc = 500`) so Lean 4 + `Tauten.Calibrate` completes in **`< 2 minutes`**.
- **CLI surface:** **8 orthogonal subcommands** (`md`, `sh`, `toml`, `yaml`, `diff`, `scan`, `splice`, `schema`).
- **Input & splice safety caps (hard runtime bounds):** `MAX_INPUT_BYTES = 16_777_216` (`16 MiB`), `MAX_SPLICES = 4096`, `MAX_STACK_DEPTH = 64`.
- **Empirical binary & latency targets (profiled in `1.0-M5`):** Compact stripped static `x86_64-unknown-linux-musl` binary and low-millisecond cold start, measured and recorded with `hyperfine` in `1.0-M5` rather than enforced as unmeasured pre-implementation guesses.

---

## 2. Strict 4-Ring Workspace Architecture

Dependencies point strictly **inward** (`require_component_coverage = true`, closed `allowed_deps` and `external_deps`):

| Ring | Crate / Component | Effects (`tauten.v2.toml`) | Allowed Deps | Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| **Ring 0** | `crates/kerf-kernel` | `[]` (`external_deps = []`) | `[]` | `#![no_std]`, `#![forbid(unsafe_code)]`, `extern crate alloc`, 0 deps; harvested `splicery-splice` parallel byte-splice kernel (`types`, `validate`, `render`, `convenience`) extracted via Charon+Aeneas (`split = "module"`) with **25 Lean 4 theorems (`K3`)**. |
| **Ring 1** | `crates/kerf-grammars` | `[]` | `["kerf_kernel"]` | Root `LineIndex` (`\n`/`\r\n`, `E0106`) + `SpanRuns` (`K1`), $O(\|B\|)$ codecs (`md`, `sh` with `argv_spans`, `toml`, `yaml` + `--json`, `diff` + $O(\|B_{\text{old}}\|+\|B_{\text{new}}\|)$ token-stream lexers `K5`), `regex-automata` `.kerf` scanner (`K2`), `draft-2020-12` `schema` deriver (`K6`), Tree-Context $C_G[\cdot]$ validator & `--merge` (`K4`), `#[tauten::persisted]` wire types. |
| **Ring 2** | `crates/kerf-cli` | `[]` | `["kerf_kernel", "kerf_grammars"]` | Narrow ports (`FsRead`, `Fs`), crash-exploring `MemFs` fake, `clap` definitions & drivers for the 8 subcommands (`fn(args, ports, out) -> Result<Outcome, Report>`), `Output` stream writer, canonical `E0101–E0601` `Diagnostic` rendering (`annotate-snippets` + JSON). |
| **Ring 3** | `crates/kerf` (`host_pure` + binary) | `["fs.read", "fs.write"]` (**zero `net`, `process`, `clock`, `env` mutation!**); `host_pure` locked to `[]` | `["kerf_kernel", "kerf_grammars", "kerf_cli", "host_pure"]` | `#[tauten::startup]` `main.rs` minting **only `Files`**, `--root` containment (`host_pure::path_norm`), component-by-component `openat(..., O_NOFOLLOW \| O_DIRECTORY)` `RealFs`, and `#[tauten::must_finish]` `AtomicFileTx`. |

### Tauten v2.11 Trigger Table

| When you write… | Use | Enforced by |
| :--- | :--- | :--- |
| File reads or atomic splices in Ring 2 (`kerf-cli`) | Narrow port trait (`&dyn FsRead` for all 7 read commands + `splice --diff/--check`; `&mut dyn Fs` only for `splice --in-place`) | `TAU-E001` |
| Host filesystem access in Ring 3 (`crates/kerf`) | Narrow `Files` capability minted once in `#[tauten::startup]` `main` | `TAU-S050`, `TAU-S051`, `TAU-E001` |
| Atomic `--in-place` file commit | `#[tauten::must_finish]` `AtomicFileTx` (`--root` + component-wise `O_NOFOLLOW` `openat` + pre-check + temp/`fsync` + `flock`/re-verify + `renameat` + `fsync(dir)`) | `TAU-R006` |
| Any streaming JSONL output record, `kerf.splice.{req,rep}.v1`, or `collet.loc.v1` | `#[tauten::persisted]` + `cargo tauten persisted --record` (`tauten-persisted.lock`) | `TAU-P001`, `TAU-P002` |
| Bounded stack depth (`<= 64`), line/col (`>= 1`), or 64-hex SHA-256 boundary | `#[tauten::refined(expr, serde)]` | Compiler + `TAU-P001` |
| Parallel byte-splice invariants (`K3`) | Pure `#![no_std]` function in `crates/kerf-kernel` proved in Lean 4; Ring 1 pure logic marked `#[tauten::pure]` | `proofs` gate, `TAU-E001` |

---

## 3. Right-Sized Non-Overlapping Formal Verification Matrix

Every failure class has **one** authoritative verifier — zero speculative Lean proof padding over unvalidated parser ASTs, zero duplicate shadow models (see [Verification Boundaries](docs/model/verification-boundaries.md) and [RFC 2](docs/rfcs/2026-12-31-kernel-splice-and-verification.md)):

| # | Verifier | Exact Boundary Owned | Non-Vacuity / Calibration Rule |
| :-: | :--- | :--- | :--- |
| **1** | **Tauten v2.11 (`cargo tauten check`)** | Ring purity (`effects = []` on Rings 0–2, `host_pure`, `kerf-basis-tests`), `Files`-only Ring 3, `#![forbid(unsafe_code)]`, inward DAG, `[dependencies_policy]` bans, `tauten-persisted.lock`, `#[tauten::must_finish]`, `[structure]` ceilings | Zero ratchets/baselines + `tests/tauten-planted/` must trigger every planted rule ID |
| **2** | **Lean 4 (`proofs/`, Charon/Aeneas + `Tauten.Calibrate`)** | Unbounded functional correctness of Ring 0 `kerf-kernel` parallel byte splicing (`K3`: **25 harvested `splicery-splice` theorems**; new theorems added only if a genuine Ring-0 invariant emerges post-codec validation) | Zero `sorry`/`native_decide`/`bv_decide`; axioms $\subseteq \{\text{propext}, \text{Classical.choice}, \text{Quot.sound}\}$; `CALIBRATE_SUMMARY ... failures=0` in **`< 2 min`** |
| **3** | **Surgical `#[cfg(kani)]` + 7 `cargo fuzz` Targets** | `LineIndex` CRLF/`E0106` & `SpanRuns` (`K1`), `balanced(...)` & `regex-automata` linear steps (`K2`), Tree-Context $C_G[\cdot]$ anti-injection & YAML `E0505` (`K4`), token-stream `--classify` soundness against `/ *p` $\to$ `/*p` & ASI traps (`K5`), `--root` path norm | Zero panics/OOB/quadratic blowups; 100% refusal of sibling/heredoc/anchor injections & token-fusing mutations |
| **4** | **Differential Consumer Suites (`H5`) + `MemFs::explore_cuts`** | Parser/splice agreement against real downstream consumers (`toml`/Cargo, `serde_json`, `pulldown-cmark`, `bash -n`/`shfmt`, `saphyr`/YAML 1.2) + native-Linux single-file power-loss atomicity & `O_NOFOLLOW` traversal (`H1`) | 100% differential corpus agreement; exhaustive `MemFs::explore_cuts` yields `{B_old, B_new}` only; `no_change` performs `0` writes |
| **5** | **Alloy 6 models (`models/relational/*.als`)** | Bounded checks of the **design**, not of code, for charter objectives `O1`, `O2` and the filter half of `O3` (provisional: `D2`, `D3`, `D4` and `D7` are open): `KerfInPlace.als` (the in-place write against a second Kerf, other writers and crashes, RFC 4 §4.2) and `KerfEditSets.als` (order of arrival and refused conflicts, RFC 2 §3; the filter; a found place in pieces). `K4`, `K5` and the `--root` walk have no Alloy check | `models/relational/calibrate.py`: each command matches its `expect`, each planted fault of `mutants.json` is caught by the checks it names, and every referee finding is fixed or has a reason in `referee-allow.json` |
| **6** | **Executable Basis Gate (`scripts/check_basis.py` & `tests/basis.rs`)** | **The task table is an earlier claim under repair, not evidence; the flow's objective checks will replace it.** Non-circular workflow completeness across `T01–T24` at $k \le 3$ (29 shared carriers, 7 real competitors) + deletion irredundancy across all 8 CLI subcommands | `0/24 -> 10/24 (M3) -> 24/24 (M4/M5)`; removing any owned `kerf_*` subcommand breaks **$\ge 1$** task |

*(TLA+/TLC and Loom are intentionally omitted: `kerf` has zero background daemons, zero multi-process lock protocols, and zero lock-free atomic CAS concurrency.)*

### Writing Charon/Aeneas-Clean Ring 0 Rust (`crates/kerf-kernel`)
- Never shadow kernel module names (`types`, `validate`, `render`, `convenience`) or Lean keywords (`given`, `match`, `end`, `where`, `name`) with local variables or parameters.
- Never use `==`/`!=` or `#[derive(PartialEq)]` on structs holding `Option`, or `?` on `Option` or `Result` inside translated modules (use explicit `match` and `same_*` byte loops).
- Never use closures, iterator combinators, `as` casts, `RangeInclusive::contains`, or negated range bounds. Use explicit `while` loops, literal caps (`16_777_216`), and subtraction-from-cap checks (`amount > CAP - used`).
- Keep hand-written `Clone`, `Copy`, `PartialEq`, `Eq`, and `Debug` impls in `convenience.rs` excluded via `[package.metadata.charon]`.

---

## 4. Diagnostics, Workflow & The Survival Rule

- **Flow $\to$ Spec $\to$ Proof/Oracle $\to$ Code:** Start at the step that the project flow (below) gives the change. Update the governing contract in `docs/rfcs/` and `docs/model/` first, name the brief task it serves and the charter objectives it touches, keep Ring-0 proofs calibrated in `proofs/` (`Audit.lean`), and gate every Ring-1 codec with its `H5` differential consumer suite and `T01–T24` tests. The `T01–T24` table is an earlier claim under repair, not evidence. The Alloy models are bounded checks of the design against the charter, provisional while its rows `D2` to `D4` are open: run `models/relational/calibrate.py --skip-referee` after changing one (about 10 minutes), leave the referee for the end of a change (many hours for `KerfInPlace` with one process), and never cite them for code.
- **Canonical Diagnostic Codes (`E0101–E0601`):** Every user-visible refusal is a structured `Diagnostic` from RFC 4 §3 with a permanent code, root-file byte span, actionable help line, and golden stderr + JSON fixtures enforced by `every_code`.
- **The Survival Rule:** An artifact stays in the repository only if it is (1) a machine-checked proof about shipped code, (2) a test guarding user-visible behavior, differential consumer parity, or `T01–T24` basis completeness, (3) a counterexample/fuzz corpus input that calibrates a check or caught a real bug, or (4) a document the owner signs: the decision brief, the world charter, and accepted RFCs (drafts of these stay while they await the owner). The design inventory is a dated snapshot and is not maintained.
- **Zero-Leftover Decommissioning:** Evolve in place; delete superseded code paths, error codes, fixtures, and spec prose in the same PR.

### The Project Flow

`kerf` follows the flow of the tauten repository, from "why build it" to proved code and back. The method and its skills live there, under `skills/`: `project-flow`, `world-charter`, `objective-check`, `rust-architecture`, and `second-opinion` (on `main`; not in a release yet). `skills/project-flow` says which step a piece of work is at: read it before new work.

| Document | Where | Status |
| :--- | :--- | :--- |
| Decision brief | [docs/decision-brief.md](docs/decision-brief.md) | Draft, awaiting the owner |
| Inventory | [docs/world-inventory.md](docs/world-inventory.md) | Snapshot of the design at `47b3dd4`; not maintained |
| World charter | [docs/world-charter.md](docs/world-charter.md) | Accepted by the owner on 1 January 2027, as proposed |
| Seam ledger | `docs/family/seam-ledger.md` in the tally repository | Shared by tally, haft and kerf |

- **Never** record a proposal as the owner's answer.
- **Never** accept an RFC.
- **Never** remove a feature on your own.
