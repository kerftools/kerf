# Verification Boundaries

`kerf` enforces **strict non-overlapping formal verification**: every failure class is owned by **one** authoritative mechanical verifier, with zero hand-mirrored shadow models and zero duplicate proof theater.

## Master Verification Matrix

| Boundary | Failure Modes Ruled Out | Authoritative Verifier | Calibration / Gate Contract |
| :--- | :--- | :--- | :--- |
| **Ring 0 (`kerf-kernel`)** | Coordinate drift (`K1`), nullable/infinite automaton loops & fence-width bugs (`K2`), overlap/OOB/order-dependent splicing (`K3`), sibling-shift injection (`K4`), changed-byte partition leaks (`K5`) | **Lean 4** over Charon + Aeneas extraction (`split = "module"`, **40 headline theorems**: 25 harvested from `splicery-splice` + 15 new) | Axioms $\subseteq \{\text{propext}, \text{Classical.choice}, \text{Quot.sound}\}$ (zero `sorry`/`native_decide`); single-session `Tauten.Calibrate` `failures = 0` in **`< 2 min`** |
| **Rings 0–3 Purity, Authority & Schemas** | Ambient `net`/`process`/`clock`/`unsafe`, ring DAG inversion, unannotated JSONL drift, dropped `AtomicFileTx`, panics/indexing, complexity bloat | **Tauten v2.11 (`cargo tauten check`)** (`tauten.v2.toml` + `tauten-persisted.lock`) | **Zero ratchets, zero baselines**; live `tests/tauten-planted/` meta-suite triggering `TAU-E001`, `TAU-M002`, `TAU-M004`, `TAU-M005`, `TAU-S050`, `TAU-P002`, `TAU-R006`, `TAU-A020`, `TAU-U003` |
| **Ring 1 (`kerf-grammars`) & `host_pure` Boundaries** | Malformed-input panics, `LineIndex` vs `loc_at` drift, full-blob lexer partition gaps, ReDoS step blowup, YAML alias bombs, `PutGet` syntax injection | **Surgical `#[cfg(kani)]`** (4 harnesses) + **7 `cargo fuzz` targets** | Zero panics/OOB; linear step ceiling `steps <= states * (len + 1)` asserted in `fuzz_kerf_grammar_redos`; 100% injection refusal in `fuzz_splice_putget_injection` |
| **Ring 2/3 Atomic Splice Port (`AtomicFileTx`)** | Power-loss file truncation, partial writes, symlink escape (`O_NOFOLLOW`), pre-rename TOCTOU drift, dirtying `mtime` on `no_change` | **Crash-Exploring Fakes (`MemFs::explore_cuts`)** + shared `MemFs`/`RealFs` OS conformance suite | Every cut point yields `{B_old, B_new}` exclusively; `no_change == true` performs `0` writes; `every_code` tests all `E01xx–E06xx` diagnostics |
| **CLI Surface & Ecosystem Composition** | Feature creep, redundant subcommands, array-envelope `jq` tax pushing pipelines past $k \le 3$, prose scraping | **Executable Basis Gate (`tests/basis.rs`)** over `docs/basis/{tools,tasks}.toml` | Pure (`effects = []`) compile-time `include_str!` BFS; **`24/24` PASS at $k \le 3$**; deleting any of the 8 subcommands breaks $\ge 2$ tasks |

## Why TLA+/TLC, Alloy 6, and Loom Are Intentionally Omitted

- **No TLA+ / TLC:** `kerf` has zero background daemons, zero multi-file lock protocols, and zero cross-process shared index files. Single-file atomic replacement (`temp + fsync + O_NOFOLLOW verify + renameat + fsync(dir)`) is verified directly via `#[tauten::must_finish]` `AtomicFileTx` and exhaustive `MemFs::explore_cuts` crash-cut replay.
- **No Alloy 6:** `kerf` is 100% stateless on disk with zero relational tables or open-schema citation graphs (`tally` and `duckdb` own relational reasoning).
- **No Loom:** `kerf` contains zero `unsafe` code (`#![forbid(unsafe_code)]`) and zero lock-free atomic CAS concurrency primitives.
