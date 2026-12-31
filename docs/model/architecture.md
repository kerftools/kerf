# Architecture

`kerf` is a strict **4-ring, zero-ratchet Tauten v2.11** Rust workspace (`~9,500` prod Rust SLOC budget, `~2 MB` stripped static Linux x86_64 `musl` binary, `< 1.5 ms` p95 cold start, `#![forbid(unsafe_code)]`, and **`Files`-only** startup authority).

## The 4 Rings (Strictly Inward Dependencies)

```text
  [Ring 3: crates/kerf]          ──►  #[tauten::startup] minting ONLY Files (fs.read, fs.write)
         │                            RealFs (*at + O_NOFOLLOW) & #[tauten::must_finish] AtomicFileTx
         │                            (host_pure::path_norm locked to effects = [])
         ▼
  [Ring 2: crates/kerf-cli]      ──►  effects = []   | FsRead/Fs ports + MemFs crash explorer,
         │                                           | 8 clap subcommand drivers, Output, Diagnostics
         ▼
  [Ring 1: crates/kerf-grammars] ──►  effects = []   | O(n) codecs (md, sh, toml, yaml/json, diff + lexers),
         │                                           | .kerf compiler, draft-2020-12 schema, PutGet validator,
         │                                           | #[tauten::persisted] JSONL & collet.loc.v1 wire types
         ▼
  [Ring 0: crates/kerf-kernel]   ──►  effects = []   | #![no_std], 0 deps, ~1,800 SLOC across 4 pure calculi
                                                     | (span, automaton, splice, classify) -> 40 Lean 4 proofs
```

## Quantitative Budgets

| Crate / Target | Budget | Enforcement |
| :--- | :--- | :--- |
| Ring 0 `crates/kerf-kernel` | `~1,800` prod SLOC (`span` `~280`, `automaton` `~480`, `splice` `~680`, `classify` `~360`) | `tauten.v2.toml` (`max_file_prod_sloc = 500`, `external_deps = []`) |
| Ring 1 `crates/kerf-grammars` | `~4,600` prod SLOC | `effects = []`, `max_struct_fields = 12`, `tauten-persisted.lock` |
| Ring 2 `crates/kerf-cli` | `~2,100` prod SLOC | `effects = []`, `every_code` diagnostic fixture gate |
| Ring 3 `crates/kerf` | `~1,000` prod SLOC | `effects = ["fs.read", "fs.write"]` (**zero `net`/`process`/`clock`**) |
| Static `musl` binary & cold start | `~2 MB` stripped, `< 1.5 ms` p95 | Release CI smoke & size gate |
| Lean 4 proof + `Tauten.Calibrate` | **`< 2 minutes`** wall clock | `cargo tauten proofs` (`40` required claims, `failures = 0`) |

## Permanent Exclusions

- **No Codomain Fallacy magic (`"Bytes + Schema → Values"`):** Concrete grammar $G$ always precedes and derives JSON Schema $S(G)$.
- **No `"net"`, `"process"`, `"clock"`, or `"unsafe"`:** `kerf` never connects to networks, never spawns `git`/`sh`/external binaries, never uses wall-clock timeouts, and forbids `unsafe` everywhere.
- **No embedded query DSL or TUI:** Use `jq` and `duckdb` for filtering/SQL, and Collet (`seam`, `stride pick`) + `strop` for interactive browsing and editing.
- **No backtracking regex/PEG engines:** `fancy-regex` and `pcre2` are explicitly banned in `tauten.v2.toml` `[dependencies_policy]`.
