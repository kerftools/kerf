# Architecture

`kerf` is specified as a strict **4-ring, zero-ratchet Tauten v2.11** Rust workspace targeting a static Linux x86_64 `musl` binary with `#![forbid(unsafe_code)]` and **`Files`-only** startup authority.

## The 4 Rings (Strictly Inward Dependencies)

```text
  [Ring 3: crates/kerf]          ──►  #[tauten::startup] minting ONLY Files (fs.read, fs.write)
         │                            --root containment (host_pure::path_norm, effects = [])
         │                            Component-by-component openat(..., O_NOFOLLOW | O_DIRECTORY)
         │                            & #[tauten::must_finish] AtomicFileTx
         ▼
  [Ring 2: crates/kerf-cli]      ──►  effects = []   | FsRead/Fs ports + MemFs crash explorer,
         │                                           | 8 clap subcommand drivers, Output,
         │                                           | Canonical E0101–E0601 Diagnostics (every_code)
         ▼
  [Ring 1: crates/kerf-grammars] ──►  effects = []   | LineIndex (\n/\r\n, E0106) & SpanRuns (K1),
         │                                           | O(|B|) codecs (md, sh, toml, yaml/--json, diff),
         │                                           | Token-stream --classify (K5), regex-automata .kerf (K2),
         │                                           | draft-2020-12 schema (K6), Tree-Context C_G[.] (K4)
         ▼
  [Ring 0: crates/kerf-kernel]   ──►  effects = []   | #![no_std], 0 deps, harvested splicery-splice (K3)
                                                     | (types, validate, render, convenience) -> 25 Lean 4 proofs
```

## Modularity Ceilings, Safety Caps & Flexible Advisory Scale Bands

Total repository and crate SLOC figures are **flexible advisory scale bands, never rigid CI failure walls**—real modularity is enforced by Tauten's per-function complexity/nesting checks and ring boundaries:

| Boundary / Target | Rule or Advisory Scale Band | Enforcement |
| :--- | :--- | :--- |
| Per-function & per-file modularity | `max_cognitive_complexity = 20`, `max_nesting_depth = 4`, `max_file_prod_sloc = 500`, `max_struct_fields = 12` | `tauten.v2.toml` `[structure]` (zero ratchets) |
| Ring 0 `crates/kerf-kernel` | Compact advisory `~500–600` SLOC band split across `types.rs`, `validate.rs`, `render.rs`, `convenience.rs` ($\le 200$ SLOC/file) | `external_deps = []`, `< 2 min` Lean 4 + `Tauten.Calibrate` (`25` `K3` claims) |
| Workspace scale band (Rings 0–3) | Lean single-binary advisory range (`~7,000–10,000` prod SLOC) | Advisory architectural guidance (never a hard CI failure wall) |
| Runtime input & nesting caps | `MAX_INPUT_BYTES = 16 MiB`, `MAX_SPLICES = 4096`, `MAX_STACK_DEPTH = 64` | Deterministic refusal codes (`E0102`, `E0202`, `E0204`, `E0304`, `E0502`) |
| Static `musl` binary & cold start | Profiled empirically in `1.0-M5` (`hyperfine` + stripped `musl` artifact report) | `1.0-M5` release qualification |

## Permanent Exclusions

- **No Codomain Fallacy magic (`"Bytes + Schema → Values"`):** Concrete recognizer $G$ always precedes and derives JSON Schema $S(G)$.
- **No `"net"`, `"process"`, `"clock"`, or `"unsafe"`:** `kerf` never connects to networks, never spawns `git`/`sh`/external binaries, never uses wall-clock timeouts, and forbids `unsafe` workspace-wide.
- **No embedded query DSL or TUI:** Use `jq` and `duckdb` for filtering/SQL, and Collet (`seam`, `stride pick`) + `strop` for interactive browsing and editing.
- **No backtracking regex/PEG engines:** `[dependencies_policy] deny = ["openssl", "openssl-sys", "native-tls", "fancy-regex", "pcre2"]` (while permitting linear-time `regex-automata` and `regex-syntax` in `kerf-grammars`).
