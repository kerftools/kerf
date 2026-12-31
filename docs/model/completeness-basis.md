# Completeness Basis ($\mathcal{B}_{\text{kerf}}$)

`kerf` grounds every subcommand in an external, machine-checked **24-task workflow catalogue** ([`docs/basis/tools.toml`](../basis/tools.toml) and [`docs/basis/tasks.toml`](../basis/tasks.toml)), verified by a pure `effects = []` test crate (`tests/basis.rs`).

## Stage-Counting & Closure Rules

- **Composition Bound ($k \le 3$):** Every real workflow must reach its `goal_carrier` from `start_carrier` in $\le 3$ invoked tool processes (`kerf`, `jq`, `duckdb`, `seam`, `stride`, `tally`). Zero-fork shell argument passing (`__collet_edit_loc`, `/dev/fd/*` substitution) counts as `0` stages.
- **Typed Carriers Only:** Untyped catch-all carriers (`""`, `"None"`, `"Any"`, `"SchemaJSON"`) are rejected.
- **Closure Filters (Collet C1–C5):**
  - **C1 (Zero-Scraping):** Rejects regex scraping of structured prose/code (`scrapes_structured_prose = true`).
  - **C2 (Zero-Retyping):** Direct 7-field `collet.loc.v1` (`--locs`) handoff into `seam --locate=nul | __collet_edit_loc` (`requires_retype = false`).
  - **C4 (Read Purity & Complement Conservation):** Rejects comment-clobbering AST pretty-printers (`violates_c4 = true`) and requires `&dyn FsRead` purity on all read/preview paths.
  - **C5 (`#[tauten::persisted]` Streaming JSONL):** One schema-locked record per line (`Stream<Rec<s>>`), zero outer array wrappers.

## Milestone Reachability Trajectory

| Milestone | Reachable Tasks ($k \le 3$) | Capabilities Unlocked |
| :--- | :---: | :--- |
| **Baseline** (Borrowed Giants alone) | `0 / 24` | `jq`, `duckdb`, `seam`, `stride`, `tally` without `kerf`'s span-indexed lenses |
| **`1.0-M3`** (Built-in $O(n)$ Codecs) | `12 / 24` | `kerf md`, `kerf sh`, `kerf toml`, `kerf yaml [--json]`, `kerf diff [--classify]` (`T01–T06`, `T08`, `T10`, `T11`, `T14–T16`) |
| **`1.0-M4`** (`.kerf` Scan, Schema & Preview) | `18 / 24` | `kerf scan` (`-g`/`-e`/`--rules`, `--in`), `kerf schema`, `kerf splice --diff/--check` (`+ T17, T19, T20, T22–T24`) |
| **`1.0-M5`** (Atomic Host Splice & Ecosystem) | **`24 / 24`** | `kerf splice --in-place` (`PutGet` + sibling bijection + `--merge`) (`+ T07, T09, T12, T13, T18, T21`) |

## Verified 8-Subcommand Deletion Irredundancy

At `1.0-M5`, removing **any one** owned subcommand causes $\ge 2$ catalogue workflows to fail reachability within $k \le 3$:

| Subcommand (`tool.id`) | Tasks Broken When Removed | Count |
| :--- | :--- | :---: |
| `kerf md` (`kerf_md`) | `T01`, `T02`, `T03`, `T04` | **4** |
| `kerf sh` (`kerf_sh`) | `T04`, `T05`, `T06`, `T07` | **4** |
| `kerf toml` (`kerf_toml`) | `T08`, `T09`, `T10` | **3** |
| `kerf yaml` (`kerf_yaml`) | `T11`, `T12`, `T13` | **3** |
| `kerf diff` (`kerf_diff`) | `T14`, `T15`, `T16` | **3** |
| `kerf scan` (`kerf_scan`) | `T17`, `T18`, `T19`, `T20` | **4** |
| `kerf splice` (`kerf_splice`) | `T07`, `T09`, `T12`, `T13`, `T18`, `T21`, `T22` | **7** |
| `kerf schema` (`kerf_schema`) | `T23`, `T24` | **2** |
