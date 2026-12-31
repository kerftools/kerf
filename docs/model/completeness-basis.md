# Completeness Basis ($\mathcal{B}_{\text{kerf}}$)

`kerf` grounds every subcommand in an external, non-circular **24-task workflow catalogue** ([`docs/basis/tools.toml`](../basis/tools.toml) and [`docs/basis/tasks.toml`](../basis/tasks.toml)), checked today by [`scripts/check_basis.py`](../../scripts/check_basis.py) and embedded into a pure `effects = []` Rust test crate (`tests/basis.rs`) in `1.0-M1`.

## Non-Circularity, Competitor Honesty & Stage-Counting Rules

- **Tight Shared Carrier Graph (`29` carriers $\le 32$ ceiling):** Workflows share canonical typed carriers (`EditorJump`, `SqlQueryResult`, `SplicedWorktree`, `TallyLedgerState`, `JsonSchema202012`, `ColletLocStream`, `UnifiedDiffStream`) rather than inventing private per-task output carriers.
- **All 7 Real Competing CLI Tools Modeled Honestly:** `tools.toml` includes `taplo`, `yq`, `shfmt`, `ast_grep`, `difftastic`, `rg`, and `sd` directly on those shared carriers, annotated with the exact physical soundness/closure flags they violate:
  - `destroys_comments` (`K3` violation: parse-mutate-serialize clobbers untouched comments/formatting — `yq`, `taplo`, `shfmt`)
  - `drops_root_spans` (`K1`/`K6` violation: omits root `[lo, hi)` byte spans, `sha256`, or streaming JSONL — `taplo`, `yq`, `shfmt -tojson`, `difftastic`)
  - `unsafe_regex_l3` (`K4`/`K5`/Collet `C1` violation: regex scraping across fences/comments or raw text substitution without Tree-Context $C_G[\cdot]$ — `rg`, `sd`)
  - `requires_compiled_grammar` (requires external C/C++ tree-sitter shared objects rather than a self-contained static `musl` binary + declarative `.kerf` — `ast-grep`, `difftastic`)
  - `requires_retype` (Collet `C2` violation: human prose locations instead of 7-field `collet.loc.v1`)
  - *Non-circularity witness:* Relaxing those 5 soundness flags allows the baseline competitors + borrowed tools to solve **20 / 24** workflows on the exact same carrier graph, whereas enforcing all 5 soundness flags yields **0 / 24** at baseline!
- **Honest Stage Counting ($k \le 3$):** Every invoked process (`kerf`, `jq`, `duckdb`, `seam`, `stride`, `tally`) counts as `1` stage; zero-fork shell handoffs (`__collet_edit_loc`, `/dev/fd/*`) count as `0`. Combining interactive `stride pick` with `jq` and `kerf splice` is honestly counted as $k = 4$ ($3$-stage automated splice $+ 1$ interactive human selection stage), never mislabeled as $k = 3$.

## Re-Sequenced Milestone Reachability Trajectory

| Milestone | Sound Reachable Tasks ($k \le 3$) | Capabilities Shipped |
| :--- | :---: | :--- |
| **Baseline** (Borrowed Giants + Competitors under soundness filters) | `0 / 24` *(20/24 unsafely)* | `jq`, `duckdb`, `seam`, `stride`, `tally` + `taplo`/`yq`/`shfmt`/`ast-grep`/`difftastic`/`rg`/`sd` |
| **`1.0-M1` & `1.0-M2`** (Foundation, `AtomicFileTx` & 25 `K3` Lean Proofs) | `0 / 24` | 4-ring workspace, zero-ratchet Tauten, `tests/basis.rs`, `--root` + `O_NOFOLLOW` `AtomicFileTx`, harvested `kerf-kernel` |
| **`1.0-M3`** (Core Spike — Ship End-to-End First!) | **`10 / 24`** | `kerf toml`, `kerf yaml --json`, `kerf splice` (`K3` + Tree-Context `K4` + `--merge` + `--in-place`), token-stream `kerf diff [--classify]` (`K5`), `kerf schema` built-ins (`T08–T10`, `T13–T16`, `T21–T23`) |
| **`1.0-M4`** (Differential-Tested Complex Formats & Linear Search) | **`24 / 24`** | `kerf md`, `kerf sh` (`argv_spans`), full YAML 1.2 `kerf yaml` (`E0505`), `regex-automata` `kerf scan` (`--in` `SpanRuns`, `kerf schema -g`) + all 5 `H5` differential consumer suites |
| **`1.0-M5`** (Ecosystem E2E, Empirical Profiling, Coherence & Docs) | **`24 / 24`** | Offline E2E qualification (`jq`, `duckdb`, Collet, `tally`), measured `musl` size/cold-start report, Coherence Audit, website & Wiki |

## 8-Subcommand Deletion Irredundancy (Iron Law 1: $\ge 1$ Task Broken)

Removing **any one** owned subcommand breaks $\ge 1$ catalogue workflow at $k \le 3$ (`python3 scripts/check_basis.py`):

| Subcommand (`tool.id`) | Tasks Broken When Removed | Count ($\ge 1$ Required) |
| :--- | :--- | :---: |
| `kerf toml` (`kerf_toml`) | `T08`, `T09`, `T10` | **3** |
| `kerf yaml` (`kerf_yaml`) | `T11`, `T12`, `T13` | **3** |
| `kerf diff` (`kerf_diff`) | `T14`, `T15`, `T16` | **3** |
| `kerf splice` (`kerf_splice`) | `T07`, `T09`, `T12`, `T13`, `T18`, `T21`, `T22` | **7** |
| `kerf schema` (`kerf_schema`) | `T23`, `T24` | **2** |
| `kerf md` (`kerf_md`) | `T01`, `T02`, `T03`, `T04` | **4** |
| `kerf sh` (`kerf_sh`) | `T04`, `T05`, `T06`, `T07` | **4** |
| `kerf scan` (`kerf_scan`) | `T17`, `T18`, `T19`, `T20` | **4** |
