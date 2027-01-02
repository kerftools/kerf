> [!IMPORTANT]
> **Project Status: Design & Specification Phase** — Clean-slate baseline RFCs ([`docs/rfcs/`](docs/rfcs/README.md)) and non-circular completeness basis manifests ([`docs/basis/`](docs/basis/)) are approved by the owner; **no Rust crates or binaries have shipped yet** (implementation is tracked sequentially across `1.0-M1`–`1.0-M5` in Issues `#1`–`#18`).

> **`kerf` is a linear-time, span-indexed concrete-syntax projector (`get`) paired with a digest-pinned parallel byte-splice applier (`splice`) offering optional structural Tree-Context post-validation (`--grammar G`) — designed as a `Files`-only static Linux `musl` binary with zero query DSL and zero `net`/`process`/`clock` authority.**

# kerf

In joinery, a **kerf** is the exact, bounded cut `[lo, hi)` measured in the original material's coordinates so pieces join cleanly without splintering surrounding wood.

Conventional CLI format tools break at one of two physical extremes:

1. **Regex & hunk-local scraping fails LangSec soundness:** Line regexes (`rg`, `sd`) match tokens inside fenced code blocks when aiming for Markdown prose, miss shell commands nested inside `$(...)` or heredocs, and misclassify isolated `-U1` diff hunks whose block comment opened 40 lines earlier. Worse, naive byte-class diff counters mark `x = y / *p /* div */;` $\to$ `x = y /*p /* div */;` (1 deleted space!) or JS `return a` $\to$ `return\na` as "whitespace-only".
2. **AST parse-mutate-serialize destroys the complement:** Parsing `Cargo.toml`, `compose.yaml`, or shell scripts into an in-memory value tree and re-serializing (`yq`, `taplo`, `shfmt`) clobbers inline `# comments`, blank lines, key order, quote styles, numeric bases, and CRLF line endings—while raw text replacement allows `"8080\nallow_root = true"` sibling injection or `"EOF\nrm -rf ~\ncat <<EOF"` heredoc escape.

**`kerf`** specifies the missing machine-plane ($\mathcal{M}$) concrete-syntax projection and byte-splicing pair:

$$\mathsf{get}_G : \Sigma^* \to \text{Stream}\big\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\big\rangle \uplus \text{Diag}, \qquad \mathsf{splice}_{G^?} : \Sigma^* \times \text{Stream}\langle\text{SpliceOp}\rangle \to \Sigma^* \uplus \text{Diag}$$

- **Pure $\mathcal{M}$-plane static `musl` codec:** Zero TUI, zero PTY, zero embedded query DSL—preserving Collet $\mathcal{B}_2$'s `|Tier 1| = 4` interactive TTY partition while composing in $k \le 3$ stages with `jq`, `duckdb`, Collet (`seam`, `stride pick`, `reel`), `strop`, and `tally`.
- **Minimal physical authority (`Files`-only):** Zero `"net"`, zero `"process"` (never spawns child tools), zero `"clock"`, and `#![forbid(unsafe_code)]` across every crate.

---

## Six Minimal Orthogonal Axioms (`K1–K6`)

| Axiom | Name | Mathematical Guarantee |
| :--- | :--- | :--- |
| **K1** | **Root-Offset Coordinates, `SpanRuns` & Unambiguous CRLF** | Every record carries `sha256(B)`, root `[lo, hi)` byte offsets, and 1-based `(line, col)` computed directly from root `lo` via `LineIndex` (`\n` and indivisible `\r\n`; mid-`\r\n` cuts refused with `E0106`). Prefix-stripped containers (`> ` blockquotes, list items, `<<-` heredocs) emit exact disjoint root `span_runs`. |
| **K2** | **True Linear-Time Search & Parsing ($O(\|B\|)$, Stack $\le 64$)** | Built-in codecs run single-pass in $O(\|B\|)$ with stack depth $\le 64$; `kerf scan` lowers declarative `.kerf` pattern tables to non-backtracking `regex-automata` lazy DFA / PikeVM + single-pass `balanced(open, close)` stack matching (guaranteed $O(\|G\|\cdot\|B\|)$ even on unanchored `TODO(TODO(TODO(...`, zero quadratic retry). |
| **K3** | **Constant-Complement Byte Conservation** | Harvests **`splicery-splice`'s 25 Aeneas-proved Lean 4 theorems**: verifies `sha256(disk) == capture`, enforces UTF-8 scalar boundaries and pairwise disjointness (`prepare_ok_iff`), is order-independent (`prepare_order_independent`), copies untouched complement bytes/comments verbatim from $B$ (`render_spec`), performs **zero disk writes** on `no_change`, and commits via `--root`-contained component-wise `O_NOFOLLOW` `AtomicFileTx`. |
| **K4** | **Structural Tree-Context Preservation ($C_G[\cdot]$)** | Separates raw `K3` byte splicing (`kerf splice`) from typed structural splicing (`kerf splice --grammar G` with `ReplaceNode`, `InsertChild`, `DeleteNode`): replacing target subtrees in $\text{parse}_G(B)$ and $\text{parse}_G(B')$ with numbered holes $\square_1..\square_k$ requires **identical AST contexts $C_G(B) == C_G(B')$** and single-node `expected_kind` per hole (`E0504`), plus fail-closed YAML `&anchor` protection (`E0505`). |
| **K5** | **Recursive Shell Descent & Token-Stream Trivia Equivalence** | `kerf sh` descends into `$(...)`, backticks, `<(...)`, subshells, and heredocs, emitting per-word `argv_spans` and `dynamic_head: true`. `kerf diff --classify` lexes **full before and after blobs** (`E0402` on hunk-only patches) in $O(\|B_{\text{old}}\| + \|B_{\text{new}}\|)$ time: `semantic_change == false` $\iff$ `non_trivia(lex_L(B_old)) == non_trivia(lex_L(B_new))` (preserving Python/YAML `INDENT`/`DEDENT` and Go/JS ASI `SIGNIFICANT_NL` as non-trivia tokens!). |
| **K6** | **Native Collet $\mathcal{B}_2$ JSONL + Derived `schema`** | Streaming JSONL (`Stream<Rec<S(G)>>`, zero outer array wrappers), 7-field `collet.loc.v1` (`--locs`), and closed `draft-2020-12` JSON Schema derived deterministically from $G$ via `kerf schema` (`@int` $\to$ strict `i64` JSON integer; overflow refuses with `E0306`). |

---

## The 8 Orthogonal Subcommands & $k \le 3$ Composition

`kerf` specifies **8 irredundant subcommands** (`md`, `sh`, `toml`, `yaml`, `diff`, `scan`, `splice`, `schema`), checked against the 24-task non-circular workflow catalogue (`T01–T24`) in [`docs/basis/`](docs/basis/) via `scripts/check_basis.py` (and `tests/basis.rs` in `1.0-M1`):

| Subcommand | Signature & Role |
| :--- | :--- |
| `kerf md [FILE...] [--select frontmatter\|sections\|fences\|tables\|prose] [--locs]` | Total $O(\|B\|)$ CommonMark + GFM tables + YAML/TOML frontmatter + `SpanRuns` for blockquoted/list fences & prose. |
| `kerf sh [FILE... \| -c CMD] [--locs]` | Total $O(\|B\|)$ POSIX/Bash command tree (`$(...)`, backticks, `<(...)`, subshells, heredocs) with per-word `argv_spans` & `dynamic_head: bool`. |
| `kerf toml [FILE...] [--select items\|comments] [--locs]` | Total $O(\|B\|)$ TOML 1.0 key-path, key/value/item `[lo, hi)` byte spans, and `# comment` spans. |
| `kerf yaml [FILE...] [--json] [--locs]` | Total $O(\|B\|)$ strict RFC 8259 JSON (`--json`) and alias-safe YAML 1.2 Core Schema key-path, scalar/container, `&anchor`/`*alias`, and comment spans. |
| `kerf diff ([PATCH] \| --old A --new B \| --old-dir D1 --new-dir D2) [--classify] [--locs]` | Unified diff projector (`collet.loc.v1`) and `Files`-only linear-time full-blob non-trivia token-stream classifier (`K5`). |
| `kerf scan (-g FILE.kerf \| -e EXPR \| --rules RULES.toml) [--in SEL] [FILE...] [--locs]` | Guaranteed $O(\|G\|\cdot\|B\|)$ `regex-automata` + stack-bounded (`<= 64`) pattern scanner over `--in md:prose` or `--in md:fences[LANG]` (`K1`, `K2`). |
| `kerf splice [--grammar G] [--allow-alias-rebind] [--merge OVERLAY] [--root DIR] [--diff \| --in-place \| --check] [SPEC_JSONL]` | Digest-pinned, comment-conserving parallel byte-splice applier with optional Tree-Context $C_G[\cdot]$ validation (`K3`, `K4`). |
| `kerf schema (<fmt> \| -g FILE.kerf)` | Deterministic `draft-2020-12` JSON Schema deriver $G \mapsto S(G)$ for built-in codecs and `.kerf` pattern tables (`K6`). |

```sh
# 1. Extract inline ⟦cite …⟧ pins strictly from Markdown prose (ignoring code fences) into tally (T17, k = 2)
kerf scan -e '"⟦cite " id:@slug "⟧"' --in md:prose docs/ | tally ingest --citations

# 2. Flagship automated TOML version bump conserving 100% of # comments & refusing sibling injection (T09, k = 3)
kerf toml Cargo.toml \
  | jq -c 'select(.key_path == ["workspace","dependencies","serde","version"]) | {path, sha256, op: "replace_node", span: .detail.value_span, expected_kind: "toml.scalar", replace: "\"1.0.219\""}' \
  | kerf splice --grammar toml --in-place

# 3. Audit workspace tauten.v2.toml effect budgets in DuckDB SQL with zero custom query DSL (T08, k = 2)
kerf toml tauten.v2.toml \
  | duckdb -c "SELECT key_path[2] AS component, detail.value FROM read_json_auto('/dev/stdin') WHERE key_path[3] = 'effects'"

# 4. Check whether a refactor is trivia-only via linear-time non-trivia token-stream equality (T15, k = 1)
kerf diff --old <(git show HEAD:src/lib.rs) --new src/lib.rs --classify

# 5. Locate dynamic shell heads (`eval`, `$cmd`) across scripts and jump into $EDITOR via Collet seam (T06, k = 2)
kerf sh --locs scripts/*.sh | seam --locate=nul | __collet_edit_loc
```

---

## 4-Ring Architecture & Right-Sized Verification Boundaries

`kerf` separates pure Ring-0 deductive invariants from Ring-1 differential consumer testing and Ring-3 OS containment:

| Ring / Verifier | Crate / Gate | Contract & Verification Boundary |
| :--- | :--- | :--- |
| **Ring 0 (`kerf-kernel`)** | `crates/kerf-kernel` (`#![no_std]`, 0 deps, `effects = []`) | Harvested `splicery-splice` parallel byte-splice kernel (`types`, `validate`, `render`, `convenience`, compact `~540` SLOC advisory band across small modules) extracted via Charon/Aeneas with **25 Lean 4 theorems (`K3`)** calibrated via single-session `Tauten.Calibrate` (`failures = 0`). |
| **Ring 1 (`kerf-grammars`)** | `crates/kerf-grammars` (`effects = []`) | $O(\|B\|)$ codecs (`md`, `sh`, `toml`, `yaml`/`--json`, `diff` + full-blob token-stream lexers), `regex-automata` `.kerf` scanner, `schema` deriver, and Tree-Context $C_G[\cdot]$ validator; gated by **surgical `#[cfg(kani)]` + 7 `libFuzzer` targets + 5 differential consumer suites (`H5`: `toml`/Cargo, `serde_json`, `pulldown-cmark`, `bash -n`/`shfmt`, `saphyr`/YAML 1.2)**. |
| **Ring 2 (`kerf-cli`)** | `crates/kerf-cli` (`effects = []`) | CLI drivers for the 8 subcommands over narrow `FsRead` / `Fs` ports + `Output`, canonical `E0101–E0601` diagnostics (`every_code`), and crash-exploring `MemFs::explore_cuts` conformance. |
| **Ring 3 (`kerf`)** | `crates/kerf` (`Files`-only `#[tauten::startup]`) | Thin binary minting **only `Files`**, enforcing `--root` containment (default CWD, `E0104`) and component-by-component `openat(..., O_NOFOLLOW \| O_DIRECTORY)` traversal inside `#[tauten::must_finish]` `AtomicFileTx`. |
| **Alloy 6 models** | `models/relational/` | Bounded checks of the design, not of code. `KerfInPlace.als`: what `splice --in-place` does to a file while a second Kerf, editors, programs that save by rename, and crashes act on it. `KerfEditSets.als`: one file and one edit set give one result, in any order of arrival, and a filter changes the text as asked or refuses. Run with `models/relational/calibrate.py`. `KerfInPlace.als` is frozen and is not evidence; its subject goes to an executable world, see `docs/checks/in-place-protocol-facts.md`. That a second Kerf can discard the first one's result, as RFC 4 is written, was replayed with the system calls on ext4. |
| **Tauten v2.11 + Basis Gate** | `tauten.v2.toml` + `scripts/check_basis.py` / `tests/basis.rs` | Zero ratchets, zero baselines, `tests/tauten-planted/` meta-tests, and non-circular 29-carrier / 7-competitor BFS reachability ($k \le 3$) + deletion irredundancy ($\ge 1$ task broken per subcommand). |

---

## Permanent Non-Goals (Anti-Bloat Iron Laws)

- **NO `"Unstructured Bytes + Output Schema → Values"` magic (The Codomain Fallacy):** Concrete grammar $G$ always precedes and derives JSON Schema $S(G)$.
- **NO `"net"`, NO `"process"`, NO `"clock"`, NO `"unsafe"`:** `kerf` never makes network calls, never spawns child tools, never reads clocks, and forbids `unsafe` workspace-wide.
- **NO custom query DSL or interactive TUI:** Filtering belongs to `jq` and `duckdb`; interactive browsing and picking belong to Collet (`seam`, `stride pick`) and `strop`.
- **NO backtracking regexes or PEGs:** `fancy-regex` and `pcre2` are banned; all scanning runs in linear time over `regex-automata` + stack depth $\le 64$.

---

## Documentation

- [AGENTS.md](AGENTS.md) — Five Iron Laws, 4-ring authority & complexity rules, Charon/Aeneas coding discipline, and verification boundaries.
- [RFC Registry](docs/rfcs/README.md) — The 4 accepted clean-slate RFCs governing Kerf 1.0.
- [Decision brief](docs/decision-brief.md) and [world charter](docs/world-charter.md) — The brief is a draft awaiting the owner; the charter was accepted by the owner on 1 January 2027, as proposed. See also the [design inventory](docs/world-inventory.md) they cite.
- [The Living Model](docs/model/README.md) — Physical substrates, adversaries, Host Assumptions `H1–H5`, Axioms `K1–K6`, Verification Boundaries, Non-Circular Basis, and Architecture.
- [Executable Basis Manifests](docs/basis/) — Declarative `tools.toml` and `tasks.toml` (`T01–T24`) verified by `python3 scripts/check_basis.py`.

## License

MIT — see [LICENSE](LICENSE).
