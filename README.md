> **`kerf` is a pure, linear-time, span-indexed parsing and byte-splicing lens CLI that maps concrete-syntax files (Markdown, Bash, TOML, YAML, Unified Diffs, and declarative $O(n)$ micro-grammars) to schema-locked streaming JSONL carrying exact root-file `collet.loc.v1` and `[lo, hi)` byte spans — and applies digest-verified, comment-preserving, `PutGet`-checked parallel byte splices back to disk with zero query DSL and zero `net`/`process`/`clock` authority.**

# kerf

In joinery, a **kerf** is the exact, bounded cut `[lo, hi)` measured in the original material's coordinates so pieces join cleanly without splintering surrounding wood.

Conventional CLI format processors (`yq`, AST pretty-printers, regex `sed` scripts, and ad-hoc linters) break at one of two physical extremes:

1. **Regex & hunk-local scraping fails LangSec soundness:** Line regexes match tokens inside fenced code blocks when aiming for prose, miss shell commands nested inside `$(...)` or heredocs, hang on pathological backtracking inputs (ReDoS), and misclassify isolated `-U1` diff hunks whose block comment or raw string opened 40 lines earlier.
2. **AST parse-mutate-serialize destroys the complement:** Parsing `Cargo.toml`, `compose.yaml`, or `README.md` into an in-memory value tree and re-serializing clobbers inline `# comments`, blank lines, key order, quote styles, hex/underscore numeric literals, and CRLF endings—or worse, raw string substitution allows `"8080\nallow_root = true"` syntax injection.

**`kerf`** closes the single missing bidirectional machine-plane ($\mathcal{M}$) lens edge on the workstation:

$$\Sigma^* \text{ (Concrete Syntax } G\text{)} \;\underset{\text{kerf splice (put)}}{\overset{\text{kerf }\langle G\rangle\text{ (get)}}{\rightleftarrows}}\; \text{Stream}\big\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\big\rangle$$

- **Pure $\mathcal{M}$-plane static `musl` codec:** `< 1.5 ms` cold start, `~2 MB` binary, zero TUI, zero PTY, zero query DSL—preserving Collet $\mathcal{B}_2$'s `|Tier 1| = 4` interactive TTY theorem while composing natively in $k \le 3$ stages with `jq`, `duckdb`, Collet (`seam`, `stride pick`, `reel`), `strop`, and `tally`.
- **Minimal physical authority (`Files`-only):** Zero `"net"`, zero `"process"` (never spawns child tools), zero `"clock"`, and `#![forbid(unsafe_code)]` across every crate.

---

## Six Minimal Orthogonal Axioms (`K1–K6`)

| Axiom | Name | Mathematical Guarantee |
| :--- | :--- | :--- |
| **K1** | **Span-Composition Functoriality** | Scanning any sub-slice `(B, [p_lo, p_hi))` (e.g., `--in md:prose` or `--in md:fences[sh]`) emits `[lo, hi)` byte intervals and 1-based `(line, col)` locations in **root buffer coordinates**: `B[lo..hi] == (B[p_lo..p_hi])[lo - p_lo .. hi - p_lo]` and `compose_loc(loc_B(p_lo), loc_slice) == loc_B(lo)`. |
| **K2** | **Static Linear-Time Totality ($O(\|G\|\cdot\|B\|)$)** | Every built-in codec and admitted `.kerf` micro-grammar compiles to a non-backtracking automaton + bounded delimiter-counter stack ($\le 64$); nullable loops, ambiguity, and left recursion are refused statically at grammar compile time before reading byte 0. |
| **K3** | **Constant-Complement Byte Conservation (`GetPut`)** | Harvests **`splicery-splice`'s 25 Aeneas-proved Lean 4 theorems**: `kerf splice` verifies `sha256(disk) == capture`, enforces UTF-8 boundaries and pairwise disjointness (`prepare_ok_iff`), is order-independent (`prepare_order_independent`), copies untouched complement bytes/comments/CRLF verbatim from $B$ (`render_spec`), and performs **zero disk writes** on `no_change`. |
| **K4** | **`PutGet` & Sibling-Conservation Closure** | Under `kerf splice --grammar G`, candidate $B'$ is re-parsed by $P_G$ before atomic `temp + fsync + renameat` commit and accepted iff (i) zero syntax diagnostics, (ii) edited spans parse to their requested target construct, and (iii) every untouched sibling node maps bijectively to `shift_Δ(s_j)` with identical kind and value—defeating `"8080\nallow_root = true"` syntax injection. |
| **K5** | **Honest Construct Soundness (Fail-Closed)** | `kerf sh` descends recursively into `$(...)`, `` `...` ``, `<(...)`, subshells, and heredocs, marking non-literal command heads (`eval`, `$cmd`, `source`) with `dynamic_head: true`. `kerf diff --classify` lexes **entire before and after blobs** (refusing isolated `-U1` hunks!) into `code \| string \| comment \| whitespace \| unknown`; `semantic_change == false` iff `code + string + unknown == 0`. |
| **K6** | **Native Collet $\mathcal{B}_2$ JSONL + Derived `schema`** | Streaming JSONL (`Stream<Rec<S(G)>>`, zero outer array envelopes), root `path`, `sha256`, `span: [lo, hi)`, `line`, `col`, opt-in `--locs` (`collet.loc.v1`), and closed `draft-2020-12` JSON Schema derived directly from grammar $G$ via `kerf schema`. |

---

## The 8 Orthogonal Subcommands & $k \le 3$ Composition

`kerf` exposes **8 strictly irredundant subcommands** (`md`, `sh`, `toml`, `yaml`, `diff`, `scan`, `splice`, `schema`), verified by the `24/24` (`T01–T24`) executable completeness & deletion-irredundancy gate in [`docs/basis/`](docs/basis/) and `tests/basis.rs`:

| Subcommand | Signature & Role |
| :--- | :--- |
| `kerf md [FILE...] [--select frontmatter\|sections\|fences\|tables\|prose] [--locs]` | Total $O(n)$ CommonMark + GFM tables + YAML/TOML frontmatter + exact inner/outer fence & prose spans. |
| `kerf sh [FILE... \| -c CMD] [--locs]` | Total $O(n)$ POSIX/Bash command tree descending into `$(...)`, backticks, `<(...)`, subshells, and heredocs with `dynamic_head: bool`. |
| `kerf toml [FILE...] [--select items\|comments] [--locs]` | Total $O(n)$ TOML 1.0 key-path, key/value/container `[lo, hi)` byte spans, and comment spans. |
| `kerf yaml [FILE...] [--json] [--locs]` | Total $O(n)$ alias-safe YAML 1.2 Core Schema + strict RFC 8259 JSON (`--json`) key-path, scalar/container, and comment spans. |
| `kerf diff ([PATCH] \| --old A --new B \| --old-dir A --new-dir B) [--classify] [--locs]` | Unified diff parser (`collet.loc.v1`) and `Files`-only full-blob lexical token-intersection classifier (`K5`). |
| `kerf scan (-g FILE.kerf \| -e PAT \| --rules RULES.toml) [--in Selector] [FILE...] [--locs]` | Guaranteed $O(\|G\|\cdot\|B\|)$ micro-grammar scanner & declarative lint runner composed over `--in md:prose` or `--in md:fences[LANG]` (`K1`, `K2`). |
| `kerf splice [--grammar G] [--merge OVERLAY] [--diff \| --in-place \| --check] [SPEC_JSONL]` | Digest-pinned, order-independent, comment-preserving parallel byte splicer with `PutGet` sibling-conservation verification (`K3`, `K4`). |
| `kerf schema (<fmt> \| -g FILE.kerf)` | Pure `draft-2020-12` JSON Schema deriver $G \mapsto S(G)$ for built-in codecs and user `.kerf` grammars (`K6`). |

```sh
# 1. Extract inline ⟦cite …⟧ pins strictly from Markdown prose (ignoring code fences) with root spans into tally (k = 2)
kerf scan -e '⟦cite ' id:@slug '⟧' --in md:prose docs/ | tally ingest --citations

# 2. Bump serde across Cargo.toml preserving 100% of # comments & formatting, refusing TOML sibling injection (k = 3)
kerf toml Cargo.toml \
  | jq -c 'select(.key_path == ["workspace","dependencies","serde","version"]) | {path, sha256, span: .value_span, replace: "\"1.0.219\""}' \
  | kerf splice --grammar toml --in-place

# 3. Audit workspace tauten.v2.toml effect budgets in DuckDB SQL with zero custom query DSL (k = 2)
kerf toml tauten.v2.toml \
  | duckdb -c "SELECT key_path[2] AS component, value FROM read_json_auto('/dev/stdin') WHERE key_path[3] = 'effects'"

# 4. Prove a refactoring change is comment/whitespace-only over full before/after blobs (k = 1, zero hunk blindness)
kerf diff --old <(git show HEAD:src/lib.rs) --new src/lib.rs --classify

# 5. Navigate dynamic shell heads (`eval`, `$cmd`) across scripts directly into strop via Collet seam (k = 2)
kerf sh --locs scripts/*.sh | seam --locate=nul | __collet_edit_loc
```

---

## Clean 4-Ring Architecture & Non-Overlapping Verification Matrix

`kerf` targets **`~9,500` prod Rust SLOC** (`~1,800` SLOC in Ring 0 `kerf-kernel`), static Linux x86_64 `musl`, and **one authoritative formal verifier per failure class**:

| Ring / Verifier | Crate / Gate | Contract & Proof Obligation |
| :--- | :--- | :--- |
| **Ring 0 (`kerf-kernel`)** | `crates/kerf-kernel` (`#![no_std]`, 0 deps, `effects = []`) | 4 pure calculi (`span`, `automaton`, `splice`, `classify`) extracted via Charon/Aeneas (`split = "module"`) with **40 Lean 4 theorems** (25 harvested from `splicery-splice` + 15 for `K1`/`K2`/`K4`/`K5`) calibrated via single-session `Tauten.Calibrate` (`failures = 0`, **`< 2 min`**). |
| **Ring 1 (`kerf-grammars`)** | `crates/kerf-grammars` (`effects = []`) | Total $O(n)$ codecs (`md`, `sh`, `toml`, `yaml`/`json`, `diff` + full-blob lexers), `.kerf` compiler, `draft-2020-12` schema deriver, `PutGet`/sibling validator, `#[tauten::persisted]` JSONL & `collet.loc.v1` types; verified by **surgical `#[cfg(kani)]` + `libFuzzer`** (incl. ReDoS & injection harnesses). |
| **Ring 2 (`kerf-cli`)** | `crates/kerf-cli` (`effects = []`) | CLI drivers for the 8 subcommands over narrow `FsRead` / `Fs` ports + `Output`, shared preview/apply splice pipeline, structured `Diagnostic` codes (`every_code`), and crash-exploring `MemFs::explore_cuts` conformance. |
| **Ring 3 (`kerf`)** | `crates/kerf` (`Files`-only `#[tauten::startup]`) | Thin binary minting **ONLY `Files`** (`FsRead` + descriptor-contained `#[tauten::must_finish]` `AtomicFileTx`: `temp + fsync + O_NOFOLLOW verify + renameat + fsync(dir)`). Zero `Net`, zero `Processes`, zero `Clocks`, zero `unsafe`. |
| **Tauten v2.11 + Basis Gate** | `tauten.v2.toml` + `tests/basis.rs` | Zero ratchets, zero baselines, `tests/tauten-planted/` meta-tests, and pure `effects = []` compile-time BFS proving **`24/24` completeness at $k \le 3$** and **100% deletion irredundancy** across all 8 subcommands. |

---

## Permanent Non-Goals (Anti-Bloat Iron Laws)

- **NO `"Unstructured Bytes + Output Schema → Values"` magic (The Codomain Fallacy):** Concrete grammar $G$ always precedes and mechanically derives JSON Schema $S(G)$. `kerf` never guesses structure with heuristics or LLMs.
- **NO `"net"`, NO `"process"`, NO `"clock"`, NO `"unsafe"`:** `kerf` never makes network calls, never spawns child tools (`git`, `python`, `sh`), never reads wall/monotonic clocks, and forbids `unsafe` workspace-wide.
- **NO custom query DSL or interactive TUI:** Filtering and projection belong to `jq` and `duckdb`; interactive browsing, fuzzy picking, and editing belong to Collet (`seam`, `stride pick`) and `strop`.
- **NO backtracking regexes or PEGs:** Every grammar executes in guaranteed linear time $O(|G|\cdot|B|)$ with stack depth $\le 64$.

---

## Documentation

- [AGENTS.md](AGENTS.md) — Five Iron Laws, 4-ring SLOC & authority budgets, Charon/Aeneas coding discipline, and verification gates.
- [RFC Registry](docs/rfcs/README.md) — The 4 accepted clean-slate RFCs governing Kerf 1.0.
- [The Living Model](docs/model/README.md) — Physical substrates, adversaries, Axioms `K1–K6`, Verification Boundaries, `T01–T24` Completeness Basis, and 4-Ring Architecture.
- [Executable Basis Manifests](docs/basis/) — Declarative `tools.toml` and `tasks.toml` (`T01–T24`) consumed by `tests/basis.rs`.

## License

MIT — see [LICENSE](LICENSE).
