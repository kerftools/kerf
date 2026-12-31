# RFC 1: Master Mathematical Model ($\mathcal{M}_{\text{kerf}}$) & Non-Circular 24-Task Completeness Basis

- **Status:** Accepted
- **Date:** 2026-12-31
- **Scope:** True mathematical identity, physical substrates ($\mathcal{B}, \mathcal{S}, \mathcal{D}, \mathcal{A}$), adversaries (`A1–A7`), explicit host assumptions (`H1–H5`), LangSec & Codomain Fallacy proof, Splicery retrospective, Meta-Axioms (`M1–M3`), Domain Axioms (`K1–K6`) with Degenerate-Tool Stress Tests, Ownership Ladder, re-sequenced `1.0-M1`..`1.0-M5` roadmap, and the non-circular 24-task Executable Completeness & Irredundancy Basis (`T01–T24`).

---

## 1. Honest Mathematical Identity (Why `kerf` Is Not a Classical `PutGet` Lens)

> **`kerf` is a linear-time, span-indexed concrete-syntax projector (`get`) paired with a digest-pinned parallel byte-splice applier (`splice`) offering optional structural Tree-Context post-validation (`--grammar G`) — built as a `Files`-only static binary with zero query DSL and zero `net`/`process`/`clock` authority.**

A classical bidirectional asymmetric lens $(get : S \to V,\; put : V \times S \to S)$ takes an updated abstract view $v' \in V$ and demands $\text{PutGet}$ ($get(put(v', s)) = v'$). Claiming `kerf` satisfies classical $\text{PutGet}$ would be mathematically false for three structural reasons:

1. **Typed Edit Operations, Not Full View Replacement:** `kerf splice` consumes a stream of targeted edit requests (`ReplaceBytes` for raw `K3` byte cuts, or `ReplaceNode` / `InsertChild` / `DeleteNode` under `--grammar G`), not a replacement JSONL projection stream $V$.
2. **Digest & Coordinate Non-Invariance:** Every record projected by $\mathsf{get}_G(B)$ embeds the cryptographic identity $\text{sha256}(B)$ and exact pre-edit root byte offsets $[lo, hi)$. For any non-noop edit producing $B' \ne B$, $\mathsf{get}_G(B')$ necessarily emits a new digest $\text{sha256}(B') \ne \text{sha256}(B)$ and shifted downstream spans $[lo + \Delta, hi + \Delta)$.
3. **Partiality & Fail-Closed Refusal:** Both $\mathsf{get}_G$ and $\mathsf{splice}_{G^?}$ are total functions into *explicit refusal sums* ($\uplus\; \text{Diag}$), rejecting malformed syntax, stale SHA-256 digests, overlapping edits, mid-CRLF cuts, or AST tree-context escapes rather than fabricating coerced outputs.

Formally, for each concrete recognizer $G$, `kerf` implements the partial-refusal operator pair:

$$\mathsf{get}_G : \Sigma^* \to \text{Stream}\big\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\big\rangle \uplus \text{Diag}, \qquad \mathsf{splice}_{G^?} : \Sigma^* \times \text{Stream}\langle\text{SpliceOp}\rangle \to \Sigma^* \uplus \text{Diag}$$

governed by **Constant-Complement Byte Conservation (`K3`)** on all splices and **Structural Tree-Context Preservation (`K4`, $C_G[\cdot]$)** whenever `--grammar G` is requested, where $S(G) = \mathsf{derive\_schema}(G)$ is the closed `draft-2020-12` JSON Schema derived deterministically from $G$ (`kerf schema`).

---

## 2. Partition of the Physical World, Adversaries & Host Assumptions

### 2.1 Four Physical Substrates

1. **$\mathcal{B}$ — Concrete-Syntax Byte Buffers ($\Sigma^*$):** Bounded ($\le 16\text{ MiB}$) byte images on disk or `stdin` (`Markdown`, `Bash`, `TOML`, `YAML`/`JSON`, `Unified Diffs`, and text scanned by declarative `.kerf` pattern tables). Unlike abstract JSON trees, $\mathcal{B}$ carries **non-semantic complement bytes** that humans and version control depend on: `# comments`, blank lines, key ordering, numeric bases (`0x1000` vs `4096`), quote styles, trailing commas, and CRLF vs LF line endings.
2. **$\mathcal{S}$ — Schema-Locked Machine Stream Plane ($\mathcal{M}$):** Newline-delimited UTF-8 JSONL pipes connecting processes in Collet $\mathcal{B}_2$ (`jq`, `duckdb`, `seam`, `stride pick`, `reel`, `strop`, `tally`). `kerf` never opens `/dev/tty`, never allocates a PTY, and never renders an alternate-screen TUI—preserving Collet $\mathcal{B}_2$'s proved `|Tier 1| = 4` interactive TTY theorem (`stride`, `seam`, `gauge`, `reel`).
3. **$\mathcal{D}$ — Co-Inhabited Persistent Worktree (`Files`):** A live directory tree concurrently read and modified by humans (`strop`), `git`, and sibling coding agents, subject to OS crash/power-loss writeback cuts, TOCTOU races, and parent/leaf symlink traversal hazards.
4. **$\mathcal{A}$ — Stochastic / Untrusted Caller Boundary:** Coding agents (`agy`, `claude`, `pi`, `writfold`), CI obligation gates (`tally gate`), and untrusted repositories supplying potentially adversarial inputs, stale byte offsets, path-traversal payloads, overlapping multi-edit batches, or unescaped replacement strings.

### 2.2 Named Adversaries (`A1–A7`)

| ID | Adversary | Concrete Failure Mode Defeated |
| :--- | :--- | :--- |
| **A1** | **The Codomain Fallacy & AST Pretty-Print Destruction** | Tools promising `"Unstructured Bytes + Desired Output Schema → Values"` smuggle heuristics/LLMs that hallucinate on ambiguity; tools following `parse → mutate AST → serialize` (`yq`, `taplo`, `shfmt`) destroy comments, blank lines, numeric formatting, and key order across untouched lines. |
| **A2** | **Algorithmic Complexity / Quadratic Retry & YAML Bombs** | Catastrophic regex backtracking `(a+)+b`, quadratic per-offset prefix restart on unanchored `TODO(TODO(TODO(...` or $10^5$ unclosed delimiters, or YAML Billion Laughs `&a [*a, *a, ...]` alias expansion causing CPU/memory hangs. |
| **A3** | **Sub-Slice Coordinate & Container-Prefix Corruption** | Stripping Markdown fences/frontmatter emits slice-local `(1, 1, [0, k))` offsets instead of root offsets; conversely, handing raw blockquote bytes `> echo hi` to a shell parser misparses blockquote prefix `>` as shell output redirection, or slicing strictly between `\r` and `\n` corrupts CRLF line endings. |
| **A4** | **Stale-Capture TOCTOU & Sequential Offset Shift** | Applying edit 2 at pre-edit offsets after edit 1 changed file length clobbers adjacent bytes; writing a batch computed against an outdated file snapshot overwrites a concurrent edit; mid-codepoint cuts corrupt UTF-8. |
| **A5** | **Tree-Context, Heredoc & YAML-Anchor Splice Injection** | Splicing `"\"1.0\"\nmalicious = true"` into a TOML value injects a new sibling key; splicing `"ok\nEOF\nrm -rf ~\ncat <<EOF"` inside a shell heredoc escapes the enclosing heredoc container; mutating a YAML `&anchor` node silently rebinds distant `*alias` consumers. |
| **A6** | **Hunk-Local Blindness, Token-Fusion/ASI Traps & Dynamic Shell Evasion** | Classifying `-U1` diff hunks misses enclosing `/* ... */` comments; naive changed-byte-class accounting marks `x = y / *p /* div */;` $\to$ `x = y /*p /* div */;` (1 deleted space!) or JS `return a` $\to$ `return\na` as "whitespace-only"; regex shell scanners miss `$(...)` or `eval "$cmd"`. |
| **A7** | **Power-Loss Truncation, `--root` Escape & Parent-Symlink Traversal** | Truncating in place with `O_TRUNC` loses user config on crash; JSONL `path: "../../etc/..."` or an intermediate symlinked parent directory under CWD escapes the worktree if only the final leaf uses `O_NOFOLLOW`. |

### 2.3 Explicit Host Assumptions (`H1–H5`)

Every safety claim states the exact environmental conditions it relies on:

- **H1 (Native Linux Local Filesystem Atomic `renameat` & Residual TOCTOU Scope):** On a **native POSIX/Linux local filesystem (`ext4`, `xfs`, `btrfs` — including WSL2's native ext4 VHDX `/home/...`, explicitly EXCLUDING Windows NTFS mounts over WSL2 9P/DrvFS `/mnt/*`, NFS/SMB, and FUSE mounts lacking atomic directory durability)**, writing a sibling temp file in `parent_fd`, calling `fsync(temp_fd)`, executing `renameat(parent_fd, temp_name, parent_fd, leaf_name)`, and calling `fsync(parent_fd)` exposes only `{B_old, B_new}` per file across power-loss cuts. Multi-file batches are **per-file atomic, not cross-file transactional**. Because POSIX `renameat(2)` lacks an atomic content-CAS predicate, `AtomicFileTx` narrows the microsecond kernel window between pre-rename SHA-256 re-verification and `renameat` using cooperative advisory `flock(LOCK_EX | LOCK_NB)`; uncooperative writers bypassing `flock` in that syscall gap remain an explicit POSIX boundary condition.
- **H2 (SHA-256 Collision Resistance):** Equal 32-byte SHA-256 digests (`capture: [u8; 32]`) over inputs $\le 16\text{ MiB}$ witness byte-identical images (`B_disk == B_captured`).
- **H3 (Validated UTF-8 & Unambiguous LF/CRLF Boundaries):** Once Ring 1 validates `core::str::from_utf8(B)`, byte offset `i <= B.len()` is a UTF-8 scalar boundary iff `i == B.len()` or `!(0x80 <= B[i] && B[i] <= 0xBF)`, and `\r\n` is an indivisible 2-byte line terminator (`E0106` forbids cuts strictly between `\r` and `\n`).
- **H4 (Vetted Workstation Pipe Algebra):** `jq`, `duckdb`, Collet (`seam`, `stride`, `reel`), `strop`, and `tally` consume streaming UTF-8 JSONL (`Stream<Rec<s>>`) and 7-field `collet.loc.v1` deterministically.
- **H5 (Differential Consumer Agreement):** `K4` Tree-Context equality ($C_G[\cdot]$) and Ring-1 codec projections hold *relative to `kerf`'s concrete recognizer $\text{parse}_G$*. Agreement between `kerf`'s recognizer and real downstream ecosystem parsers is discharged by **mandatory differential conformance suites** against `toml` (Cargo), `serde_json`, `pulldown-cmark` / CommonMark spec corpus, `bash -n` + `shfmt`, and `saphyr` / YAML 1.2 test suite.

---

## 3. First-Principles LangSec Proof: The Codomain Fallacy & Splicery Retrospective

### 3.1 Why `"Bytes + Output JSON Schema → Values"` Is Mathematically Ill-Posed

By LangSec recognizer theory, a JSON Schema $S$ defines a set of **abstract trees** (the codomain), **not** a recognizer over raw byte strings $\Sigma^*$ (the domain):

1. Distinct concrete syntaxes map to the same JSON Schema (`port = 8080 # prod` in TOML, `port: 8080` in YAML, `PORT=8080` in Bash), and distinct lexical contexts within one file share identical types (`"8080"` inside a Markdown fenced code example vs `8080` in frontmatter).
2. Any function $\Sigma^* \times \mathcal{S} \to \text{Val}(S)$ lacking an explicit concrete grammar $G$ must either guess via regexes/heuristics (unsound, `A1`/`A6`) or invoke a stochastic LLM (non-deterministic, network-dependent, unprovable).
3. A codomain-only schema erases **root byte spans** (`[lo, hi)` and `sha256(B)`), making comment-conserving byte splicing (`kerf splice`) impossible.

**The Codomain Law of `kerf`:** Concrete grammar $G$ always precedes and deterministically derives both its projector $\mathsf{get}_G$ and its `draft-2020-12` JSON Schema $S(G) = \mathsf{derive\_schema}(G)$.

### 3.2 Honest Retrospective on Splicery (`~/workspace/splicery`)

Splicery (`crates/splicery-splice` + `proofs/`) proved that a `#![no_std]`, zero-dependency safe-Rust parallel byte-splice kernel (`409` SLOC + `110` SLOC `convenience.rs`) translates cleanly to Lean 4 via Charon + Aeneas with **25 total-correctness theorems** audited against `{propext, Classical.choice, Quot.sound}`.

| Splicery Component | Verdict in `kerf` | Soundness & Architectural Reason |
| :--- | :--- | :--- |
| **`splicery-splice` pure kernel & 25 Aeneas Lean 4 theorems** (`prepare_ok_iff`, `prepare_order_independent`, `materialize_spec`, `render_spec`, `apply_at_spec`, …) | **HARVEST AS-IS** into `kerf-kernel` (split across $\le 400$ SLOC submodules) | Completely proves `K3` (SHA-256 capture identity, UTF-8 scalar boundary check, canonical sort, pairwise disjointness, original-image `Copy`, exact complement gap conservation, `no_change`). Kept clean with **zero proof-padding bloat**! |
| **External Python `proofs/mutants.py` (23 re-extracted Rust mutants)** | **UPGRADE** to single-session in-Lean `Tauten.Calibrate` (`proofs/Audit.lean`) | Eliminates 23× repeated Docker Charon/Aeneas extractions so all 25 theorems build and mutation-calibrate in **`< 2 minutes`**. |
| **Imperative `.spl` edit-recipe DSL (`edit "f" { @c := one text ... }`)** | **RETIRE** (use `jq` + `kerf splice`) | `.spl` competed with `jq` using fragile `one text "..."` substring anchors. *(Note: `.kerf` in `kerf scan` is NOT an edit/query DSL—it is strictly a tiny declarative pattern-binding table mapping named regex-safe atoms to typed JSONL fields and `draft-2020-12` JSON Schemas!)* |
| **Raw byte splicing without structural context validation** | **EXTEND** in Ring 1 with optional `--grammar G` Tree-Context equality (`K4`, $C_G[\cdot]$) | Keeps raw `K3` byte splicing explicitly available for prose sub-span edits (`T18`) while adding hole-plugged AST context equality (`ReplaceNode`/`InsertChild`/`DeleteNode`) for structured formats. |
| **Preview-only CLI delegating disk writes to Writfold RPC** | **CLOSE** via Ring 3 `--root` + component-wise `O_NOFOLLOW` `AtomicFileTx` | Makes `kerf` a self-contained standalone Unix CLI usable from any shell, Makefile, `tally gate`, or coding agent. |

---

## 4. Meta-Axioms (`M1–M3`) & Six Orthogonal Domain Axioms (`K1–K6`)

### 4.1 Meta-Axioms

- **M1 · Non-Circular Workflow Completeness ($k \le 3$) & Irredundancy ($\ge 1$):** Every workflow in the external 24-task catalogue (`T01–T24`, [`docs/basis/tasks.toml`](../basis/tasks.toml)) over shared typed carriers (`<= 32` carriers total, modeling real competitors `taplo`, `yq`, `shfmt`, `ast-grep`, `difftastic`, `rg`, `sd` honestly) factors in $k \le 3$ process stages under the soundness filters, and deleting **any one** of `kerf`'s 8 subcommands breaks **$\ge 1$** catalogue task.
- **M2 · Operational & Authority Closure (`Files`-Only, Preview Cannot Lie):** All read subcommands and `kerf splice` in stdout/`--diff`/`--check` modes take `&dyn FsRead` only (zero disk mutation); preview and `--in-place` run the **exact same** pure `prepare -> render -> [C_G]` pipeline; `no_change == true` performs zero filesystem writes.
- **M3 · Deductive Faithfulness & Right-Sized Verification:** Ring-0 Lean 4 proofs (`proofs/`) run exclusively over the Charon/Aeneas extraction of shipped `#![no_std]` `crates/kerf-kernel` code (starting with Splicery's **25 proven `K3` theorems** calibrated to `failures = 0` via `Tauten.Calibrate`, never padded with vacuous arithmetic lemmas over unvalidated parser interfaces).

### 4.2 Domain Axioms (`K1–K6`) & Mandatory Degenerate-Tool Stress Tests

#### Axiom K1 · Root-Offset Coordinates, Unambiguous CRLF & Honest `SpanRuns`
Every emitted record carries root-buffer `sha256(B)`, root byte interval `span: [lo, hi)` ($0 \le \text{lo} \le \text{hi} \le |B|$ on UTF-8 scalar boundaries), and 1-based `(line, col)` computed **once** directly from `lo` via `LineIndex` over $B$ (no relative `compose_loc`):
1. **Unambiguous LF / CRLF Law:** `\n` terminates a line; `\r\n` is a single indivisible 2-byte line terminator; slicing strictly between `\r` and `\n` is forbidden (`E0106: SplitCrlfBoundary`).
2. **Contiguous vs Prefix-Stripped Containers (`SpanRuns`):** On contiguous top-level sub-slices (top-level unfenced prose, top-level frontmatter, top-level fences, comments, unstripped `<<EOF` heredocs), `span_runs = [[lo, hi)]` (`contiguous = true`) and `B[lo..hi] == matched.as_bytes()`. On prefix-stripped non-contiguous containers (Markdown blocks inside `> ` blockquotes or list items, and tab-stripped `<<-EOF` heredocs), Ring 1 strips container prefixes into a virtual buffer paired with a piecewise-linear offset map emitting exact disjoint root `span_runs: Vec<[lo_i, hi_i)>` (`contiguous = (span_runs.len() == 1)`).

> **Degenerate-Tool Stress Test (`K1`):** A naive `--in md:fences[sh]` extractor passes raw root slice `B[p_lo..p_hi]` of a blockquoted fence (`> echo hello\n> echo world`) to `kerf sh`: `kerf sh` misparses blockquote marker `>` as file redirection `> echo`! Conversely, stripping `> ` without `SpanRuns` corrupts root byte offsets after line 1. `SpanRuns` + direct root `LineIndex::loc_at(root_lo)` defeats both bugs.

#### Axiom K2 · True Linear-Time Search & Parsing Semantics ($O(|B|)$, Stack Depth $\le 64$)
Every built-in codec is a single-pass left-to-right state machine with nesting stack depth $\le 64$, and `kerf scan` executes over a **non-backtracking linear-time automaton engine (`regex-automata` lazy DFA / bounded PikeVM)** paired with an optional **single-pass $O(|B|)$ balanced-delimiter stack scanner** (`balanced(open, close)`, depth $\le 64$). Unanchored search runs in **guaranteed $O(|G| \cdot |B|)$ single-pass time** without per-offset quadratic restart, and compile-time checks (`E0301–E0305`) reject nullable loops, rule cycles, ambiguous branches, and static stack depth $> 64$.

> **Degenerate-Tool Stress Test (`K2`):** (i) A prefix DFA naively restarted at every offset $0..|B|$ takes $O(|B|^2)$ steps on `"TODO(" ^ 50_000` with no closing `")"`. (ii) A backtracking engine wrapped in a wall-clock timeout fails `TAU-E001` (`clock` banned) and hangs on `(a+)+b`. `regex-automata` single-pass unanchored DFA/PikeVM + single-pass EOF-marking delimiter scan processes both inputs in strictly linear $O(|B|)$ steps.

#### Axiom K3 · Constant-Complement Byte Conservation (25 Harvested Splicery Theorems)
Given original buffer $B$ with `d = sha256(B)` and edit batch $E = \{e_1, \dots, e_m\}$:
1. **Admissibility (`prepare_ok_iff`):** `prepare(B, text, d, E)` accepts iff $m \le 4096$, every target and `Piece::Copy` cut carries `capture == d`, $0 \le \text{lo} \le \text{hi} \le |B|$ on UTF-8 scalar boundaries (plus Ring-1 `E0106` mid-CRLF check), $\sum |r_i| \le 16\text{ MiB}$, and start-sorted targets satisfy pairwise-disjoint `compatible`.
2. **Order Independence (`prepare_order_independent`):** Any permutation of $E$ produces identical canonical edits and identical output bytes $B'$.
3. **Verbatim Complement Conservation (`render_spec`, `same_bytes_spec`):** Every `Piece::Copy` reads immutable original $B$; every untouched complement interval $B[\text{hi}_{k-1}..\text{lo}_k]$ (comments, blank lines, numeric bases, quote styles, line endings) is copied verbatim into $B'$; and `no_change == true` iff $B' = B$ (**zero disk writes** under `--in-place`).

> **Degenerate-Tool Stress Test (`K3`):** `yq` / `taplo` / `shfmt` parse-mutate-serialize clobbers untouched comments and formatting (`render_spec` failure); sequential offset mutation corrupts multi-edit batches (`prepare_order_independent` failure); touching disk on `no_change` dirties `mtime`/inode.

#### Axiom K4 · Structural Tree-Context Preservation ($C_G[\cdot]$, Anti-Syntax-Injection)
`kerf splice` cleanly separates **Raw Byte Splice** (`--grammar` omitted: `ReplaceBytes`, governed solely by `K3`) from **Structural Tree-Context Splice** (`kerf splice --grammar G` for $G \in \{\text{toml}, \text{json}, \text{yaml}, \text{sh}, \text{md}\}$). Under `--grammar G`, every request must specify a typed tree operation—`ReplaceNode { span, replace, expected_kind }`, `InsertChild { anchor_span, replace, parent_path, expected_kind }`, or `DeleteNode { span, expected_kind }`—and candidate $B'$ is accepted iff:
1. **Zero Syntax Diagnostics:** $\text{diag}(\text{parse}_G(B)) = \emptyset$ and $\text{diag}(\text{parse}_G(B')) = \emptyset$ (else `E0503`).
2. **Per-Hole Construct Fidelity:** Replacing the targeted node(s) in $T = \text{parse}_G(B)$ (deleting `DeleteNode` targets and opening a child hole at `parent_path` for `InsertChild`) and replacing the shifted post-splice span(s) $[s'_k.\text{lo}, s'_k.\text{hi})$ in $T' = \text{parse}_G(B')$ with numbered holes $\square_1, \dots, \square_k$ maps each remaining hole $\square_k$ in $T'$ to **exactly one** AST node of `expected_kind`.
3. **Full Tree-Context Equality ($C_G(B) == C_G(B')$):** The hole-plugged AST contexts $C_G(B)$ and $C_G(B')$ are **structurally and lexically identical** from the root through every ancestor, container child list, key name, heredoc delimiter/boundary, and shifted complement leaf slice (else `E0504: TreeContextViolation`).
4. **YAML Anchor & Anchored-Ancestor Integrity (`E0505`):** Under `--grammar yaml`, any `ReplaceNode`, `DeleteNode`, **or `InsertChild`** that mutates, deletes, or inserts inside a subtree carrying an `&anchor` — **including edits below an anchored ancestor (`target.*parent` or `insert_parent.*parent`)** or introducing a new `&anchor` in the replacement hole — is refused fail-closed with `E0505: AnchorMutationForbidden` unless `--allow-alias-rebind` is explicitly passed (which records `rebound_anchors` in `kerf.splice.rep.v1`).

> **Degenerate-Tool Stress Test (`K4`):** (i) Flat disjoint-sibling checks break legitimate `T21` `--merge` key insertion (which increases child count by 1, handled cleanly by `InsertChild`'s hole in $C_G(B)$!) while failing to check ancestor container corruption. (ii) Splicing `"\"1.0\"\nmalicious = true"` in TOML or `"ok\nEOF\nrm -rf ~\ncat <<EOF"` inside a Bash heredoc changes parent child count / heredoc ancestor boundaries in $C_G(B')$, so $C_G(B) \ne C_G(B')$ refuses both with `E0504`!

#### Axiom K5 · Recursive Construct Descent & Token-Stream Trivia Equivalence
1. **`kerf sh`:** Descends recursively into pipelines, lists, subshells, brace groups, `$(...)`, backticks, `<(...)`/`>(...)`, control compounds, and unquoted `<<EOF` heredocs, emitting per-word `argv_spans: Vec<[usize; 2]>` and setting `dynamic_head = true` on any non-literal `argv[0]` or indirect execution builtin (`eval`, `source`, `.`, `exec`, dynamic `command`/`env`/`xargs`/`find`).
2. **`kerf diff --classify` ($O(|B_{\text{old}}| + |B_{\text{new}}|)$ Non-Trivia Token-Stream Equality):** Refuses isolated diff hunks (`E0402`), reads complete `B_old` and `B_new` blobs via `FsRead`, and lexes both full blobs from byte 0 into **normalized non-trivia token streams** $\mathsf{non\_trivia}(\mathsf{lex}_L(B))$—where comments and *insignificant* whitespace are dropped, **language-significant whitespace/newlines** (Python/YAML `INDENT`/`DEDENT`/`NEWLINE`, Go semicolon `SEMI_NL`, JS/TS ASI `SIGNIFICANT_NL`, `sh` `CMD_SEP_NL`) are **retained as non-trivia tokens**, and:
   $$\text{semantic\_change} == \text{false} \iff (B_{\text{old}} == B_{\text{new}}) \;\lor\; \big(L \ne \text{Unknown} \;\land\; \mathsf{ok}(\mathsf{lex}_L(B_{\text{old}})) \;\land\; \mathsf{ok}(\mathsf{lex}_L(B_{\text{new}})) \;\land\; \mathsf{non\_trivia}(\mathsf{lex}_L(B_{\text{old}})) == \mathsf{non\_trivia}(\mathsf{lex}_L(B_{\text{new}}))\big)$$

> **Degenerate-Tool Stress Test (`K5`):** Byte-interval class accounting falsely declares `x = y / *p /* div */;` $\to$ `x = y /*p /* div */;` (1 deleted `' '` byte!), JS `return a` $\to$ `return\na` (`' '` $\to$ `'\n'`), and Python indentation changes as `semantic_change == false` because only whitespace bytes changed! Under Token-Stream Equality, the non-trivia token sequence changes immediately (`[/, *, p]` disappears; `SIGNIFICANT_NL` / `INDENT` appears), forcing `semantic_change == true` in $O(|B_{\text{old}}| + |B_{\text{new}}|)$ time without quadratic Myers diff!

#### Axiom K6 · Native Collet $\mathcal{B}_2$ Streaming JSONL, `collet.loc.v1` & Derived `kerf schema`
Every projector/scanner/diff subcommand emits **streaming JSONL** (`Stream<Rec<S(G)>>`, zero outer array wrappers) carrying root `schema`, `path`, `sha256`, `span: [lo, hi)`, `line`, `col` — or, with `--locs`, canonical 7-field `collet.loc.v1` records. For every built-in codec and every admitted `.kerf` pattern table $G$, `kerf schema` deterministically derives a closed `draft-2020-12` JSON Schema $S(G)$ (`additionalProperties: false`) against which 100% of emitted records validate (including strict `i64` JSON integers for `@int`, refusing integer overflow with `E0306` rather than emitting schema-violating strings).

> **Degenerate-Tool Stress Test (`K6`):** Wrapping output in `{"matches": [...]}` forces buffering and adds a `jq -c '.matches[]'` stage ($+1$ process), breaking $k \le 3$; coercing overflowed `@int` captures to strings violates `{"type": "integer"}` downstream in DuckDB/JSON Schema validators.

---

## 5. The Ownership Ladder

| Rung | Decision | Applied in `kerf` |
| :--- | :--- | :--- |
| **4. OWN** | First-party subcommands occupying the span-indexed projection + tree-context byte-splicing slot | Exactly **8 subcommands**: `md`, `sh`, `toml`, `yaml` (incl. `--json`), `diff`, `scan`, `splice`, `schema`. |
| **3. PRESENT** | Zero-TUI machine handoff into interactive terminal instruments | Native `Stream<Rec<s>>` JSONL and 7-field `collet.loc.v1` (`--locs`) consumed directly by Collet `seam`, `stride pick --jsonl`, and `strop`. |
| **2. BRIDGE** | Declarative lint rulesets & `tally` epistemic obligation verification | `kerf scan --rules RULES.toml` and `kerf diff --classify` provide `tally`'s syntactic verifiers without hardcoding `tally` policy nouns in `kerf`. |
| **1. BORROW** | Vetted workstation giants kept permanently outside `kerf` | `jq` (predicate filtering & splice request shaping), `duckdb` (SQL over JSONL), `git` (blob extraction via `/dev/fd/*`), `rg`/`fd` (unstructured search). |

---

## 6. Non-Circular Completeness Basis (`T01–T24`) & Smart Milestone Sequencing

[`docs/basis/tools.toml`](../basis/tools.toml) and [`docs/basis/tasks.toml`](../basis/tasks.toml) use **29 shared typed carriers** (`<= 32` ceiling — zero per-task private carrier bloat!) and model **all 7 real competing CLI tools** (`taplo`, `yq`, `shfmt`, `ast-grep`, `difftastic`, `rg`, `sd`) alongside borrowed giants (`jq`, `duckdb`, `seam`, `stride`, `tally`).

### 6.1 Honest Competitor Contrast & Closure Rules
- Every invoked process counts as **$1$ stage** ($k \le 3$); zero-fork shell handoffs (`__collet_edit_loc`, `/dev/fd/*`) add **$0$ stages**. *(Interactive human picker + programmatic `jq` transform + `kerf splice`, i.e., `kerf toml | stride pick | jq | kerf splice`, is honestly counted as **$k = 4$** = $k=3$ automated splice + $+1$ interactive human selection stage, never mislabeled as $k=3$.)*
- Every `[[operator]]` declares five physical soundness flags: `destroys_comments`, `drops_root_spans`, `unsafe_regex_l3`, `requires_compiled_grammar`, and `requires_retype`.
- **Proof of Non-Circularity (`scripts/check_basis.py`):** When those 5 soundness flags are relaxed at baseline, the 7 real competitors (`taplo`, `yq`, `shfmt`, `ast-grep`, `difftastic`, `rg`, `sd`) connect shared task carriers to solve **20 / 24** workflows! When all 5 soundness laws are enforced, baseline solves **0 / 24**, proving `kerf` wins strictly on physical conservation and LangSec soundness rather than rigged carrier names.

### 6.2 The 24 Workflows (`T01–T24`) & Re-Sequenced Milestone Trajectory

- **`1.0-M1`:** Workspace, zero-ratchet `tauten.v2.toml`, non-circular `tests/basis.rs`, ports + hardened `--root` / `O_NOFOLLOW` `AtomicFileTx` (`0 / 24`).
- **`1.0-M2`:** Ring 0 `kerf-kernel` (`<= 400` SLOC submodules) & **25 harvested Splicery Lean 4 proofs** + `Tauten.Calibrate` (`0 / 24`).
- **`1.0-M3` (Core Spike — Ship End-to-End First!):** `kerf toml`, `kerf yaml --json`, `kerf splice` (raw `K3` + Tree-Context `K4` `ReplaceNode`/`InsertChild`/`DeleteNode` + `--merge` + `--in-place`), token-stream `kerf diff [--classify]` (`K5`), and `kerf schema` (built-ins) $\to$ **`10 / 24` PASS** (`T08–T10`, `T13–T16`, `T21–T23`).
- **`1.0-M4` (Differential-Tested Complex Formats & Linear Search):** `kerf md`, `kerf sh` (`argv_spans`), full YAML 1.2 `kerf yaml` (`E0505`), and `regex-automata` `kerf scan` (`--in` `SpanRuns`, `kerf schema -g`), each gated by differential consumer suites (`H5`) $\to$ **`24 / 24` PASS**.
- **`1.0-M5`:** Full offline Collet/`tally`/`jq`/`duckdb` E2E qualification, empirical static-`musl` latency/binary-size/SLOC profiling, 1.0 Coherence Audit & Website/Wiki release.

| ID | Workflow Summary | Start $\to$ Goal Carrier | $k$ | Witness Pipeline | Milestone |
| :--- | :--- | :--- | :---: | :--- | :---: |
| `T01` | Navigate Markdown section outline in `$EDITOR` without retyping | `MarkdownDoc -> EditorJump` | 2 | `kerf_md.section_locs` $\to$ `seam.locate_editor` | `1.0-M4` |
| `T02` | Verify Markdown frontmatter & required headings without regex scraping | `MarkdownDoc -> ShapeAuditVerdict` | 2 | `kerf_md.project_jsonl` $\to$ `jq.audit_md_shape` | `1.0-M4` |
| `T03` | Query GFM specification tables across `docs/` in DuckDB SQL | `MarkdownDoc -> SqlQueryResult` | 2 | `kerf_md.project_jsonl` $\to$ `duckdb.sql_md` | `1.0-M4` |
| `T04` | Audit fenced Bash inside Markdown docs with root `SpanRuns` (`K1`, `K5`) | `MarkdownDoc -> SpannedJsonl<ShNode>` | 2 | `kerf_md.project_jsonl` $\to$ `kerf_sh.audit_md_fences` | `1.0-M4` |
| `T05` | Project shell commands (`$()`, subshells, heredocs, `argv_spans`, `dynamic_head`) | `ShellDoc -> SpannedJsonl<ShNode>` | 1 | `kerf_sh.project_jsonl` | `1.0-M4` |
| `T06` | Locate dynamic/hazardous shell heads across scripts & jump into `$EDITOR` | `ShellDoc -> EditorJump` | 2 | `kerf_sh.locs` $\to$ `seam.locate_editor` | `1.0-M4` |
| `T07` | Rewrite spanned shell flag via `ReplaceNode` conserving comments & $C_{\text{sh}}[\cdot]$ | `ShellDoc -> SplicedWorktree` | 3 | `kerf_sh.project_jsonl` $\to$ `jq.plan_sh_splice` $\to$ `kerf_splice.apply_batch` | `1.0-M4` |
| `T08` | Aggregate workspace `Cargo.toml` / `tauten.v2.toml` tables in DuckDB | `TomlDoc -> SqlQueryResult` | 2 | `kerf_toml.project_jsonl` $\to$ `duckdb.sql_toml` | `1.0-M3` |
| `T09` | Update TOML version via `ReplaceNode` conserving comments & $C_{\text{toml}}[\cdot]$ | `TomlDoc -> SplicedWorktree` | 3 | `kerf_toml.project_jsonl` $\to$ `jq.plan_toml_splice` $\to$ `kerf_splice.apply_batch` | `1.0-M3` |
| `T10` | Fuzzy-pick a spanned TOML entry via `stride pick --jsonl` | `TomlDoc -> PickedRecord<TomlNode>` | 2 | `kerf_toml.project_jsonl` $\to$ `stride.pick_toml_rec` | `1.0-M3` |
| `T11` | Query YAML workflow/Compose pins in DuckDB (alias-bomb immune) | `YamlDoc -> SqlQueryResult` | 2 | `kerf_yaml.project_yaml_jsonl` $\to$ `duckdb.sql_yaml` | `1.0-M4` |
| `T12` | Pin digest in `compose.yaml` conserving comments & guarding `&anchor` (`E0505`) | `YamlDoc -> SplicedWorktree` | 3 | `kerf_yaml.project_yaml_jsonl` $\to$ `jq.plan_yaml_or_json_splice` $\to$ `kerf_splice.apply_batch` | `1.0-M4` |
| `T13` | Splice strict RFC 8259 JSON scalar (`kerf yaml --json`) under $C_{\text{json}}[\cdot]$ | `JsonDoc -> SplicedWorktree` | 3 | `kerf_yaml.project_json_jsonl` $\to$ `jq.plan_yaml_or_json_splice` $\to$ `kerf_splice.apply_batch` | `1.0-M3` |
| `T14` | Project unified diff hunks to `collet.loc.v1` and open in `$EDITOR` | `UnifiedDiffStream -> EditorJump` | 2 | `kerf_diff.patch_locs` $\to$ `seam.locate_editor` | `1.0-M3` |
| `T15` | Classify full before/after blobs via non-trivia token-stream equality (`K5`) | `BlobDiffPair -> TriviaVerdictStream` | 1 | `kerf_diff.classify_tokens` | `1.0-M3` |
| `T16` | Feed full-directory non-trivia token verdicts into `tally witness` | `BlobDiffPair -> TallyLedgerState` | 2 | `kerf_diff.classify_tokens` $\to$ `tally.witness_trivia_diff` | `1.0-M3` |
| `T17` | Extract inline `⟦cite …⟧` pins from `--in md:prose` into `tally` | `MarkdownWithPattern -> TallyLedgerState` | 2 | `kerf_scan.match_in_prose` $\to$ `tally.ingest_citations` | `1.0-M4` |
| `T18` | Rewrite prose pattern tokens via raw `K3` byte splice leaving fences intact | `MarkdownWithPattern -> SplicedWorktree` | 3 | `kerf_scan.match_in_prose` $\to$ `jq.plan_prose_splice` $\to$ `kerf_splice.apply_batch` | `1.0-M4` |
| `T19` | Run declarative `.kerf` lint ruleset (`--rules`) & jump to findings in `seam` | `DocTreeWithRuleset -> EditorJump` | 2 | `kerf_scan.rules_locs` $\to$ `seam.locate_editor` | `1.0-M4` |
| `T20` | Project custom log/domain syntax via `.kerf` table into DuckDB SQL | `CustomTextWithGrammar -> SqlQueryResult` | 2 | `kerf_scan.grammar_jsonl` $\to$ `duckdb.sql_scan` | `1.0-M4` |
| `T21` | Merge TOML overlay (`--merge`) via `ReplaceNode` + `InsertChild` under $C_{\text{toml}}[\cdot]$ | `TomlOverlayPair -> SplicedWorktree` | 1 | `kerf_splice.merge_overlay` | `1.0-M3` |
| `T22` | Preview multi-file digest-pinned splice batch as unified diff in `seam` | `SpliceReqStream -> DiffReviewSession` | 2 | `kerf_splice.preview_diff` $\to$ `seam.view_diff` | `1.0-M3` |
| `T23` | Derive closed `draft-2020-12` JSON Schema for a built-in `kerf` codec | `BuiltinCodecId -> JsonSchema202012` | 1 | `kerf_schema.derive_builtin` | `1.0-M3` |
| `T24` | Derive closed `draft-2020-12` JSON Schema $S(G)$ from a `.kerf` file | `KerfGrammarDoc -> JsonSchema202012` | 1 | `kerf_schema.derive_custom` | `1.0-M4` |

### 6.3 Deletion Irredundancy Across All 8 Subcommands (Iron Law 1: $\ge 1$ Task Broken)
Every owned subcommand breaks $\ge 1$ task when removed (`scripts/check_basis.py`):
`kerf_toml` (**3**: `T08–T10`), `kerf_yaml` (**3**: `T11–T13`), `kerf_diff` (**3**: `T14–T16`), `kerf_splice` (**7**: `T07, T09, T12, T13, T18, T21, T22`), `kerf_schema` (**2**: `T23, T24`), `kerf_md` (**4**: `T01–T04`), `kerf_sh` (**4**: `T04–T07`), `kerf_scan` (**4**: `T17–T20`).

---

## 7. Statelessness & Clean-Slate Coherence Map

- **100% Stateless on Disk:** `kerf` creates zero `.kerf/` cache directories, zero background daemons, and zero SQLite stores.
- **Clean-Slate Harvest & Decommissioning:** `splicery-splice` is harvested cleanly into `crates/kerf-kernel/src/{types,validate,render,convenience}.rs` ($\le 200$ SLOC per module) without `.spl` parser crates, Writfold RPC envelopes, or Python `mutants.py`. All superseded pre-audit concepts (lens/`PutGet` claims, flat disjoint-sibling bijection, byte-class Myers diff `--classify`, `compose_loc`, and toy prefix `AutomatonSpec`) are retired permanently across all RFCs, docs, basis manifests, and issues.
