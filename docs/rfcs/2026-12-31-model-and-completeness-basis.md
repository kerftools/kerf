# RFC 1: Master Mathematical Model ($\mathcal{M}_{\text{kerf}}$) & 24-Task Completeness Basis

- **Status:** Accepted
- **Date:** 2026-12-31
- **Scope:** Physical substrates, adversaries (`A1–A7`), host assumptions (`H1–H4`), LangSec & Codomain Fallacy analysis, Splicery retrospective, Meta-Axioms (`M1–M3`), Domain Axioms (`K1–K6`) with Degenerate-Tool Stress Tests, Ownership Ladder, and the 24-task Executable Completeness & Irredundancy Basis (`T01–T24`).

---

## 1. One-Sentence Mathematical Identity

> **`kerf` is a pure, linear-time, span-indexed parsing and byte-splicing lens CLI that maps concrete-syntax files (Markdown, Bash, TOML, YAML, Unified Diffs, and declarative $O(n)$ micro-grammars) to schema-locked streaming JSONL carrying exact root-file `collet.loc.v1` and `[lo, hi)` byte spans — and applies digest-verified, comment-preserving, `PutGet`-checked parallel byte splices back to disk with zero query DSL and zero `net`/`process`/`clock` authority.**

Formally, for every concrete grammar $G$ in `kerf`'s closed built-in basis or admitted declarative `.kerf` micro-grammar family, `kerf` implements a total bidirectional constant-complement lens:

$$\Sigma^* \text{ (Concrete Syntax } G\text{)} \;\underset{\mathsf{put}_G\;\text{(kerf splice)}}{\overset{\mathsf{get}_G\;\text{(kerf }\langle G\rangle\text{)}}{\rightleftarrows}}\; \text{Stream}\big\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\big\rangle$$

where $S(G)$ is the `draft-2020-12` JSON Schema **mechanically derived** from $G$ (`kerf schema`).

---

## 2. Partition of the Physical World & Named Adversaries

Before naming commands or flags, we partition the physical substrates `kerf` inhabits:

### 2.1 Four Physical Substrates

1. **$\mathcal{B}$ — Concrete-Syntax Byte Buffers ($\Sigma^*$):** Bounded ($\le 16\text{ MiB}$) byte images on disk or `stdin` (`Markdown`, `Bash`, `TOML`, `YAML`/`JSON`, `Unified Diffs`, and domain text matching `.kerf` micro-grammars). Unlike abstract JSON trees, $\mathcal{B}$ carries **non-semantic complement structure** that humans and version control depend on: `# comments`, blank lines, key ordering, numeric bases (`0x1000` vs `4096`), quote styles, trailing commas, and CRLF vs LF line endings.
2. **$\mathcal{S}$ — Schema-Locked Machine Stream Plane ($\mathcal{M}$):** Newline-delimited UTF-8 JSONL pipes connecting processes in Collet $\mathcal{B}_2$ (`jq`, `duckdb`, `seam`, `stride pick`, `reel`, `strop`, `tally`). `kerf` never opens `/dev/tty`, never allocates a PTY, and never enters alternate screen—so adding `kerf` preserves Collet $\mathcal{B}_2$'s proved `|Tier 1| = 4` interactive TTY partition (`stride`, `seam`, `gauge`, `reel`).
3. **$\mathcal{D}$ — Co-Inhabited Persistent Worktree (`Files`):** A live POSIX/WSL2 filesystem directory tree concurrently observed and edited by humans (`strop`), `git`, and sibling coding agents, subject to OS crash/power-loss writeback cuts and symlink traversal hazards.
4. **$\mathcal{A}$ — Stochastic / Untrusted Caller Boundary:** Coding agents (`agy`, `claude`, `pi`, `writfold`), CI obligation gates (`tally gate`), and untrusted repositories supplying potentially adversarial inputs, stale byte offsets, overlapping multi-edit batches, or unescaped replacement strings.

### 2.2 Named Adversaries (`A1–A7`)

| ID | Adversary | Concrete Failure Mode Defeated |
| :--- | :--- | :--- |
| **A1** | **The Codomain Fallacy & AST Pretty-Print Destruction** | Tools promising `"Unstructured Bytes + Desired Output Schema → Values"` smuggle heuristics/LLMs that hallucinate on ambiguity; tools following `parse → mutate AST → serialize` (`yq`, format-rewriting CLIs) destroy comments, blank lines, numeric formatting, and key order across untouched lines. |
| **A2** | **Algorithmic Complexity / ReDoS & YAML Bombs** | Pathological inputs ($10^5$ unclosed backticks, catastrophic backtracking `(a+)+b`, left-recursive PEGs, or YAML Billion Laughs `&a [*a, *a, ...]` alias graphs) causing exponential CPU/memory hangs. |
| **A3** | **Sub-Slice Coordinate Drift** | Extracting fenced `sh` code or Markdown `prose` by substring stripping emits slice-local `(line=1, col=1, span=[0, k))` coordinates; feeding those spans to `$EDITOR` or `splice` jumps to or overwrites the top of the root file. |
| **A4** | **Stale-Capture TOCTOU & Offset-Shift Corruption** | Applying edit 2 at pre-edit offsets after edit 1 changed file length clobbers adjacent bytes; writing a batch computed against an outdated file snapshot silently overwrites a concurrent user edit; mid-codepoint cuts corrupt UTF-8. |
| **A5** | **Syntax & Sibling-Splice Injection (`PutGet` Violation)** | Splicing untrusted scalar text `"8080\nallow_root = true"` into `port = 8080` in `config.toml` satisfies byte-level non-overlap (`K3`) and even parses as valid TOML, while silently injecting a brand-new sibling key `allow_root = true`! |
| **A6** | **Hunk-Local Lexer Blindness & Dynamic Shell Evasion** | Classifying a `-U1` git diff hunk in isolation misclassifies code inside/outside a `/* ... */` block comment or raw string/heredoc opened 50 lines above the hunk; regex shell scanners miss `$(rm -rf /)` or `$CMD --no-verify`. |
| **A7** | **Power-Loss Truncation & Symlink Escape** | Truncating a target file with `O_TRUNC` loses user config on power loss; following a worktree symlink during `--in-place` writes outside the target directory. |

### 2.3 Explicit Host Assumptions (`H1–H4`)

Every theorem and safety claim states the exact host assumptions it relies on:

- **H1 (Same-Directory Atomic `renameat` & `fsync`):** On a POSIX/Linux local filesystem directory opened via descriptor-contained `*at` syscalls, writing a sibling temporary file, calling `fsync(temp_fd)`, executing `renameat(dir_fd, temp_name, dir_fd, target_name)`, and calling `fsync(dir_fd)` exposes only `{B_old, B_new}` to concurrent readers and post-crash recovery.
- **H2 (SHA-256 Collision Resistance):** Equal 32-byte SHA-256 digests (`capture: [u8; 32]`) over inputs $\le 16\text{ MiB}$ witness byte-identical images (`B_disk == B_captured`).
- **H3 (Validated UTF-8 Text Captures):** Once Ring 1 validates `core::str::from_utf8(B)` on text capture admission, byte offset `i <= B.len()` is a UTF-8 scalar boundary iff `i == B.len()` or `!(0x80 <= B[i] && B[i] <= 0xBF)`.
- **H4 (Vetted Workstation Pipe Algebra):** `jq`, `duckdb`, Collet (`seam`, `stride`, `reel`), `strop`, and `tally` consume streaming UTF-8 JSONL (`Stream<Rec<s>>`) and `collet.loc.v1` deterministically.

---

## 3. First-Principles LangSec Proof: The Codomain Fallacy & Splicery Retrospective

### 3.1 Why `"Bytes + Output JSON Schema → Values"` Is Mathematically Ill-Posed

A recurring anti-pattern in agent tooling proposes a universal extractor `extract(bytes: &[u8], target_schema: JsonSchema) -> JsonValue`. By LangSec recognizer theory, a JSON Schema $S$ defines a set of **abstract trees** (the codomain), **not** a quotient or recognizer over raw byte strings $\Sigma^*$ (the domain):

1. Distinct concrete syntaxes map to the same JSON Schema (`port = 8080 # prod` in TOML, `port: 8080` in YAML, `PORT=8080` in Bash), and distinct lexical constructs within one syntax have identical types (`"8080"` inside a fenced code example vs `8080` in frontmatter).
2. Any function $\Sigma^* \times \mathcal{S} \to \text{Val}(S)$ lacking an explicit concrete grammar $G$ must either guess via heuristics/regexes (unsound, Adversary `A1`/`A6`) or call a stochastic LLM (non-deterministic, slow, network-dependent, unprovable).
3. Even worse, a codomain-only schema forgets **byte provenance** (`[lo, hi)` and complement trivia), making bidirectional `put` (`kerf splice`) impossible without destroying comments.

**The Codomain Law of `kerf`:** The concrete grammar $G$ is **always** the primary input object. Both the recognizer $P_G : \Sigma^* \to \text{Stream}\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\rangle$ and the `draft-2020-12` JSON Schema $S(G) = \mathsf{derive\_schema}(G)$ are total deterministic functions of $G$.

### 3.2 Retrospective on Splicery (`~/workspace/splicery`) — What We Harvest & What We Retire

Splicery (`crates/splicery-splice` + `proofs/`) proved that a `#![no_std]`, zero-dependency safe-Rust parallel byte-splice kernel (`409` SLOC) can be translated directly to Lean 4 via Charon + Aeneas with **25 total-correctness theorems** audited against Lean's 3 standard axioms (`propext`, `Classical.choice`, `Quot.sound`).

| Splicery Component | Verdict in `kerf` | Architectural Reason |
| :--- | :--- | :--- |
| **`splicery-splice` pure kernel & 25 Aeneas Lean 4 theorems** (`prepare_ok_iff`, `prepare_order_independent`, `materialize_spec`, `render_spec`, `apply_at_spec`, …) | **HARVEST & EXTEND** into `kerf-kernel::splice` | Already solves `K3` (SHA-256 capture identity, UTF-8 boundary check, canonical sort, pairwise disjointness, original-image `Copy`, exact gap conservation, `no_change`). Extended in `kerf` with `K4` sibling span-shift bijection (`Sibling.lean`). |
| **External Python `proofs/mutants.py` (23 re-extracted Rust mutants)** | **UPGRADE** to single-session in-Lean `Tauten.Calibrate` (`proofs/Audit.lean`) | Eliminates 23× repeated Charon/Aeneas Docker invocations, keeping full 40-theorem proof + mutation calibration under **`< 2 minutes`**. |
| **Custom `.spl` recipe language (`edit "f" { @c := one text ... }`)** | **RETIRE** (zero custom DSL) | Agents and developers already speak `jq` and `duckdb`. Standardizing on `kerf <G> \| jq \| kerf splice` eliminates learning a bespoke Turing-incomplete recipe syntax while composing over *real parsed AST spans* instead of brittle substring `one text "..."` matching! |
| **Raw byte splicing without post-splice grammar check** | **CLOSE** via `K4` (`kerf splice --grammar G`) | Raw byte cuts cannot detect `"8080\nallow_root = true"` syntax injection; `kerf` re-parses $B'$ in memory and enforces `PutGet` + Sibling Conservation before atomic commit. |
| **Preview-only CLI delegating disk writes to Writfold RPC** | **CLOSE** via Ring 3 `Files`-only `AtomicFileTx` | Makes `kerf` a self-contained standalone Unix lens CLI usable from any shell, Makefile, `tally gate`, or coding agent (`agy`, `claude`, `pi`, `writfold`). |

---

## 4. Meta-Axioms (`M1–M3`) & Six Orthogonal Domain Axioms (`K1–K6`)

### 4.1 Meta-Axioms

- **M1 · Bounded Workflow Completeness & Irredundancy ($k \le 3$):** Every workflow in the external 24-task catalogue (`T01–T24`, [`docs/basis/tasks.toml`](../basis/tasks.toml)) factors in $k \le 3$ process stages under Collet closures **C1–C5**, and deleting any one of `kerf`'s 8 subcommands breaks $\ge 2$ tasks (`tests/basis.rs`).
- **M2 · Operational & Authority Closure (`Files`-Only, Preview Cannot Lie):** All read subcommands and `kerf splice --diff/--check` require only `FsRead` (zero disk mutation); `kerf splice` preview and `--in-place` execute the **exact same** pure `prepare -> render -> PutGet` pipeline so preview can never lie; `no_change == true` performs zero filesystem writes.
- **M3 · Deductive Faithfulness:** Every Ring-0 theorem in `proofs/` is proved over the Charon/Aeneas translation of the shipped `crates/kerf-kernel` Rust code (never a hand-written shadow model), including all refusal branches and integer capacity bounds, and calibrated to `failures = 0` via `Tauten.Calibrate`.

### 4.2 Domain Axioms (`K1–K6`) & Mandatory Degenerate-Tool Stress Tests

#### Axiom K1 · Span-Composition Functoriality (Root-Coordinate Conservation)
For any root buffer $B \in \Sigma^*$ and valid UTF-8 sub-slice anchor $p = ([p_{\text{lo}}, p_{\text{hi}}), \text{loc}_B(p_{\text{lo}}))$ with $0 \le p_{\text{lo}} \le p_{\text{hi}} \le |B|$, running any codec or `.kerf` scanner $P$ on $B[p_{\text{lo}}..p_{\text{hi}}]$ and lifting via `kerf_kernel::span` satisfies for every emitted record $r$:
$$p_{\text{lo}} \le r.\text{lo} \le r.\text{hi} \le p_{\text{hi}}, \quad B[r.\text{lo}..r.\text{hi}] = (B[p_{\text{lo}}..p_{\text{hi}}])[r.\text{lo}-p_{\text{lo}} .. r.\text{hi}-p_{\text{lo}}], \quad (r.\text{line}, r.\text{col}) = \text{loc}_B(r.\text{lo})$$
and lifting is a functor: $\text{lift}(p, \text{lift}(q, r)) = \text{lift}(p \circ q, r)$ and $\text{lift}(\text{id}_B, r) = r$.

> **Degenerate-Tool Stress Test (`K1`):** A naive sub-slice scanner strips outer Markdown fences/frontmatter, runs an inner scanner on the substring, and shifts locations by `line = base_line + rel_line - 1, col = rel_col`. On any inline sub-slice starting at column $c_0 > 1$ (e.g., an inline span or frontmatter value on line 1 of the slice), `rel_line == 1` has root column `c_0 + rel_col - 1`, whereas `rel_line >= 2` resets to `rel_col`! `compose_loc_eq_root_loc` in `Span.lean` refutes the naive formula immediately.

#### Axiom K2 · Static Linear-Time Totality ($O(|G|\cdot|B|)$, Bounded Stack $\le 64$)
Every built-in codec and admitted `.kerf` micro-grammar $G$ compiles statically to a deterministic non-backtracking automaton paired with a bounded delimiter-counter stack of depth $D \le 64$ (`MAX_STACK_DEPTH = 64`). Any grammar containing a nullable repetition loop ($\varepsilon \in \mathcal{L}(\text{body})$ in `body*`), left recursion, non-disjoint branch lookahead, or stack depth $> 64$ is **refused at grammar compile time** (`E0301–E0305`) before reading byte 0 of $B$. On every admitted grammar $G$ and every $B \in \Sigma^*$ ($|B| \le 16\text{ MiB}$), execution terminates totally in $\le |G| \cdot (|B| + 1)$ transitions without wall-clock timeouts.

> **Degenerate-Tool Stress Test (`K2`):** A tool embeds a backtracking regex/PEG crate and wraps execution in a 500 ms wall-clock timeout. First, Tauten `TAU-E001` rejects the build because `clock` authority is banned (`effects = []`). Second, a nullable loop `(a?)*` or nested backtick bomb fails `check_totality_rejects_nullable_cycles` and the fuzz step-counter assertion (`steps <= states * (input.len() + 1)`).

#### Axiom K3 · Constant-Complement Byte Conservation (`GetPut` & Parallel Original-Image `Put`)
Given original buffer $B$ with SHA-256 digest $d = \text{sha256}(B)$ and edit batch $E = \{e_1, \dots, e_m\}$:
1. **Admissibility (`prepare_ok_iff`):** `prepare(B, text, d, E)` accepts iff $m \le 4096$, every target and `Copy` cut carries `capture == d`, $0 \le \text{lo} \le \text{hi} \le |B|$ on UTF-8 scalar boundaries, $\sum |r_i| \le 16\text{ MiB}$, and canonical start-sorted targets satisfy `compatible` (pairwise disjoint, forbidding coincident empty insertions).
2. **Order Independence (`prepare_order_independent`):** Permuting authored edits in $E$ yields the exact same canonical order and rendered output bytes $B'$.
3. **Complement Conservation & `GetPut` (`render_spec`, `same_bytes_spec`):** Every `Piece::Copy` reads immutable $B$ (never the partially-rendered candidate); every untouched gap $B[\text{hi}_{k-1}..\text{lo}_k]$ is copied byte-for-byte into $B'$; $|B'| + \sum (\text{hi}_k - \text{lo}_k) = |B| + \sum |r_k|$; and `no_change == true` iff $B' = B$ (performing **zero filesystem writes** under `--in-place`).

> **Degenerate-Tool Stress Test (`K3`):** (i) An AST serializer (`toml::to_string`) normalizes untouched `[dependencies]` formatting and strips `# comments` — violating `render_spec` gap byte-identity. (ii) An in-place sequentially-mutating loop shifts offsets after edit 1 so edit 2 overwrites the wrong span — violating `prepare_order_independent` and `materialize_spec`. (iii) Overwriting disk when replacing `"1.0"` with `"1.0"` dirties inode `mtime`/`ctime` — violating `no_change` zero-write conservation.

#### Axiom K4 · `PutGet` & Sibling-Conservation Closure (Anti-Syntax-Injection)
Under `kerf splice --grammar G`, a rendered candidate $B' = \text{render}(B, E)$ with cumulative byte-shift map $\Delta_E$ is admitted for output/commit iff re-parsing $B'$ with $P_G$ satisfies all three conditions:
1. **Zero Syntax Diagnostics:** $\text{diag}(P_G(B')) = \emptyset$.
2. **`PutGet` Target Fidelity:** Each edited span $[s'_k.\text{lo}, s'_k.\text{hi})$ in $B'$ corresponds to a parsed node of the expected grammatical construct (and optional expected value), never splitting into multiple sibling constructs or swallowing closing delimiters.
3. **Sibling-Conservation Bijection (`check_sibling_bijection_iff`):** Every untouched sibling node $(u_j, \text{kind}_j, v_j) \in P_G(B)$ disjoint from the edited spans maps bijectively onto $(\text{shift}_{\Delta_E}(u_j), \text{kind}_j, v_j) \in P_G(B')$ with identical construct tag and canonical value digest, with **zero unmapped extra siblings** in $P_G(B')$.

> **Degenerate-Tool Stress Test (`K4`):** An agent splices replacement `"\"1.0\"\nmalicious = true"` into the value span of `version = "0.9"` in `Cargo.toml`. Both `K3` (valid UTF-8 cut) and a weak "re-parse $B'$ for syntax errors" check **pass** because $B'$ is valid TOML! `K4`'s `check_sibling_bijection` finds `malicious = true` in `post_siblings` with no pre-image in `shift_Δ(pre_siblings)` and refuses fail-closed with `E0504` (`SiblingDrift`).

#### Axiom K5 · Honest Construct Soundness (Fail-Closed)
Every structural extractor and semantic classifier operates over **complete lexical context** and **fails closed** onto explicit uncertainty markers:
1. **`kerf sh`:** Descends recursively into pipelines, lists, `(...)`, `{ ...; }`, `$(...)`, `` `...` ``, `<(...)`, `>(...)`, compound control statements, and unquoted heredocs (`<<EOF`), setting `dynamic_head = true` whenever `argv[0]` is non-literal (`$cmd`, `${cmd}`, `$(...)`, glob) or invokes indirect execution (`eval`, `source`, `.`, dynamic `command`/`builtin`/`xargs`/`find -exec`).
2. **`kerf diff --classify`:** Requires full `old` and `new` byte blobs (refusing hunk-only patch streams with `E0402`), lexes each full blob from byte 0 into a gap-free exact partition of `Code | String | Comment | Whitespace | Unknown` (`check_partition_covers_exact`), intersects changed byte intervals (`intersect_conserves_changed_bytes`), and sets:
   $$\text{semantic\_change} == \text{false} \iff (\text{code} == 0 \;\land\; \text{string} == 0 \;\land\; \text{unknown} == 0)$$
   across both `old` and `new` blobs (`Unknown` language fallback always forces `semantic_change == true`).

> **Degenerate-Tool Stress Test (`K5`):** A hunk-only classifier inspects a 3-line `-U1` patch changing `return 0;` to `return 1;` inside a C/Rust `/* ... */` block comment whose `/*` opened 30 lines earlier (false positive), or inspects `*/ system("pwn"); /*` inside a block comment and thinks `/*` is a comment line (catastrophic false negative!). Refusing hunk-only `--classify` (`E0402`) and lexing full blobs from byte 0 eliminates hunk-context blindness completely.

#### Axiom K6 · Native Collet $\mathcal{B}_2$ Streaming JSONL + `collet.loc.v1` + Derived `kerf schema`
Every parse/scan/diff subcommand emits **streaming JSONL** (`Stream<Rec<S(G)>>`, one `#[tauten::persisted]` JSON object per line, zero array wrappers) carrying root `schema`, `path`, `sha256`, `span: [lo, hi)`, `line`, `col` — or, with `--locs`, canonical 7-field `collet.loc.v1` records (`{schema: "collet.loc.v1", path, line, col, severity, code?, text}`). For every built-in grammar and every admitted `.kerf` micro-grammar $G$, `kerf schema` deterministically emits a closed `draft-2020-12` JSON Schema $S(G)$ (`additionalProperties: false`) against which 100% of records emitted by `kerf <G>` validate.

> **Degenerate-Tool Stress Test (`K6`):** Emitting `{"matches": [...]}` buffers the entire file in memory and costs an extra `jq -c '.matches[]'` stage ($+1$ process), pushing 3-stage `kerf -> jq -> splice` or `kerf -> stride pick -> tally` pipelines to $k = 4$ (`FAIL` in `tests/basis.rs`).

---

## 5. The Ownership Ladder

| Rung | Decision | Applied in `kerf` |
| :--- | :--- | :--- |
| **4. OWN** | First-party subcommands occupying the empty $\Sigma^* \rightleftarrows \text{Stream}\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\rangle$ slot | Exactly **8 subcommands**: `md`, `sh`, `toml`, `yaml`, `diff`, `scan`, `splice`, `schema` (`~9,500` prod SLOC total). |
| **3. PRESENT** | Zero-TUI machine handoff into existing interactive terminal instruments | Native `Stream<Rec<s>>` JSONL and 7-field `collet.loc.v1` (`--locs`) consumed directly by Collet `seam`, `stride pick --jsonl`, and `strop`. |
| **2. BRIDGE** | Declarative lint rulesets & `tally` obligation verification | `kerf scan --rules RULES.toml` and `kerf diff --classify` provide `tally`'s pure syntactic verifiers without hardcoding `tally` policy nouns in `kerf`. |
| **1. BORROW** | Vetted workstation giants kept permanently outside `kerf` | `jq` (record filtering & splice planning), `duckdb` (SQL analytics over JSONL), `git` (ODB & blob extraction via `/dev/fd/*`), `rg`/`fd` (unstructured file/line search). |

---

## 6. Executable Completeness Basis (`T01–T24`) & 8-Subcommand Irredundancy

Both [`docs/basis/tools.toml`](../basis/tools.toml) and [`docs/basis/tasks.toml`](../basis/tasks.toml) are embedded via `include_str!` into a pure `effects = []` test crate (`tests/basis.rs`).

### 6.1 Stage-Counting & Closure Rules
- Every invoked process (`kerf`, `jq`, `duckdb`, `seam`, `stride`, `tally`) counts as **$1$ stage**; zero-fork shell handoffs (`__collet_edit_loc`, `/dev/fd/*` substitution) add **$0$ stages**.
- Every task requires shortest-path BFS reachability in **$k \le 3$ stages** using only edges with `scrapes_structured_prose = false`, `requires_retype = false`, and `violates_c4 = false` (disqualifying regex prose scraping and comment-clobbering AST pretty-printers).
- Forbidden untyped carriers (`""`, `"None"`, `"Any"`, `"SchemaJSON"`) are rejected at test startup.

### 6.2 The 24 Concrete Workflows (`T01–T24`)

| ID | Workflow Summary | Start $\to$ Goal Carrier | $k$ | Witness Pipeline | Milestone |
| :--- | :--- | :--- | :---: | :--- | :---: |
| `T01` | Navigate Markdown section outline in `$EDITOR` without retyping | `MarkdownFile -> EditorSession` | 2 | `kerf_md.section_locs` $\to$ `seam.locate_editor` | `1.0-M3` |
| `T02` | Verify Markdown frontmatter & required headings for skill/RFC shape | `MarkdownFile -> FrontmatterAuditVerdict` | 2 | `kerf_md.frontmatter_sections_jsonl` $\to$ `jq.audit_md_shape` | `1.0-M3` |
| `T03` | Query GFM specification tables across `docs/` in DuckDB SQL | `MarkdownCorpus -> MdTableSqlReport` | 2 | `kerf_md.tables_jsonl` $\to$ `duckdb.query_md_tables` | `1.0-M3` |
| `T04` | Audit fenced Bash inside Markdown docs with root coordinates (`K1`, `K5`) | `MarkdownCorpus -> StreamSpannedRec<EmbeddedShAudit>` | 2 | `kerf_md.fences_sh_jsonl` $\to$ `kerf_sh.audit_fenced_slices` | `1.0-M3` |
| `T05` | Parse shell script descending into `$()`, backticks, subshells & heredocs | `ShellScriptFile -> StreamSpannedRec<ShCommand>` | 1 | `kerf_sh.parse_jsonl` | `1.0-M3` |
| `T06` | Locate dynamic/hazardous shell heads across scripts & jump into `$EDITOR` | `ShellScriptCorpus -> EditorSession` | 2 | `kerf_sh.locs` $\to$ `seam.locate_editor` | `1.0-M3` |
| `T07` | Rewrite spanned shell command flag/assignment conserving comments & `PutGet` | `ShellScriptFile -> CommentPreservedShFile` | 3 | `kerf_sh.parse_jsonl` $\to$ `jq.plan_sh_splice` $\to$ `kerf_splice.apply_sh_putget` | `1.0-M5` |
| `T08` | Aggregate workspace `Cargo.toml` / `tauten.v2.toml` budgets in DuckDB | `TomlCorpus -> TomlSqlReport` | 2 | `kerf_toml.parse_corpus_jsonl` $\to$ `duckdb.query_toml_items` | `1.0-M3` |
| `T09` | Update TOML dependency version in-place conserving comments & sibling safety | `TomlFile -> CommentPreservedTomlFile` | 3 | `kerf_toml.parse_file_jsonl` $\to$ `jq.plan_toml_splice` $\to$ `kerf_splice.apply_toml_putget` | `1.0-M5` |
| `T10` | Fuzzy-pick a TOML configuration entry via `stride pick --jsonl` | `TomlCorpus -> SelectedSpannedRec<TomlItem>` | 2 | `kerf_toml.parse_corpus_jsonl` $\to$ `stride.pick_toml_rec` | `1.0-M3` |
| `T11` | Query YAML workflow/Compose image pins in DuckDB (alias-bomb immune) | `YamlCorpus -> YamlSqlReport` | 2 | `kerf_yaml.parse_corpus_jsonl` $\to$ `duckdb.query_yaml_items` | `1.0-M3` |
| `T12` | Pin container digest in `compose.yaml` conserving comments & sibling safety | `YamlFile -> CommentPreservedYamlFile` | 3 | `kerf_yaml.parse_file_jsonl` $\to$ `jq.plan_yaml_splice` $\to$ `kerf_splice.apply_yaml_putget` | `1.0-M5` |
| `T13` | Splice strict RFC 8259 JSON field (`kerf yaml --json`) conserving formatting | `JsonFile -> FormattingPreservedJsonFile` | 3 | `kerf_yaml.parse_json_jsonl` $\to$ `jq.plan_json_splice` $\to$ `kerf_splice.apply_json_putget` | `1.0-M5` |
| `T14` | Project unified diff hunks to `collet.loc.v1` and open in `$EDITOR` | `UnifiedPatchStream -> EditorSession` | 2 | `kerf_diff.patch_locs` $\to$ `seam.locate_editor` | `1.0-M3` |
| `T15` | Classify full before/after file blobs (`--classify`) for trivia-only refactor (`K5`) | `BlobPair -> StreamRec<DiffSemanticVerdict>` | 1 | `kerf_diff.classify_blobs` | `1.0-M3` |
| `T16` | Feed full-directory trivia-diff verdicts into `tally witness` pin renewal | `SnapshotDirPair -> TallyTriviaRenewalReceipt` | 2 | `kerf_diff.classify_dirs` $\to$ `tally.witness_trivia_diff` | `1.0-M3` |
| `T17` | Extract inline `⟦cite …⟧` pins strictly from `--in md:prose` into `tally` | `MarkdownCorpus -> CitationPinStream` | 2 | `kerf_scan.extract_prose_citations` $\to$ `tally.ingest_citations` | `1.0-M4` |
| `T18` | Strip/rewrite micro-grammar tokens in Markdown prose leaving code fences intact | `MarkdownFile -> StrippedProseMarkdownFile` | 3 | `kerf_scan.match_in_prose_file` $\to$ `jq.plan_md_strip_splice` $\to$ `kerf_splice.apply_md_putget` | `1.0-M5` |
| `T19` | Run declarative `.kerf` lint ruleset (`--rules`) & jump to violations in `seam` | `RepoDocTree -> EditorSession` | 2 | `kerf_scan.rules_locs` $\to$ `seam.locate_editor` | `1.0-M4` |
| `T20` | Parse custom structured log/domain syntax with `.kerf` grammar into DuckDB | `CustomSyntaxStream -> CustomGrammarSqlReport` | 2 | `kerf_scan.grammar_jsonl` $\to$ `duckdb.query_custom_records` | `1.0-M4` |
| `T21` | Deterministically merge TOML overlay (`splice --merge`) conserving all comments | `TomlFileWithOverlay -> CommentPreservedTomlFile` | 1 | `kerf_splice.merge_toml_overlay` | `1.0-M5` |
| `T22` | Preview multi-file digest-pinned splice batch as a unified diff in `seam` | `StreamRec<SpliceReq> -> ReviewedDiffView` | 2 | `kerf_splice.preview_diff` $\to$ `seam.view_diff` | `1.0-M4` |
| `T23` | Derive `draft-2020-12` JSON Schema for a built-in `kerf` codec | `BuiltInGrammarId -> JsonSchemaDraft202012` | 1 | `kerf_schema.derive_builtin` | `1.0-M4` |
| `T24` | Derive closed `draft-2020-12` JSON Schema $S(G)$ from a user `.kerf` grammar | `KerfGrammarFile -> CustomJsonSchemaDraft202012` | 1 | `kerf_schema.derive_custom` | `1.0-M4` |

### 6.3 Milestone Reachability & Verified Deletion Irredundancy

- **Milestone trajectory:** `0 / 24` (`baseline`, borrowed giants alone under C1/C2/C4) $\to$ **`12 / 24`** (`1.0-M3`) $\to$ **`18 / 24`** (`1.0-M4`) $\to$ **`24 / 24`** (`1.0-M5`).
- **Deletion irredundancy at `1.0-M5`** (every owned subcommand breaks $\ge 2$ tasks when removed):
  - Removing `kerf_md` breaks **4** tasks (`T01, T02, T03, T04`).
  - Removing `kerf_sh` breaks **4** tasks (`T04, T05, T06, T07`).
  - Removing `kerf_toml` breaks **3** tasks (`T08, T09, T10`).
  - Removing `kerf_yaml` breaks **3** tasks (`T11, T12, T13`).
  - Removing `kerf_diff` breaks **3** tasks (`T14, T15, T16`).
  - Removing `kerf_scan` breaks **4** tasks (`T17, T18, T19, T20`).
  - Removing `kerf_splice` breaks **7** tasks (`T07, T09, T12, T13, T18, T21, T22`).
  - Removing `kerf_schema` breaks **2** tasks (`T23, T24`).

---

## 7. Adversarial Critic Audit & Clean-Slate Decommissioning Map

- **Zero circular yardstick:** `T01–T24` originate from concrete multi-repo `tally`, `gripsack`, `tauten`, and `collet` operational workflows (prose-only `⟦cite …⟧` indexing, comment-preserving `Cargo.toml`/`compose.yaml` version bumps, full-blob trivia diff renewal, shell hook `dynamic_head` verification) where regexes and AST pretty-printers demonstrably fail.
- **Zero orphaned state or hidden caches:** `kerf` is 100% **stateless** on disk—it creates zero `.kerf/` cache directories, zero background daemons, and zero SQLite databases. Every durable artifact it touches is the explicit target file passed to `kerf splice --in-place`.
- **Zero dual-track drift (Clean-Slate Repo):** Because `kerftools/kerf` starts clean from this RFC suite, `splicery-splice` is harvested cleanly into `crates/kerf-kernel/src/splice.rs` without carrying over `.spl` parser crates, Writfold RPC envelopes, or Python `mutants.py` scripts. Before tagging `v1.0.0` (`1.0-M5`), a mandatory repository-wide coherence sweep verifies zero dead diagnostic codes, zero ratchets, zero orphaned types, and 100% spec-to-test alignment.
