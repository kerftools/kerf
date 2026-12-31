# RFC 3: Ring 1 Linear-Time Codecs, `.kerf` Pattern Tables, Token-Stream `--classify`, `schema` & Tree-Context `C_G[·]` Validator

- **Status:** Accepted
- **Date:** 2026-12-31
- **Depends on:** [RFC 1](2026-12-31-model-and-completeness-basis.md) (`K1–K6`, `H3`, `H5`), [RFC 2](2026-12-31-kernel-splice-and-verification.md) (`kerf-kernel`)
- **Scope:** Specification of `crates/kerf-grammars` (`effects = []`, `#![forbid(unsafe_code)]`): root `LineIndex` (`\n`/`\r\n`, `E0106`) & prefix-stripped `SpanRuns` (`K1`), the 5 built-in linear-time codecs (`md`, `sh` with `argv_spans`, `toml`, alias-safe `yaml` + `--json`, `diff`), linear-time non-trivia token-stream `diff --classify` (`K5`), `regex-automata` + stack-bounded `.kerf` pattern-binding tables (`K2`), deterministic `draft-2020-12` JSON Schema derivation (`K6`), and hole-plugged **Tree-Context Preservation (`C_G[·]`)** splice validation + `--merge` (`K4`).

---

## 1. Shared Ring-1 Coordinate & Container Invariants (`K1`)

1. **Zero ambient effects:** `effects = []` in `tauten.v2.toml`. Every function takes borrowed byte slices `(&str, &[u8])` and returns streaming iterators/`Vec`s of `#[tauten::persisted]` records or structured `Diagnostic` values.
2. **Direct Root `LineIndex` & Unambiguous CRLF Law (No `compose_loc`!):**
   - Built once in $O(|B|)$ per root buffer (`<= 16 MiB`), mapping any root byte offset `off <= B.len()` to 1-based `(line, col)` in $O(\log \text{lines})$ binary search (where `col >= 1` counts UTF-8 scalar values from the start of `line`).
   - **Exact Line-Terminator Rule:** `\n` (`0x0A`) terminates a line; `\r\n` (`0x0D 0x0A`) is treated as a **single two-byte line terminator**; standalone `\r` not followed by `\n` is an ordinary scalar column on the current line.
   - **Forbidden Mid-CRLF Cuts (`E0106: SplitCrlfBoundary`):** Any splice cut offset `off` satisfying `0 < off < B.len() && B[off - 1] == b'\r' && B[off] == b'\n'` is refused fail-closed with `E0106`.
3. **Honest Contiguous Slices vs Prefix-Stripped `SpanRuns` (`--in`):**
   - **Top-level contiguous regions** (top-level unfenced Markdown prose, top-level frontmatter, top-level code fences, TOML/YAML `#` comments, unstripped `<<EOF` heredocs) are contiguous slices `B[p_lo..p_hi]`: inner match `[r_lo, r_hi)` lifts directly to root `span = [p_lo + r_lo, p_lo + r_hi)` with `span_runs = [[lo, hi)]` (`contiguous = true`).
   - **Prefix-stripped non-contiguous containers** (Markdown prose or code fences nested inside `> ` blockquotes or indented list items, and tab-stripped `<<-EOF` shell heredocs) strip container prefixes per line into a virtual logical buffer $V$ paired with a piecewise-linear offset table `SpanRuns`:
     - Inner parsers (`kerf sh`, `kerf scan`) scan clean logical payload $V$ (so `> echo hi` is never misparsed as shell redirection `>`!).
     - Every emitted match maps `[v_lo, v_hi)` back to outer root bounding `span: [root_lo, root_hi)`, `(line, col) = LineIndex::loc_at(root_lo)`, and exact disjoint root intervals `span_runs: Vec<[usize; 2]>` excluding container prefix bytes (`contiguous = (span_runs.len() == 1)`).

---

## 2. The Five Built-in Linear-Time Codecs

### 2.1 `md` — CommonMark + GFM Tables + Frontmatter (`kerf.md.v1`, Differential-Tested vs `pulldown-cmark`)
Single-pass block + inline state machine (dynamic backtick/tilde opening width $w \ge 3$ closed only by matching-character run of width $\ge w$):
- **`frontmatter`:** Leading `---` (YAML) or `+++` (TOML) block at byte 0 (after optional UTF-8 BOM), emitting `outer_span` and inner `content_span` (`E0201` if unclosed under `--select frontmatter`).
- **`section`:** ATX (`#`..`######`) and Setext headings with `level: 1..=6`, `title`, `heading_span`, and half-open `section_span`.
- **`fence`:** Backtick/tilde code fences emitting `info_lang`, `outer_span`, `content_span`, and `span_runs` (stripping blockquote/list prefixes when nested).
- **`table`:** GFM pipe tables emitting `headers: Vec<String>`, `alignments`, `row_index`, `cells: Vec<String>`, and per-cell `[lo, hi)` root spans (`T03`).
- **`prose`:** Maximal non-code, non-frontmatter prose leaf regions (excluding fenced code blocks, indented code blocks, inline `` `code` `` spans, and HTML comments) with `span_runs` — guaranteeing `--in md:prose` **never** matches examples inside code blocks (`T17`, `T18`, `T19`).

### 2.2 `sh` — Recursive POSIX/Bash Structural Codec (`kerf.sh.v1`, Differential-Tested vs `bash -n` & `shfmt`)
Linear-time context-sensitive shell lexer + bounded-depth ($\le 64$) command-tree parser (`E0202` on unclosed syntax or depth $> 64$):
- Descends recursively into simple commands, prefix env assignments (`FOO=1 cmd`), redirections, pipelines (`|`, `|&`), lists (`&&`, `||`, `;`, `&`), subshells `(...)`, brace groups `{ ...; }`, nested `$(...)`, backticks `` `...` ``, `<(...)`/`>(...)`, `if`/`for`/`while`/`until`/`case`/function bodies, and heredocs (`<<EOF`, tab-stripped `<<-EOF` via `SpanRuns`, and literal quoted `<<'EOF'`).
- **Node-Aligned Word Spans (`argv_spans`):** `ShDetailV1` emits `argv_literals: Vec<String>` paired 1:1 with `argv_spans: Vec<[usize; 2]>` (plus `assign_spans: Vec<[usize; 2]>`), so `T07` shell-flag edits target exact `sh.word` AST nodes via `ReplaceNode` under `--grammar sh`.
- **Fail-Closed `dynamic_head: bool` (`K5`):** `true` iff `argv[0]` is empty/redirection-only, contains variable/command/arithmetic/glob expansion (`$x`, `${x}`, `$(...)`, `` `...` ``, `*`, `?`, `[`), or invokes indirect execution (`eval`, `source`, `.`, `exec`, or `command`/`builtin`/`env`/`xargs`/`find` with non-literal target).

### 2.3 `toml` — Span-Indexed TOML 1.0 Codec (`kerf.toml.v1`, Differential-Tested vs Cargo `toml`)
Total $O(|B|)$ TOML 1.0 parser (`E0203` on syntax error, duplicate key, or table redefinition):
- Emits `table` (`[a.b]`), `array_table` (`[[a.b]]`), `item` (`key = value`), and `comment` (`# ...`) records.
- Every `item` record carries canonical `key_path: Vec<String>`, `value_kind` (`"string" | "integer" | "float" | "boolean" | "datetime" | "array" | "inline_table"`), normalized JSON `value`, and exact `[lo, hi)` `key_span`, `value_span`, and full-item `span` (including node kind `"toml.scalar"` / `"toml.array"` / `"toml.inline_table"` / `"toml.item"` for `ReplaceNode`, `InsertChild`, and `DeleteNode`).

### 2.4 `yaml` (and `--json`) — Strict RFC 8259 JSON (`1.0-M3`) & Alias-Safe YAML 1.2 (`1.0-M4`) (`kerf.yaml.v1`)
- **Strict JSON Mode (`kerf yaml --json`, `1.0-M3`, Differential-Tested vs `serde_json`):** Dedicated total $O(|B|)$ RFC 8259 recognizer (stack depth $\le 64$, rejecting comments, trailing commas, unquoted keys, single quotes, and YAML tags/anchors with `E0204`), emitting `key_path`, `key_span`, `value_span`, and full member/element `span` (`T13`).
- **YAML 1.2 Core Schema (default `kerf yaml`, `1.0-M4`, Differential-Tested vs `saphyr` & YAML 1.2 Test Suite):** Supports multi-document (`---`/`...`, `doc_index: u32`) streams, block/flow collections, `|`/`>` block scalars, `# comment` spans, and **unexpanded** `&anchor` / `*alias` tokens (`anchor: Option<String>`, `value_kind: "alias"`, `alias_target`), guaranteeing $O(|B|)$ time and memory on Billion Laughs payloads (`A2`).

### 2.5 `diff` — Unified Patch Projector & Linear-Time Token-Stream Classifier (`kerf.diff.v1`, `K5`)
Operates in two explicitly separated, `Files`-only modes (zero `git` subprocess spawning!):
1. **Patch Stream Mode (`kerf diff [PATCH_FILE | -] [--locs]`):**
   - Streams unified diff hunks in $O(|B|)$ into structured hunk JSONL or 7-field `collet.loc.v1` (`--locs`, `T14`; `E0205` on malformed hunk headers).
   - Invoking `--classify` without `--old`/`--new` or `--old-dir`/`--new-dir` **refuses fail-closed with `E0402`** (`ClassifyRequiresFullBlobs`).
2. **Full-Blob Token-Stream Classification Mode (`kerf diff --old A --new B --classify [--lang L]` and `--old-dir D1 --new-dir D2 --classify`):**
   - **Zero Myers Diff, Zero Unsound Byte-Class Accounting:** Runs in strictly linear **$O(|B_{\text{old}}| + |B_{\text{new}}|)$** time and $O(1)$ streaming token memory by comparing the two full blobs' **normalized non-trivia token streams** in lockstep!
   - For language $L \in \{\text{rust}, \text{python}, \text{ts}, \text{js}, \text{go}, \text{c}, \text{cpp}, \text{sh}, \text{toml}, \text{yaml}, \text{json}, \text{md}, \text{lean}\}$:
     - Comments (including nested `/* /* ... */ */` in Rust and `/- ... -/` in Lean) and *insignificant* whitespace are skipped as trivia.
     - **Language-significant whitespace and newlines are emitted as explicit NON-TRIVIA tokens:**
       - **Python & YAML:** `INDENT`, `DEDENT`, and logical-line `NEWLINE` tokens outside `()`/`[]`/`{}`.
       - **Go:** synthetic semicolon `SEMI_NL` emitted on newlines following Go's lexical semicolon-insertion token classes (`IDENT`, literals, `break`, `continue`, `fallthrough`, `return`, `++`, `--`, `)`, `]`, `}`).
       - **JS & TS:** `SIGNIFICANT_NL` emitted on newlines following ECMAScript `[no LineTerminator here]` keywords/contexts (`return`, `throw`, `break`, `continue`, `yield`, `async`, before `++`/`--`/`=>`).
       - **Shell (`sh`):** unescaped command-separating `CMD_SEP_NL` and heredoc body tokens.
     - Every non-trivia token compares `(TokenKind_L, exact_lexeme_bytes)`.
     - **Verdict Formula:**
       $$\text{semantic\_change} == \text{false} \iff (B_{\text{old}} == B_{\text{new}}) \;\lor\; \big(L \ne \text{Unknown} \;\land\; \mathsf{ok}(\mathsf{lex}_L(B_{\text{old}})) \;\land\; \mathsf{ok}(\mathsf{lex}_L(B_{\text{new}})) \;\land\; \mathsf{non\_trivia}(\mathsf{lex}_L(B_{\text{old}})) == \mathsf{non\_trivia}(\mathsf{lex}_L(B_{\text{new}}))\big)$$
       Any unrecognized file extension without `--lang` (`L == Unknown`) or any lexical error (unclosed comment/string/indent error) forces `semantic_change == true` whenever $B_{\text{old}} \ne B_{\text{new}}$.

---

## 3. Declarative `.kerf` Pattern-Binding Tables (`kerf scan`, `K2`)

`.kerf` is **not** a Turing-complete DSL or full-document parser generator: it is a tiny declarative pattern-binding table that lowers named atoms into a **linear-time `regex-automata` lazy DFA / bounded PikeVM** (plus an optional single-pass `balanced(open, close)` stack matcher of depth $\le 64$) and derives a closed `draft-2020-12` JSON Schema (`K6`).

### 3.1 Unified `.kerf` EBNF Grammar

Parentheses `'(' alt ')'` denote grouping; square brackets `[...]` are reserved exclusively for `CHAR_CLASS` (`-e EXPR` parses a single `alt` production):

```ebnf
grammar     := ('schema' STRING ';')? rule+ ;
rule        := 'main'? 'rule' IDENT '=' alt ';' ;
alt         := seq ('|' seq)* ;              (* pairwise-disjoint first-byte classes: E0303 *)
seq         := term+ ;
term        := (IDENT ':')? primary quantifier? ;
quantifier  := '?' | '+' | '*' ;             (* operand MUST be non-nullable: E0301 *)
primary     := STRING
             | CHAR_CLASS                    (* e.g. ['a'-'z' '0'-'9' '_' '-'] *)
             | '@' BUILTIN_ATOM              (* ident | slug | int | uint | hex | ws | ws1 | line_rest *)
             | 'until' '(' STRING ')'        (* non-backtracking scan to literal delimiter *)
             | 'balanced' '(' STRING ',' STRING ')'  (* single-pass stack <= 64: E0304 *)
             | '(' alt ')'                   (* grouping parentheses — unambiguous vs CHAR_CLASS *)
             | IDENT ;                       (* non-recursive DAG helper rule: E0302 *)
```

### 3.2 Built-in Typed Atoms & Canonical `E0301–E0306` Diagnostics

| Built-in Atom | Lexical Pattern | Runtime JSON Value & Overflow Rule | Derived JSON Schema Type |
| :--- | :--- | :--- | :--- |
| `@ident` | `[A-Za-z_][A-Za-z0-9_]*` | UTF-8 `String` | `{"type": "string", "minLength": 1}` |
| `@slug` | `[A-Za-z0-9_./-]+` | UTF-8 `String` | `{"type": "string", "minLength": 1}` |
| `@int` | `-?[0-9]+` | **Strict `i64` JSON integer** (overflow refuses with **`E0306`**, **never** coerced to string!) | `{"type": "integer"}` |
| `@uint` | `[0-9]+` | **Strict `u64` JSON integer** (overflow refuses with **`E0306`**, **never** coerced to string!) | `{"type": "integer", "minimum": 0}` |
| `@hex` | `[0-9a-fA-F]+` | UTF-8 `String` | `{"type": "string", "pattern": "^[0-9a-fA-F]+$"}` |
| `@ws` / `@ws1` | `[ \t]*` / `[ \t]+` | UTF-8 `String` (`@ws` forbidden inside `?`/`*`/`+` via `E0301`) | `{"type": "string"}` |
| `@line_rest` | `[^\r\n]*` | UTF-8 `String` (forbidden inside `?`/`*`/`+` via `E0301`) | `{"type": "string"}` |

Canonical `.kerf` diagnostic codes (identical to [RFC 4 §3](2026-12-31-cli-collet-interop-and-splice-port.md)):
- `E0301` (`NullableLoop`): `e?`, `e*`, or `e+` over nullable `e` (`nullable(e) == true`, e.g. `(@ws)*`).
- `E0302` (`RuleCycle`): direct or mutual recursion among `rule` definitions.
- `E0303` (`AmbiguousChoice`): `a | b` with overlapping first-byte transition sets.
- `E0304` (`StackDepthExceeded`): static or runtime `balanced(open, close)` nesting depth $> 64$.
- `E0305` (`GrammarSyntaxOrCap`): `.kerf` EBNF parse error or compiled pattern exceeds `1024` NFA/DFA states or `32` capture slots.
- `E0306` (`AtomIntegerOverflow`): matched `@int` / `@uint` token overflows `i64` / `u64`.

### 3.3 Declarative Lint Rulesets (`kerf scan --rules RULES.toml`) & `--in` Selectors

Every `pattern` in `RULES.toml` and every inline `-e` argument parses cleanly under the `alt` EBNF production above:

```toml
[[rule]]
id = "DOC-NO-TODO-IN-PROSE"
severity = "warning"
in = "md:prose"
pattern = '"TODO(" reason:until(")") ")"'
message = "Unresolved TODO marker in published Markdown prose"

[[rule]]
id = "SH-FENCE-NO-CURL-PIPE"
severity = "error"
in = "md:fences[sh]"
pattern = '"curl" @ws1 until("|") "|" @ws ("sh" | "bash")'
message = "Avoid piped curl-to-shell in documentation fences"
```

Supported `--in` selectors (`E0401` on unknown selector): `md:prose`, `md:frontmatter`, `md:fences`, `md:fences[LANG]`, `toml:comments`, `yaml:comments`, `sh:heredocs`.

---

## 4. Deterministic JSON Schema Derivation (`kerf schema`, `K6`)

`kerf_grammars::schema::derive` maps every built-in codec (`md`, `sh`, `toml`, `yaml`, `json`, `diff`, `diff-classify`, `splice-req`, `splice-rep`, `loc`) and every admitted `.kerf` file to a closed `draft-2020-12` JSON Schema (`"additionalProperties": false`):
- Unquantified capture `field:expr` $\to$ required property `"field"` of `schema(expr)`.
- Optional capture `field:expr?` $\to$ optional property `"field"` of `schema(expr)`.
- Repeated capture `items:(expr)+` or `items:(expr)*` $\to$ `"items": {"type": "array", "items": schema(expr)}`.
- Disjoint branches `a | b` with distinct capture sets $\to$ `"oneOf"` union.

---

## 5. Structural Tree-Context Validator (`C_G[·]`) & `splice --merge` (`K4`)

### 5.1 Raw Byte Splice vs Typed Structural Tree-Context Splice

1. **Raw Byte Splice (`kerf splice`, omitting `--grammar`):** Accepts `op: "replace_bytes"` (or default span replacement when `--grammar` is absent), checks UTF-8 scalar boundaries + `E0106` CRLF integrity + Ring 0 `K3` (`prepare` + `render`), and applies raw byte replacements. Used intentionally for prose sub-span rewrites (`T18`).
2. **Structural Tree-Context Splice (`kerf splice --grammar G`, $G \in \{\text{toml}, \text{json}, \text{yaml}, \text{sh}, \text{md}\}$):** Refuses raw `replace_bytes` (`E0506`) and validates three typed AST operations:
   - **`ReplaceNode`:** `{ span: [lo, hi], replace / pieces, expected_kind }` — replaces an existing AST node $n_k \in \text{parse}_G(B)$ whose exact span is `[lo, hi)` and kind is `expected_kind` (e.g., `"toml.scalar"`, `"json.scalar"`, `"yaml.scalar"`, `"sh.word"`, `"md.fence_body"`).
   - **`InsertChild`:** `{ span: [pos, pos], replace / pieces, parent_path, expected_kind }` — inserts a new child node of `expected_kind` (e.g., `"toml.item"`, `"yaml.entry"`, `"json.member"`) at zero-width anchor `pos` inside the container resolved by `parent_path`.
   - **`DeleteNode`:** `{ span: [lo, hi], expected_kind }` — removes an existing AST node $n_k$ of `expected_kind` at `[lo, hi)` (replacement length `0`).

### 5.2 Four-Step Tree-Context Equality Algorithm (`kerf_grammars::tree_context::validate`)
1. **Parse $B$ and Verify Target Alignment:** Parse $T = \text{parse}_G(B)$ (`E0201–E0204` if source is already invalid). Verify every `ReplaceNode`/`DeleteNode` matches an exact single node in $T$ of `expected_kind` (pairwise ancestor-disjoint) and every `InsertChild` resolves to a valid container at `parent_path` (else `E0504: TreeContextViolation`).
2. **YAML `&anchor` & Anchored-Ancestor Guard (`E0505`):** When $G = \text{yaml}$, refuse fail-closed with `E0505: AnchorMutationForbidden` unless `--allow-alias-rebind` was passed (recording affected anchor names in `rebound_anchors`) whenever:
   - any `ReplaceNode` or `DeleteNode` target subtree **or any ancestor of the target (`target.*parent`)** declares a YAML `&anchor`,
   - any `InsertChild` target container (`parent_path`) **or any ancestor of that container (`insert_parent.*parent`)** declares a YAML `&anchor` (since inserting, replacing, or deleting *below* an aliased `&anchor` container rebinds every `*alias` consumer of that anchor!), or
   - any `ReplaceNode` or `InsertChild` replacement hole introduces a new `&anchor` declaration.
3. **Parse Candidate $B'$ & Verify Per-Hole Single-Node Fidelity:** Render $B'$ via Ring 0 `kerf_kernel::render::render` and parse $T' = \text{parse}_G(B')$. Any syntax diagnostic refuses with `E0503: PostSpliceSyntaxError`. For each `ReplaceNode` and `InsertChild` operation $k$ with post-splice shifted span $[s'_k.\text{lo}, s'_k.\text{hi})$, verify $T'$ contains **exactly one** node $n'_k$ matching $[s'_k.\text{lo}, s'_k.\text{hi})$ (modulo leading/trailing trivia owned by `InsertChild` line formatting) with $\text{kind}(n'_k) = \text{expected\_kind}$ (else `E0504`).
4. **Full Hole-Plugged Context Equality (`C_G(B) == C_G(B')`):**
   - Form $C_G(B)$ from $T$ by replacing each `ReplaceNode` target with $\square_k$, removing each `DeleteNode` target, and inserting $\square_k$ into `parent_path` at `pos` for each `InsertChild`.
   - Form $C_G(B')$ from $T'$ by replacing each $n'_k$ with $\square_k$.
   - Compare $C_G(B)$ and $C_G(B')$ top-down from the document root: every interior node must have identical kind, child count, key name, and heredoc delimiter/quoting mode, and every non-hole leaf/token must have identical kind and byte-identical slice $B'[u'.\text{lo}..u'.\text{hi}] == B[u.\text{lo}..u.\text{hi}]$. Any discrepancy (injected sibling key, escaped heredoc delimiter spawning extra top-level commands, swallowed closing bracket/fence) refuses fail-closed with **`E0504: TreeContextViolation`**.

### 5.3 Deterministic Overlay Merge (`kerf splice --grammar toml|yaml|json --merge OVERLAY`)
Lowers overlay document $O$ cleanly into typed structural operations against $T = \text{parse}_G(B)$ (`E0507: MergeOverlayError` on scalar-vs-container path collision):
- Existing leaf `key_path` $\to$ **`ReplaceNode`** over `value_span` (`expected_kind: "<G>.scalar"`), conserving 100% of inline `# comments` and key formatting.
- New leaf/table `key_path` $\to$ **`InsertChild`** at the canonical insertion offset of the nearest existing ancestor container `parent_path` (`expected_kind: "<G>.item"`), verified end-to-end by `C_G(B) == C_G(B')`!
