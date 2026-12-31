# RFC 3: Ring 1 Built-in $O(n)$ Codecs, `.kerf` Micro-Grammars, Schema Derivation & `PutGet` Validator

- **Status:** Accepted
- **Date:** 2026-12-31
- **Depends on:** [RFC 1](2026-12-31-model-and-completeness-basis.md) (`K1–K6`), [RFC 2](2026-12-31-kernel-splice-and-verification.md) (`kerf-kernel`)
- **Scope:** Specification of `crates/kerf-grammars` (`~4,600` prod SLOC, `effects = []`, `#![forbid(unsafe_code)]`): the 5 built-in total $O(n)$ codecs (`md`, `sh`, `toml`, `yaml`/`--json`, `diff`), the `.kerf` linear-time micro-grammar language & `--rules` lint format, `--in` sub-slice composition, deterministic `draft-2020-12` JSON Schema derivation (`kerf schema`), and `PutGet`/Sibling-Conservation validation + `splice --merge` lowering.

---

## 1. Shared Ring-1 Invariants (`crates/kerf-grammars`)

1. **Zero ambient effects:** `effects = []` in `tauten.v2.toml`. Every function takes borrowed byte slices `(&str, &[u8])` (path label + buffer) and returns streaming iterators or `Vec`s of `#[tauten::persisted]` records or structured `Diagnostic` values.
2. **Monotonic `LineIndex` (`K1`):** Built once in $O(|B|)$ per root buffer (`<= 16 MiB`), mapping any byte offset `off <= B.len()` to 1-based `(line, col)` in $O(\log \text{lines})$ binary search and verified 1:1 against `kerf_kernel::span::loc_at` via `kani_utf8_line_index_parity`.
3. **Single-pass linear time (`K2`):** Every built-in codec scans bytes strictly left-to-right with bounded delimiter stack depth `<= 64`, never using backtracking regexes or unbounded recursion.

---

## 2. The Five Built-in Total $O(n)$ Codecs

### 2.1 `md` — CommonMark + GFM Tables + Frontmatter (`kerf.md.v1`)
Single-pass block + inline state machine governed by `kerf_kernel::automaton::fence_closes`:
- **`frontmatter`:** Leading `---` (YAML) or `+++` (TOML) block at byte 0 (after optional UTF-8 BOM), emitting both `outer_span` (including delimiters) and `content_span` (inner payload anchor for nested `yaml`/`toml` or `--in md:frontmatter`).
- **`section`:** ATX (`#`..`######`) and Setext headings with `level: 1..=6`, `title`, `heading_span`, and half-open `section_span` extending to the next heading of `<= level` or EOF.
- **`fence`:** Backtick (`` ` ``) or tilde (`~`) code fences of opening run width $w \ge 3$ (closed only by a matching-character run of width $\ge w$, Theorem `fence_closes_iff_width_ge`), emitting `info_lang` (normalized first token, e.g., `"sh"`, `"rust"`), `outer_span`, and `content_span` (`SliceAnchor` for `--in md:fences[LANG]`).
- **`table`:** GFM pipe tables emitting `headers: Vec<String>`, `alignments`, `row_index`, `cells: Vec<String>`, and per-cell `[lo, hi)` byte spans (powering `kerf md --select tables | duckdb`, `T03`).
- **`prose`:** Maximal non-code, non-frontmatter prose leaf spans (excluding fenced code blocks, indented code blocks, inline `` `code` `` spans, and HTML comments) — ensuring `--in md:prose` **never** matches examples inside code blocks (`T17`, `T18`, `T19`).

### 2.2 `sh` — Recursive POSIX/Bash Structural Codec (`kerf.sh.v1`, `K5`)
Linear-time context-sensitive shell lexer + bounded-depth ($\le 64$) command-tree parser:
- Descends recursively into:
  - Simple commands, prefix env assignments (`FOO=1 cmd`), redirections (`>`, `>>`, `2>&1`, `<`), pipelines (`|`, `|&`), and boolean/sequential lists (`&&`, `||`, `;`, `&`);
  - Subshells `( ... )` and brace groups `{ ...; }`;
  - Nested command substitutions `$( ... )` (respecting inner quoting/parentheses) and backticks `` `...` ``;
  - Process substitutions `<( ... )` and `>( ... )`;
  - Control compounds (`if/then/elif/else/fi`, `for/in/do/done`, `while/until`, `case/esac`, function bodies);
  - Heredocs (`<<EOF`, `<<-EOF` vs single/double/backslash-quoted `<<'EOF'`): **unquoted** heredoc bodies are recursively scanned for `$(...)` and `` `...` `` command substitutions with exact root coordinates (`K1`), whereas **quoted** `<<'EOF'` bodies are emitted purely as literal `heredoc` spans!
- **Fail-Closed `dynamic_head: bool` (`K5`):** Set to `true` iff `argv[0]` is empty/redirection-only or contains any parameter/arithmetic/command expansion (`$x`, `${x}`, `$(...)`, `` `...` ``), glob metacharacter (`*`, `?`, `[`), or indirect execution builtin (`eval`, `source`, `.`, `exec`, or `command`/`builtin`/`env`/`xargs`/`find` invoking a non-literal target).

### 2.3 `toml` — Span-Indexed TOML 1.0 Codec (`kerf.toml.v1`)
Total $O(n)$ TOML 1.0 lexer + table-scope tracker:
- Emits `table` (`[a.b]`), `array_table` (`[[a.b]]`), `item` (`key = value`), and `comment` (`# ...`) records.
- Every `item` record carries:
  - `key_path: Vec<String>` (fully qualified path from document root, resolving table headers + dotted keys, e.g., `["workspace", "dependencies", "serde", "version"]`);
  - `value_kind`: `"string" | "integer" | "float" | "boolean" | "datetime" | "array" | "inline_table"`;
  - `value`: normalized `serde_json::Value` projection for instant `jq` / `duckdb` querying;
  - `key_span: [usize; 2]`, `value_span: [usize; 2]`, and `span: [usize; 2]` (full item span), enabling surgical replacement of `value_span` without touching inline `# comments`!

### 2.4 `yaml` (and `--json`) — Alias-Safe YAML 1.2 & Strict RFC 8259 JSON Codec (`kerf.yaml.v1`)
Total $O(n)$ indentation + flow-collection state machine (stack depth $\le 64$):
- **YAML 1.2 Core Schema (default):** Supports multi-document streams (`doc_index: u32` across `---` / `...`), block & flow mappings/sequences, literal (`|`) & folded (`>`) block scalars, `# comment` spans, and `&anchor` / `*alias` tokens.
- **Anti-Billion-Laughs Invariant (`A2`, `K2`):** Anchors (`&name`) and aliases (`*name`) are emitted in $O(1)$ as spanned `value_kind: "alias"` reference records (`alias_target: "name"`), **never recursively expanded** in memory!
- **Strict JSON Mode (`kerf yaml --json`):** Restricts the lexer/parser to strict RFC 8259 JSON (rejecting comments, trailing commas, unquoted keys, single-quoted strings, and YAML tags/anchors with `E0204`), powering formatting-preserving JSON splices (`T13`).

### 2.5 `diff` — Unified Patch Stream Parser & Full-Blob Classifier (`kerf.diff.v1`, `K5`)
Operates in two explicitly separated, `Files`-only modes (zero `git` subprocess spawning!):
1. **Patch Stream Mode (`kerf diff [PATCH_FILE | -] [--locs]`):**
   - Parses unified diff headers (`--- a/...`, `+++ b/...`, `@@ -l,c +l,c @@`) and ` `/`+`/`-` hunk lines in $O(n)$ streaming fashion, emitting target-file line/column `collet.loc.v1` (`--locs`) or structured hunk JSONL (`T14`).
   - Passing `--classify` without `--old`/`--new` or `--old-dir`/`--new-dir` **refuses immediately with `E0402`** (*"cannot classify isolated diff hunks soundly; provide full before/after blobs via `--old`/`--new` or `--old-dir`/`--new-dir`"*).
2. **Full-Blob Classification Mode (`kerf diff --old A --new B --classify [--lang LANG]` and `--old-dir D1 --new-dir D2 --classify`):**
   - Reads complete before & after blobs via `FsRead` (supporting shell process substitution `--old <(git show HEAD:path) --new path`), computes linear-space Myers diff byte ranges `(changes_old, changes_new)`, lexes **each full blob from byte 0** into an exact `TokenSpan` partition (`check_partition == true`), and calls `kerf_kernel::classify::{intersect_changes, combine_verdicts}` (`K5`).
   - **Built-in Full-Blob Total Lexers (`11` languages + fail-closed fallback):**
     - `rust` (incl. nested `/* /* ... */ */` block comments & `r#"..."#` raw strings), `python` (`'''`/`"""` multiline strings vs `#` comments), `ts`/`js` (template literals `` `...${...}...` ``, `/* */`, `//`), `go` (`` `...` ``, `/* */`), `c`/`cpp` (`R"delim(...)delim"`, `/* */`), `sh` (quotes, `#`, heredocs), `toml`, `yaml`, `json`, `md`, and `lean` (nested `/- ... -/` block comments & `--` line comments).
     - Any unrecognized extension without `--lang` emits a single `[0, len)` `TokenClass::Unknown` span, guaranteeing `semantic_change == true` on any byte difference (`unknown_fallback_fails_closed`).

---

## 3. Declarative `.kerf` Micro-Grammar Language & `--in` Composition

### 3.1 `.kerf` EBNF Grammar

`.kerf` micro-grammars give users and `tally` rulesets declarative pattern extraction with **compile-time linear-time totality** (`K2`) and **automatic JSON Schema derivation** (`K6`):

```ebnf
grammar     := ('schema' STRING ';')? rule+ ;
rule        := 'main'? 'rule' IDENT '=' alt ';' ;
alt         := seq ('|' seq)* ;              (* pairwise-disjoint first-byte classes required! *)
seq         := term+ ;
term        := (IDENT ':')? primary quantifier? ;
quantifier  := '?' | '+' | '*' ;             (* operand MUST be non-nullable: E0301 *)
primary     := STRING
             | CHAR_CLASS                    (* e.g. ['a'-'z' '0'-'9' '_' '-'] *)
             | '@' BUILTIN_ATOM              (* ident | slug | int | uint | hex | ws | ws1 | line_rest *)
             | 'until' '(' STRING ')'        (* linear KMP/Boyer-Moore scan to delimiter *)
             | 'balanced' '(' STRING ',' STRING ')'  (* bounded stack <= 64 *)
             | '[' alt ']'
             | IDENT ;                       (* non-recursive DAG call to helper rule: E0302 *)
```

### 3.2 Built-in Typed Atoms & Static Totality Refusals (`E0301–E0305`)

| Built-in Atom | Lexical Definition | Derived JSON Schema Type |
| :--- | :--- | :--- |
| `@ident` | `[A-Za-z_][A-Za-z0-9_]*` | `{"type": "string", "minLength": 1}` |
| `@slug` | `[A-Za-z0-9_./-]+` | `{"type": "string", "minLength": 1}` |
| `@int` | `-?[0-9]+` (parsed to `i64` or bounded string if overflow) | `{"type": "integer"}` |
| `@uint` | `[0-9]+` (`u64`) | `{"type": "integer", "minimum": 0}` |
| `@hex` | `[0-9a-fA-F]+` | `{"type": "string", "pattern": "^[0-9a-fA-F]+$"}` |
| `@ws` / `@ws1` | `[ \t]*` / `[ \t]+` (`@ws` forbidden directly inside `*`/`+`!) | `{"type": "string"}` |
| `@line_rest` | `[^\r\n]*` (non-empty when quantified) | `{"type": "string"}` |

Compile-time checks lowered through `kerf_kernel::automaton::check_totality`:
- `E0301` (`NullableLoop`): `e*` or `e+` where `nullable(e) == true` (e.g., `[@ws]*`).
- `E0302` (`RuleCycle`): recursive or mutually-recursive rule reference (use `balanced(open, close)` for bounded delimiter nesting $\le 64$).
- `E0303` (`AmbiguousChoice`): `a | b` with overlapping first-byte transition sets (ensuring 1-byte deterministic lookahead without backtracking).
- `E0304` (`StackDepthExceeded`): static `balanced(...)` nesting $> 64$.
- `E0305` (`GrammarTooLarge`): compiled state count $> 1024$ or capture slots $> 32$.

### 3.3 Declarative Lint Rulesets (`kerf scan --rules RULES.toml`) & `--in` Selectors

A `RULES.toml` file bundles multiple `.kerf` patterns with target `--in` sub-slice selectors:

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

Supported `--in` sub-slice selectors (all projecting through `kerf_kernel::span::lift_span` & `compose_loc`, `K1`):
- `md:prose`, `md:frontmatter`, `md:fences`, `md:fences[LANG]`
- `toml:comments`, `yaml:comments`, `sh:heredocs`

---

## 4. Deterministic JSON Schema Derivation (`kerf schema`, `K6`)

`kerf_grammars::schema::derive` maps every built-in codec and every admitted `.kerf` `GrammarAst` to a closed `draft-2020-12` JSON Schema (`"$schema": "https://json-schema.org/draft/2020-12/schema"`, `"additionalProperties": false`):
- Standard envelope properties (`schema`, `path`, `sha256`, `span`, `line`, `col`) are always present and `required`.
- In `.kerf` grammars:
  - Unquantified capture `field:expr` $\to$ required property `"field"` of `schema(expr)`.
  - Optional capture `field:expr?` $\to$ nullable/optional property `"field"`.
  - Repeated capture `items:[expr]*` or `items:expr+` $\to$ `"items": {"type": "array", "items": schema(expr)}`.
  - Disjoint branches `a | b` with distinct capture sets $\to$ `"oneOf"` discriminated union.

---

## 5. `PutGet` & Sibling-Conservation Validator + `splice --merge` (`K4`)

### 5.1 Three-Phase `PutGet` Validation (`kerf_grammars::putget::validate`)
When `kerf splice --grammar G` renders candidate $B'$ and `EditedSpan` list $E_{\text{spans}}$ from original $B$:
1. **Parse Pre & Post:** Parse $B$ into `nodes_pre = P_G(B)` and $B'$ into `nodes_post = P_G(B')`. If `P_G(B')` emits any syntax diagnostic, refuse with `E0503` (`PostSpliceSyntaxError`).
2. **Partition Touched vs Untouched Siblings:**
   - Every leaf/item node in `nodes_pre` whose `span` is strictly disjoint from all `e.orig` in $E_{\text{spans}}$ is lowered to a `TaggedSpan { span, kind_tag, value_digest: sha256(canonical_value_json) }`.
   - Every edited span `e.post` in `nodes_post` must align with a valid target node of the same grammatical role (never splitting one scalar replacement into two key-value items); otherwise refuse with `E0504` (`SiblingDrift`).
3. **Kernel Bijection Proof Call:** Pass `(pre_siblings, post_siblings, &E_spans)` to `kerf_kernel::splice::check_sibling_bijection`. Any count mismatch, shifted-span mismatch, kind change, or value digest drift refuses fail-closed with `E0504` (`SiblingDrift`).

### 5.2 Deterministic Overlay Merge (`kerf splice --grammar toml|yaml|json --merge OVERLAY`)
Lowers a declarative overlay document $O$ into a batch of constant-complement `Edit`s against target $B$:
- For every leaf `key_path` in $O$:
  - If `key_path` already exists in $P_G(B)$ with `value_span`, emit an `Edit` replacing **only `value_span`** with formatted scalar literal $O[\text{key\_path}]$ (conserving 100% of surrounding comments, key formatting, and sibling keys!).
  - If `key_path` is new, emit an insertion cut at the canonical end of its nearest existing parent table/mapping container (preserving trailing comments), then pass the resulting candidate $B'$ through the exact same `K3` + `K4` `PutGet` validator!
