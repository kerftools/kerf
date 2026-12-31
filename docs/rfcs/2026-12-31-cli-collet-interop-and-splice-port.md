# RFC 4: Ring 2/3 CLI, Collet $\mathcal{B}_2$ Interop, Canonical Diagnostics & Hardened `--root` / `O_NOFOLLOW` Atomic Splice Port

- **Status:** Accepted
- **Date:** 2026-12-31
- **Depends on:** [RFC 1](2026-12-31-model-and-completeness-basis.md), [RFC 2](2026-12-31-kernel-splice-and-verification.md), [RFC 3](2026-12-31-builtin-codecs-and-micro-grammars.md)
- **Scope:** CLI contract for the 8 orthogonal subcommands (`crates/kerf-cli`, `effects = []`), `#[tauten::persisted]` JSONL & 7-field `collet.loc.v1` wire records ($\le 12$ fields per `TAU-C004`), canonical `E0101–E0601` diagnostic catalogue (`every_code`), hardened Ring 3 `Files`-only `RealFs` & `#[tauten::must_finish]` `AtomicFileTx` (`--root` containment + component-by-component `O_NOFOLLOW | O_DIRECTORY` `openat` + advisory `flock` + all 6 host caveats), `MemFs::explore_cuts` conformance, and honest $k \le 3$ ecosystem pipelines.

---

## 1. CLI Grammar & Exit-Code Contract (`crates/kerf-cli`)

`kerf` exposes **exactly 8 subcommands**. There are no interactive TUI flags, no `--query` DSL flags, and no network or subprocess flags.

| # | Subcommand & Flags | Port Required | Output Stream |
| :-: | :--- | :--- | :--- |
| 1 | `kerf md [FILE...] [--select frontmatter\|sections\|fences\|tables\|prose] [--locs]` | `&dyn FsRead` | `Stream<MdRecordV1>` or `collet.loc.v1` |
| 2 | `kerf sh [FILE... \| -c CMD] [--locs]` | `&dyn FsRead` | `Stream<ShRecordV1>` or `collet.loc.v1` |
| 3 | `kerf toml [FILE...] [--select items\|comments] [--locs]` | `&dyn FsRead` | `Stream<TomlRecordV1>` or `collet.loc.v1` |
| 4 | `kerf yaml [FILE...] [--json] [--locs]` | `&dyn FsRead` | `Stream<YamlRecordV1>` or `collet.loc.v1` |
| 5 | `kerf diff ([PATCH] \| --old A --new B \| --old-dir D1 --new-dir D2) [--classify] [--lang L] [--locs]` | `&dyn FsRead` | `Stream<DiffRecordV1>` / `DiffClassifyV1` / `collet.loc.v1` |
| 6 | `kerf scan (-g FILE.kerf \| -e EXPR \| --rules RULES.toml) [--in SEL] [FILE...] [--locs] [--fail-on-match]` | `&dyn FsRead` | `Stream<ScanRecordV1>` or `collet.loc.v1` |
| 7 | `kerf splice [--grammar <md\|sh\|toml\|yaml\|json>] [--allow-alias-rebind] [--merge OVERLAY] [--root DIR] [--diff \| --in-place \| --check] [SPEC_JSONL]` | `&dyn FsRead` (`&mut dyn Fs` **only** with `--in-place`) | Candidate bytes, unified `--diff`, or `Stream<SpliceReportV1>` |
| 8 | `kerf schema (<md\|sh\|toml\|yaml\|json\|diff\|diff-classify\|splice-req\|splice-rep\|loc> \| -g FILE.kerf)` | `&dyn FsRead` (0 I/O for built-ins) | Single `draft-2020-12` JSON Schema document |

- **Default input & directory traversal:** When `[FILE...]` is omitted (or `-`), read `stdin` (path label `"<stdin>"`). Directory arguments traverse regular files deterministically in lexicographic path order via `FsRead` without following directory symlinks.
- **`--root DIR` containment on `kerf splice --in-place`:** Defaults to the current working directory (`.`). Every target `path` in `SPEC_JSONL` must resolve strictly inside `--root` without traversing any symlink component (`E0104`).
- **Exit codes (`CLI-4`):**
  - `0`: Clean completion (`--check` confirmed `no_change == true`, or `--fail-on-match` found 0 matches).
  - `1`: Check/lint finding (`kerf splice --check` detected pending changes, or `kerf scan --fail-on-match` matched $\ge 1$ rule).
  - `2`: Refusal / error (structured `Diagnostic` on `stderr`: `annotate-snippets` text by default, or `kerf.diag.v1` JSONL with `--error-format=json`).

---

## 2. `#[tauten::persisted]` Wire Schemas & `collet.loc.v1` Parity

Every serialized wire struct is annotated with `#[tauten::persisted]`, locked in `tauten-persisted.lock` (`TAU-P001`/`TAU-P002`), and strictly obeys `max_struct_fields <= 12` (`TAU-C004`).

### 2.1 Domain Projector & Classifier Records

- **`kerf.toml.v1` (`TomlRecordV1`, 9 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `kind` (`"table" | "array_table" | "item" | "comment"`), `key_path: Vec<String>`, `detail: TomlDetailV1` (`node_kind`, `key_span`, `value_span`, `value_kind`, `value`).
- **`kerf.yaml.v1` (`YamlRecordV1`, 10 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `doc_index: u32`, `kind`, `key_path: Vec<String>`, `detail: YamlDetailV1` (`node_kind`, `key_span`, `value_span`, `value_kind`, `anchor: Option<String>`, `alias_target: Option<String>`, `value`).
- **`kerf.md.v1` (`MdRecordV1`, 8 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `kind` (`"frontmatter" | "section" | "fence" | "table" | "prose"`), `detail: MdDetailV1` (`content_span`, `span_runs: Vec<[usize; 2]>`, `contiguous: bool`, `level`, `info_lang`, `title`, `cells`).
- **`kerf.sh.v1` (`ShRecordV1`, 9 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `kind` (`"command" | "subshell" | "heredoc" | "assign"`), `dynamic_head: bool`, `detail: ShDetailV1` (`argv_literals: Vec<String>`, **`argv_spans: Vec<[usize; 2]>`**, `assign_spans: Vec<[usize; 2]>`, `span_runs: Vec<[usize; 2]>`, `depth: u32`, `quoted_heredoc: bool`).
- **`kerf.diff.classify.v1` (`DiffClassifyV1`, 11 fields $\le 12$):** `schema`, `old_path`, `new_path`, `old_sha256`, `new_sha256`, `lang`, `byte_identical: bool`, `semantic_change: bool`, `non_trivia_tokens_old: usize`, `non_trivia_tokens_new: usize`, `first_mismatch: Option<TokenMismatchV1>` (`old_span: Option<[usize; 2]>`, `new_span: Option<[usize; 2]>`).
- **`kerf.scan.v1` (`ScanRecordV1`, 11 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `span_runs: Vec<[usize; 2]>`, `contiguous: bool`, `line`, `col`, `rule_id: String`, `matched: String`, `captures: BTreeMap<String, serde_json::Value>`.

### 2.2 Typed Splice Request & Report Contracts (`kerf.splice.req.v1` & `kerf.splice.rep.v1`)

`kerf splice` reads one `SpliceReqV1` JSON object per line ($\le 9$ fields: `path`, `sha256`, `op`, `span`, `expected_kind`, `parent_path`, `replace`, `pieces`), grouping edits by `(path, sha256)`:

1. **Structural `ReplaceNode` (`--grammar G`; `op: "replace_node"`, default when `expected_kind` is set under `--grammar G`):**
   ```json
   {"path":"Cargo.toml","sha256":"e3b0c442...","op":"replace_node","span":[412,421],"expected_kind":"toml.scalar","replace":"\"1.0.219\""}
   ```
2. **Structural `InsertChild` (`--grammar G`; `op: "insert_child"`, `span: [pos, pos]`):**
   ```json
   {"path":"Cargo.toml","sha256":"e3b0c442...","op":"insert_child","span":[450,450],"parent_path":["dependencies"],"expected_kind":"toml.item","replace":"\nserde_json = \"1.0\""}
   ```
3. **Structural `DeleteNode` (`--grammar G`; `op: "delete_node"`):**
   ```json
   {"path":"Cargo.toml","sha256":"e3b0c442...","op":"delete_node","span":[422,450],"expected_kind":"toml.item"}
   ```
4. **Raw `ReplaceBytes` (`--grammar` omitted; `op: "replace_bytes"`, default when `--grammar` is omitted; supports `"replace"` or original-image `"pieces": [{"literal":...},{"copy":[lo,hi]}]`):**
   ```json
   {"path":"docs/guide.md","sha256":"9f86d081...","op":"replace_bytes","span":[120,145],"replace":"verified"}
   ```

Under `--in-place` or `--check`, `kerf splice` emits one `SpliceReportV1` (`kerf.splice.rep.v1`, 8 fields $\le 12$) line per target file:
`{ "schema": "kerf.splice.rep.v1", "path": "Cargo.toml", "old_sha256": "...", "new_sha256": "...", "edits_applied": 1, "no_change": false, "written": true, "rebound_anchors": [] }`.

### 2.3 Exact 7-Field `collet.loc.v1` Compatibility (`--locs`)

```json
{"schema":"collet.loc.v1","path":"scripts/deploy.sh","line":42,"col":14,"severity":"warning","code":"DYNAMIC_HEAD","text":"eval \"$DEPLOY_CMD\""}
```

---

## 3. Canonical Permanent Diagnostic Catalogue (`E0101–E0601`)

This table is the **single canonical diagnostic registry** across all RFCs (`every_code` fixture gate requires `crates/kerf/tests/fixtures/diagnostics/E0xxx-slug/{args,expected.stderr,expected.json}` for every code):

| Code | Name | Trigger Condition |
| :--- | :--- | :--- |
| `E0101` | `IoError` | File not found, permission denied, or read/write I/O error. |
| `E0102` | `InputTooLarge` | Input buffer exceeds `MAX_INPUT_BYTES` (`16 MiB`). |
| `E0103` | `InvalidUtf8` | Text-profile codec or splice target contains malformed UTF-8 bytes. |
| `E0104` | `PathEscapeOrSymlinkRefused` | Target `path` escapes `--root` (default CWD), or any traversed parent directory or target leaf is a symbolic link (`O_NOFOLLOW`). |
| `E0105` | `NonRegularFileRefused` | `--in-place` target is a FIFO, socket, directory, or device node rather than a regular file. |
| `E0106` | `SplitCrlfBoundary` | Splice or slice offset cuts strictly between `\r` and `\n` in a `\r\n` line terminator (`K1`). |
| `E0201` | `MarkdownSyntax` | Unterminated frontmatter delimiter (`---`/`+++`) under strict frontmatter selection. |
| `E0202` | `ShellSyntax` | Unclosed quote, unclosed `$(...)`/subshell, unclosed heredoc delimiter, or shell nesting `> 64`. |
| `E0203` | `TomlSyntax` | Malformed TOML 1.0 token, duplicate key, or table redefinition with exact `[lo, hi)` span. |
| `E0204` | `YamlOrJsonSyntax` | Malformed YAML 1.2 / strict RFC 8259 `--json` syntax or nesting depth `> 64`. |
| `E0205` | `UnifiedDiffSyntax` | Malformed unified diff hunk header or truncated hunk body. |
| `E0301` | `NullableLoop` | `.kerf` quantifier `?`/`*`/`+` applied to nullable expression `e` (`K2` static refusal). |
| `E0302` | `RuleCycle` | `.kerf` grammar contains direct or mutual rule recursion (`K2` static refusal). |
| `E0303` | `AmbiguousChoice` | `.kerf` choice `a \| b` has overlapping first-byte transition classes (`K2` static refusal). |
| `E0304` | `StackDepthExceeded` | `.kerf` static or runtime `balanced(open, close)` stack exceeds `64` (`K2`). |
| `E0305` | `GrammarSyntaxOrCap` | `.kerf` EBNF parse error or compiled pattern exceeds `1024` states / `32` capture slots. |
| `E0306` | `AtomIntegerOverflow` | `.kerf` `@int` or `@uint` match overflows signed `i64` or unsigned `u64` (`K6` strict integer fidelity). |
| `E0401` | `InvalidSubSliceSelector` | Unknown `--in` selector (`md:prose`, `md:frontmatter`, `md:fences`, `md:fences[LANG]`, `toml:comments`, `yaml:comments`, `sh:heredocs`). |
| `E0402` | `ClassifyRequiresFullBlobs` | `kerf diff --classify` invoked on unified-diff hunks without `--old`/`--new` or `--old-dir`/`--new-dir` (`K5`). |
| `E0501` | `StaleCaptureDigest` | On-disk `sha256(B)` differs from request `sha256` (pre-`prepare` check, `flock` contention, or pre-`renameat` TOCTOU re-check). |
| `E0502` | `SpliceBatchRefused` | Ring-0 `kerf_kernel` `prepare`/`render` refusal (`OutOfBounds`, `InvalidUtf8Boundary`, `Overlap`, `TooManySplices > 4096`, `PayloadTooLarge`, `CandidateTooLarge > 16 MiB`). |
| `E0503` | `PostSpliceSyntaxError` | Candidate $B'$ failed `--grammar G` re-parse with syntax errors (`K4`). |
| `E0504` | `TreeContextViolation` | Target span/kind failed AST node alignment or candidate $B'$ violated hole-plugged Tree-Context equality $C_G(B) == C_G(B')$ (`K4`). |
| `E0505` | `AnchorMutationForbidden` | `--grammar yaml` `ReplaceNode`, `DeleteNode`, or `InsertChild` mutates, deletes, or inserts at or below an `&anchor` ancestor (`target.*parent` / `insert_parent.*parent`) or introduces an `&anchor` without `--allow-alias-rebind` (`K4`). |
| `E0506` | `MalformedSpliceRequest` | Invalid `kerf.splice.req.v1` JSONL, conflicting `sha256` for one `path`, or raw `replace_bytes` passed under `--grammar G`. |
| `E0507` | `MergeOverlayError` | `--merge` used without `--grammar toml\|yaml\|json` or overlay has scalar-vs-container path collision. |
| `E0601` | `InvalidCliArguments` | Mutually exclusive flags or unknown `kerf schema <fmt>` identifier. |

---

## 4. Narrow Ports & Hardened `Files`-Only `AtomicFileTx` (All 6 Host Caveats!)

### 4.1 Ring 2 Port Traits (`crates/kerf-cli/src/port.rs`)
All 7 read subcommands (and `kerf splice` in stdout/`--diff`/`--check` modes) accept `&dyn FsRead` **only**; only `kerf splice --in-place` receives `&mut dyn Fs` anchored to `root_dir`:

```rust
pub trait FsRead {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, PortError>;
    fn read_stdin(&self) -> Result<Vec<u8>, PortError>;
    fn walk_files(&self, root: &str) -> Result<Vec<String>, PortError>;
}

pub trait Fs: FsRead {
    fn atomic_replace_in_root(
        &mut self,
        rel_segments: &[&str],
        expected_sha256: &[u8; 32],
        new_bytes: &[u8],
    ) -> Result<(), PortError>;
}
```

### 4.2 Hardened Ring 3 `#[tauten::must_finish]` `AtomicFileTx` (`crates/kerf/src/fs.rs`)

`main.rs` (`#[tauten::startup]`) mints **only `Files`** (`effects = ["fs.read", "fs.write"]`, zero `net`/`process`/`clock`) and executes a hardened two-phase protocol addressing **all six physical filesystem caveats**:

1. **Mandatory `--root DIR` Containment (`E0104`):** Open `--root` (default CWD `.`) once as `root_fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`). Normalize every JSONL `path` relative to `--root` via `host_pure::path_norm` (`kani_path_norm_root_containment`): any absolute path outside `--root`, leading/net `..` segment escaping `--root`, empty target, or NUL byte refuses immediately with **`E0104`** before touching any file.
2. **Component-by-Component `O_NOFOLLOW | O_DIRECTORY` Traversal (`E0104`):** Walk from `root_fd` one directory segment at a time via `openat(cur_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` down to `parent_fd`, then open the leaf via `openat(parent_fd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` (closing the intermediate parent-symlink escape hole completely; symlinks fail with `E0104`, non-regular files with `E0105`).
3. **Pre-`prepare` Ring 3 Digest Verification & Full-Batch Pre-Validation:** Read `B_disk` from the `O_NOFOLLOW` leaf fd, record `(st_dev, st_ino, mode)`, and verify `sha256(B_disk) == req.sha256` (`E0501` if stale) **before** calling Ring 0 `kerf_kernel::validate::prepare`, `render`, and Ring 1 `C_G[·]` validation. For multi-file batches, **every** file in the batch must pass `prepare + render + C_G[·]` in memory before the first `AtomicFileTx` writes to disk. On `no_change == true`, skip `AtomicFileTx` entirely (**0 disk writes**).
4. **Temp Write, `fsync`, Cooperative `flock` & Pre-`renameat` Re-Verification (Residual TOCTOU Caveat):**
   - Stage sibling `.kerf-tmp-<pid>-<seq>` inside `parent_fd` (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0o600`), write `new_bytes`, `fchmod` to preserved permissions, and `fsync(temp_fd)`.
   - Re-open `leaf` in `parent_fd` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`), acquire non-blocking cooperative advisory `flock(verify_fd, LOCK_EX | LOCK_NB)` (`E0501` if contended), and verify `(st_dev, st_ino)` and full-content `sha256` still equal `expected_sha256` (`E0501` on drift, calling `AtomicFileTx::abort(self)` to `unlinkat` the temp file).
   - Execute `renameat(parent_fd, temp_name, parent_fd, leaf)` while holding `verify_fd`, then `fsync(parent_fd)` and consume `AtomicFileTx::commit(self)`.
   - *Explicit Residual TOCTOU Honesty (`H1`):* Because POSIX lacks a content-conditional `renameat` syscall, an uncooperative external process ignoring `flock` could still overwrite `leaf` in the microsecond kernel gap between the `sha256` re-read and `renameat`.
5. **Per-File Atomic, NOT Cross-File Transactional:** Multi-file `--in-place` batches pre-validate all files up front to prevent partial batches on syntax/digest errors, then commit **atomically per file**. POSIX offers no cross-file atomic rename; if power fails or a mid-commit TOCTOU race occurs on file $k$, files $1..k-1$ hold valid `B'_i` and file $k$ holds intact `B_k`.
6. **Native Linux Filesystem Scope (`H1` — Not WSL2 `/mnt/*` DrvFS!):** Crash-cut atomicity `{B_old, B_new}` (`MemFs::explore_cuts` vs `RealFs`) applies to native Linux local filesystems (`ext4`, `xfs`, `btrfs`, including WSL2 native ext4 `/home/...`), **not** Windows NTFS `/mnt/c` or `/mnt/d` over WSL2 9P/DrvFS or network mounts.

---

## 5. Reference Ecosystem Pipelines (Honest Stage Counts!)

```sh
# 1. Flagship automated TOML version bump preserving 100% of comments & refusing sibling injection (T09, k = 3)
kerf toml Cargo.toml \
  | jq -c 'select(.key_path == ["workspace","dependencies","serde","version"]) | {path, sha256, op: "replace_node", span: .detail.value_span, expected_kind: "toml.scalar", replace: "\"1.0.219\""}' \
  | kerf splice --grammar toml --in-place

# 2. Tally prose-only citation pin extraction ignoring fenced code blocks (T17, k = 2)
kerf scan -e '"⟦cite " id:@slug "⟧"' --in md:prose docs/ | tally ingest --citations

# 3. Tally linear-time non-trivia token-stream diff renewal (T16, k = 2)
kerf diff --old-dir "$BASE_SNAP" --new-dir . --classify | tally witness --trivia-diff

# 4. Rewrite spanned shell command flag via argv_spans under Tree-Context C_sh[.] (T07, k = 3)
kerf sh scripts/backup.sh \
  | jq -c 'select(.detail.argv_literals[0] == "curl") | {path, sha256, op: "replace_node", span: .detail.argv_spans[1], expected_kind: "sh.word", replace: "--max-time=30"}' \
  | kerf splice --grammar sh --in-place

# 5. Interactive human selection + programmatic edit (k = 4: 3-stage automated splice + 1 interactive stride picker!)
kerf toml gripsack.toml \
  | stride pick --jsonl --show key_path,detail.value \
  | jq -c '{path, sha256, op: "replace_node", span: .detail.value_span, expected_kind: "toml.scalar", replace: "\"1.2.0\""}' \
  | kerf splice --grammar toml --in-place
```
