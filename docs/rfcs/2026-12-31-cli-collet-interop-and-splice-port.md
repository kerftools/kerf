# RFC 4: Ring 2/3 CLI, Collet $\mathcal{B}_2$ Interop, Diagnostic Catalogue & `Files`-Only Atomic Splice Port

- **Status:** Accepted
- **Date:** 2026-12-31
- **Depends on:** [RFC 1](2026-12-31-model-and-completeness-basis.md), [RFC 2](2026-12-31-kernel-splice-and-verification.md), [RFC 3](2026-12-31-builtin-codecs-and-micro-grammars.md)
- **Scope:** CLI contract for the 8 orthogonal subcommands (`crates/kerf-cli`, `~2,100` SLOC, `effects = []`), `#[tauten::persisted]` JSONL & 7-field `collet.loc.v1` wire records ($\le 12$ fields per `TAU-C004`), permanent diagnostic codes (`E01xx–E06xx`), Ring 3 `Files`-only `RealFs` & `#[tauten::must_finish]` `AtomicFileTx` (`crates/kerf`, `~1,000` SLOC), `MemFs::explore_cuts` conformance, and $k \le 3$ ecosystem pipelines.

---

## 1. CLI Grammar & Exit-Code Contract (`crates/kerf-cli`)

`kerf` exposes **exactly 8 subcommands**. There are no interactive TUI flags, no `--query` DSL flags, and no hidden network or subprocess flags.

| # | Subcommand & Flags | Port Required | Output Stream |
| :-: | :--- | :--- | :--- |
| 1 | `kerf md [FILE...] [--select frontmatter\|sections\|fences\|tables\|prose] [--locs]` | `&dyn FsRead` | `Stream<MdRecordV1>` or `collet.loc.v1` |
| 2 | `kerf sh [FILE... \| -c CMD] [--locs]` | `&dyn FsRead` | `Stream<ShRecordV1>` or `collet.loc.v1` |
| 3 | `kerf toml [FILE...] [--select items\|comments] [--locs]` | `&dyn FsRead` | `Stream<TomlRecordV1>` or `collet.loc.v1` |
| 4 | `kerf yaml [FILE...] [--json] [--locs]` | `&dyn FsRead` | `Stream<YamlRecordV1>` or `collet.loc.v1` |
| 5 | `kerf diff ([PATCH] \| --old A --new B \| --old-dir D1 --new-dir D2) [--classify] [--lang L] [--locs]` | `&dyn FsRead` | `Stream<DiffRecordV1>` / `DiffClassifyV1` / `collet.loc.v1` |
| 6 | `kerf scan (-g FILE.kerf \| -e PAT \| --rules RULES.toml) [--in SEL] [FILE...] [--locs] [--fail-on-match]` | `&dyn FsRead` | `Stream<ScanRecordV1>` or `collet.loc.v1` |
| 7 | `kerf splice [--grammar G \| -g FILE.kerf] [--merge OVERLAY] [--diff \| --in-place \| --check] [SPEC_JSONL]` | `&dyn FsRead` (`&mut dyn Fs` **only** with `--in-place`) | Candidate bytes, unified `--diff`, or `Stream<SpliceReportV1>` |
| 8 | `kerf schema (<md\|sh\|toml\|yaml\|json\|diff\|splice-req\|splice-rep\|loc> \| -g FILE.kerf)` | `&dyn FsRead` (0 I/O for built-ins) | Single `draft-2020-12` JSON Schema document |

- **Default input:** When `[FILE...]` is omitted (or `-`), read from `stdin` (path label `"<stdin>"`). When a directory path is passed to `md`, `sh`, `toml`, `yaml`, or `scan`, traverse matching regular files deterministically in lexicographic path order via `FsRead` (never following directory symlinks).
- **Exit codes (`CLI-4`):**
  - `0`: Clean completion (or `--check` confirmed `no_change == true`, or `--fail-on-match` found 0 matches).
  - `1`: Check/lint finding (`kerf splice --check` detected pending changes, or `kerf scan --fail-on-match` matched $\ge 1$ rule).
  - `2`: Refusal / error (emits structured `Diagnostic` on `stderr`: `annotate-snippets` human text by default, or `kerf.diag.v1` JSONL with `--error-format=json`).

---

## 2. `#[tauten::persisted]` Wire Schemas & `collet.loc.v1` Parity

Every serialized wire struct is annotated with `#[tauten::persisted]`, locked in `tauten-persisted.lock` (`TAU-P001`/`TAU-P002`), and strictly obeys `max_struct_fields <= 12` (`TAU-C004`).

### 2.1 Common Provenance Envelope & Domain Records

```rust
/// Root-buffer provenance header embedded in every kerf domain record (6 fields).
#[tauten::persisted]
pub struct SpanMetaV1 {
    pub path: String,
    pub sha256: String,      // 64 lowercase hex chars of root buffer B
    pub span: [usize; 2],    // [lo, hi) byte offsets in root buffer B (K1)
    pub line: u32,           // 1-based start line in root buffer B
    pub col: u32,            // 1-based UTF-8 scalar start column in root buffer B
}
```

- **`kerf.toml.v1` (`TomlRecordV1`, 9 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `kind` (`"table" | "array_table" | "item" | "comment"`), `key_path: Vec<String>`, `detail: TomlDetailV1` (holding `key_span`, `value_span`, `value_kind`, `value`).
- **`kerf.yaml.v1` (`YamlRecordV1`, 10 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `doc_index: u32`, `kind`, `key_path: Vec<String>`, `detail: YamlDetailV1`.
- **`kerf.md.v1` (`MdRecordV1`, 8 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `kind` (`"frontmatter" | "section" | "fence" | "table" | "prose"`), `detail: MdDetailV1` (`content_span`, `level`, `info_lang`, `title`, `cells`).
- **`kerf.sh.v1` (`ShRecordV1`, 9 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `kind` (`"command" | "subshell" | "heredoc" | "assign"`), `dynamic_head: bool`, `detail: ShDetailV1` (`argv_literals`, `depth`, `quoted_heredoc`).
- **`kerf.diff.classify.v1` (`DiffClassifyV1`, 10 fields $\le 12$):** `schema`, `old_path`, `new_path`, `old_sha256`, `new_sha256`, `lang`, `semantic_change: bool`, `code_bytes: usize`, `string_bytes: usize`, `trivia_or_unknown: TriviaCountsV1` (`comment_bytes`, `whitespace_bytes`, `unknown_bytes`).
- **`kerf.scan.v1` (`ScanRecordV1`, 9 fields $\le 12$):** `schema`, `path`, `sha256`, `span`, `line`, `col`, `rule_id: String`, `matched: String`, `captures: BTreeMap<String, serde_json::Value>`.

### 2.2 Splice Request & Report Wire Contracts (`kerf.splice.req.v1` & `kerf.splice.rep.v1`)

`kerf splice` accepts one edit per JSONL line, grouped automatically by `(path, sha256)` into one parallel atomic batch per target file (so `kerf toml Cargo.toml | jq -c '...' | kerf splice --grammar toml --in-place` requires zero array-grouping boilerplate in `jq`!):

```json
{"path":"Cargo.toml","sha256":"e3b0c442...","span":[412,421],"replace":"\"1.0.219\""}
```

Optional advanced `pieces` array supports zero-copy original-image `Copy` handles (`K3`, `splicery-splice`'s `Piece::Copy`):

```json
{"path":"src/client.rs","sha256":"9f86d081...","span":[120,145],"pieces":[{"literal":"retry("},{"copy":[120,145]},{"literal":")"}]}
```

Under `--in-place` (or `--check`), `kerf splice` emits one `kerf.splice.rep.v1` summary line per touched file:
`{ "schema": "kerf.splice.rep.v1", "path": "Cargo.toml", "old_sha256": "...", "new_sha256": "...", "edits_applied": 1, "no_change": false, "written": true }`.

### 2.3 Exact 7-Field `collet.loc.v1` Compatibility (`--locs`)

Every `--locs` stream emits the **exact** 7-field `ColletLocV1` schema from `collet-schema::loc`:

```json
{"schema":"collet.loc.v1","path":"scripts/deploy.sh","line":42,"col":14,"severity":"warning","code":"DYNAMIC_HEAD","text":"eval \"$DEPLOY_CMD\""}
```

Auto-sniffed by `seam` into `DocumentKind::Locations` (`seam --locate=nul | __collet_edit_loc`) and selectable via `stride pick --jsonl --show path,line,text` with zero intermediate `jq`.

---

## 3. Permanent Diagnostic Catalogue (`E01xx–E06xx`)

Every diagnostic code is permanent, never reused, and covered by `crates/kerf/tests/fixtures/diagnostics/E0xxx-slug/{args,expected.stderr,expected.json}` (`every_code` gate):

| Code | Name | Trigger Condition |
| :--- | :--- | :--- |
| `E0101` | `IoError` | File not found, permission denied, or broken read/write descriptor. |
| `E0102` | `InputTooLarge` | Input buffer exceeds `MAX_INPUT_BYTES` (`16 MiB`). |
| `E0103` | `InvalidUtf8` | Text-profile codec or splice target contains malformed UTF-8 bytes. |
| `E0104` | `SymlinkRefused` | `kerf splice --in-place` target or traversed parent component is a symbolic link (`O_NOFOLLOW`). |
| `E0201` | `MarkdownSyntax` | Unterminated frontmatter delimiter (`---`/`+++`) when `--select frontmatter` strict check applies. |
| `E0202` | `ShellSyntax` | Unclosed quote, unclosed `$(...)`/subshell, unclosed heredoc delimiter, or shell nesting `> 64`. |
| `E0203` | `TomlSyntax` | Malformed TOML 1.0 token, duplicate key, or table redefinition with exact `[lo, hi)` span. |
| `E0204` | `YamlOrJsonSyntax` | Malformed YAML 1.2 / strict RFC 8259 `--json` syntax or nesting depth `> 64`. |
| `E0205` | `UnifiedDiffSyntax` | Malformed unified diff hunk header or truncated hunk body. |
| `E0301` | `NullableLoop` | `.kerf` grammar contains `e*` or `e+` over nullable `e` (`K2` static refusal). |
| `E0302` | `RuleCycle` | `.kerf` grammar contains direct or mutual rule recursion (`K2` static refusal). |
| `E0303` | `AmbiguousChoice` | `.kerf` choice `a \| b` has overlapping first-byte transition classes (`K2` static refusal). |
| `E0304` | `StackDepthExceeded` | `.kerf` static or runtime balanced-delimiter stack exceeds `64` (`K2`). |
| `E0305` | `GrammarSyntaxOrCap` | `.kerf` parse error or compiled automaton exceeds `1024` states / `32` captures. |
| `E0401` | `InvalidSubSliceSelector` | Unknown `--in` selector (valid: `md:prose`, `md:frontmatter`, `md:fences`, `md:fences[LANG]`, `toml:comments`, `yaml:comments`, `sh:heredocs`). |
| `E0402` | `ClassifyRequiresFullBlobs` | `kerf diff --classify` invoked on isolated unified-diff hunks without `--old`/`--new` or `--old-dir`/`--new-dir` (`K5` fail-closed refusal). |
| `E0501` | `StaleCaptureDigest` | On-disk `sha256(B)` does not match splice request `sha256` (pre-render or pre-rename TOCTOU check, `K3`). |
| `E0502` | `SpliceBatchRefused` | Kernel `prepare`/`render` refusal: `OutOfBounds`, `InvalidUtf8Boundary`, `Overlap`, `TooManySplices` (`> 4096`), `PayloadTooLarge`, or `CandidateTooLarge` (`> 16 MiB`). |
| `E0503` | `PostSpliceSyntaxError` | Candidate $B'$ failed `--grammar G` re-parse with syntax errors (`K4`). |
| `E0504` | `SiblingDrift` | Candidate $B'$ failed `PutGet` target construct check or `check_sibling_bijection` (syntax/sibling injection blocked, `K4`). |
| `E0505` | `MalformedSpliceRequest` | Invalid `kerf.splice.req.v1` JSONL line or conflicting `sha256` values for the same `path` in one stream. |
| `E0506` | `MergeOverlayError` | `--merge` used without `--grammar toml\|yaml\|json` or overlay contains incompatible container-vs-scalar path collision. |
| `E0601` | `InvalidCliArguments` | Mutually exclusive flags or unknown `kerf schema <fmt>` identifier. |

---

## 4. Narrow Ports & `Files`-Only Atomic Splice Commit (`crates/kerf`)

### 4.1 Ring 2 Port Traits (`crates/kerf-cli/src/port.rs`)

```rust
pub trait FsRead {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, PortError>;
    fn read_stdin(&self) -> Result<Vec<u8>, PortError>;
    fn walk_files(&self, root: &str) -> Result<Vec<String>, PortError>;
}

pub trait Fs: FsRead {
    /// Atomically replace regular non-symlink file `path` iff its current bytes still
    /// hash to `expected_sha256`, preserving file mode bits.
    fn atomic_replace(
        &mut self,
        path: &str,
        expected_sha256: &[u8; 32],
        new_bytes: &[u8],
    ) -> Result<(), PortError>;
}
```

Notice that **7 of the 8 subcommands** (plus `kerf splice` in default stdout, `--diff`, and `--check` modes) accept `&dyn FsRead` **only**—making it impossible at the Rust type level for a read or preview verb to mutate the filesystem!

### 4.2 Ring 3 `#[tauten::must_finish]` `AtomicFileTx` (`crates/kerf/src/fs.rs`)

`main.rs` (`#[tauten::startup]`) acquires **only `Files`** (`effects = ["fs.read", "fs.write"]`, zero `net`/`process`/`clock`) and implements `RealFs::atomic_replace` via a linear `#[tauten::must_finish]` `AtomicFileTx` (`TAU-R006`):

1. Split `path` into `(parent_dir, basename)` via `host_pure::path_norm` (verified by `kani_path_norm_no_parent_escape`).
2. Open `parent_dir` as `dir_fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
3. Open existing `basename` relative to `dir_fd` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` (refusing symlinks with `E0104` and non-regular files/FIFOs with `E0101`), read `fstat` mode bits + `(dev, ino)`, and verify `sha256 == expected_sha256` (`E0501` if drifted).
4. Create sibling temp file `.kerf-tmp-<pid>-<seq>` inside `dir_fd` (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0o600`), write `new_bytes`, `fchmod` to preserved mode bits, and `fsync(temp_fd)`.
5. Re-stat `basename` via `fstatat(dir_fd, basename, AT_SYMLINK_NOFOLLOW)` confirming `(dev, ino)` and digest stability before publish.
6. Execute `renameat(dir_fd, temp_name, dir_fd, basename)` and `fsync(dir_fd)`, consuming `AtomicFileTx::commit(self)`. On any early error branch, `AtomicFileTx::abort(self)` unlinks `temp_name` in `dir_fd` so no orphan temp file leaks.

### 4.3 `MemFs::explore_cuts` Crash Conformance
A shared conformance test suite runs against both `RealFs` and fault-injecting `MemFs`:
- Across every power-loss cut point $0 \le c \le N$ in `MemFs::explore_cuts`, target `path` contains **exclusively** `B_old` or `B_new` (never 0 bytes, never partial prefix bytes, never unverified post-drift bytes).
- On `no_change == true`, `Fs::atomic_replace` is **never called** (`writes == 0`, inode/mtime untouched).

---

## 5. Reference $k \le 3$ Ecosystem Pipelines (`tally` + Collet + `jq` + `duckdb`)

```sh
# Tally prose-only citation pin extraction (T17, k = 2)
kerf scan -e '⟦cite ' id:@slug '⟧' --in md:prose docs/ | tally ingest --citations

# Tally trivia-only diff fast-path witness renewal (T16, k = 2)
kerf diff --old-dir "$BASE_SNAP" --new-dir . --classify | tally witness --trivia-diff

# Tally shell-hook obligation audit: fail if any script has dynamic_head or git --no-verify (k = 2)
kerf sh scripts/*.sh | jq -e 'select(.dynamic_head or (.detail.argv_literals | index("--no-verify"))) | error("unsafe shell")'

# Collet stride pick -> jq -> PutGet splice (interactive key selection + comment-safe edit, k = 3)
kerf toml gripsack.toml \
  | stride pick --jsonl --show key_path,detail.value \
  | jq -c '{path, sha256, span: .detail.value_span, replace: "\"1.2.0\""}' \
  | kerf splice --grammar toml --in-place
```
