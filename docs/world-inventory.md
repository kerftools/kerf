# World inventory: kerf

Read at:        kerftools/kerf `main` `47b3dd4`, from a clean checkout after `git fetch`, 2027-01-01
Design only:    there is no product code. Every row describes what documents say, not what a program does
Binary used:    none
Same as code?   no code to compare
Ran:            nothing for this file. Runs reported by the earlier survey are in J, as claims
Not looked at:  the GitHub wiki, which is generated from `docs/model/` (`scripts/sync_wiki.sh:27-31`)
Siblings read:  Tally `926b658`, Haft `6793c7b`, Collet `29c2738`, Strop `bf3d7a530`, Splicery `632a90f`, Writfold `be30d8ac2`
Written by:     a survey agent; sampled, corrected and re-cut into this format by the charter writer
Evidence only. Chooses nothing and suggests nothing. Not signed.

**Marks.** `[read]` the cited text was read. `[inferred]` a conclusion from cited text, stated in no document. No row is marked `[run]`.

**Paths.** R1 to R4 before a colon are the four files in `docs/rfcs/`, all dated 2026-12-31: R1 `model-and-completeness-basis`, R2 `kernel-splice-and-verification`, R3 `builtin-codecs-and-micro-grammars`, R4 `cli-collet-interop-and-splice-port`. `R3:169` is a line number. MODEL, VB, CB and ARCH are `the-model.md`, `verification-boundaries.md`, `completeness-basis.md` and `architecture.md` in `docs/model/`. ALS is `models/relational/KerfSpliceContext.als`. SPL is the Splicery repository. "Ledger" is `docs/family/seam-ledger.md` in the Tally repository. `A1` to `A7` and `H1` to `H5` after "RFC 1" are that document's own names; elsewhere they are rows of this file.

Row ids are stable and never reused: `N` entities, `A` actors, `V` verbs, `X` disagreements, `P` pairings, `R` refusing states, `C` converging verbs, `S` strong statements, `H` concerns.

**What exists today.** Four RFCs (748 lines), five model pages, two basis manifests (1,178 lines), one Alloy model with 16 altered copies, and two scripts for the project's own use (`scripts/check_basis.py`, `scripts/sync_wiki.sh`). No `crates/`, no `Cargo.toml`, no tests, no proofs, no workflow files. `[read]`

## A. Entities

All 40 exist in prose; one (N40) is also read by a script.

| id | Entity | Definition (one line) | Prose | Name in the prose | In | Mark |
|---|---|---|---|---|---|---|
| N1 | Byte buffer `B` | The exact bytes of one input, at most 16 MiB | R1:31, MODEL:15 | `&[u8]` | prose only | `[read]` |
| N2 | Digest (capture) | SHA-256 of `B`, carried by records and edits | R1:53, R1:97 | `[u8; 32]` | prose only | `[read]` |
| N3 | Span | Half-open byte range `[lo, hi)` in the root file | R1:97 | `Cut` (kernel), `SpanMetaV1` (#4 only) | prose only | `[read]` |
| N4 | Line and column | 1-based position computed from `lo`; `\r\n` is one terminator | R3:13-16 | `LineIndex` | prose only | `[read]` |
| N5 | Span runs | The separate root ranges of text inside a quoted or indented container | R3:17-21 | `SpanRuns` | prose only | `[read]` |
| N6 | Grammar `G` | A concrete recognizer: `md`, `sh`, `toml`, `yaml`, `json`, `diff` | R1:70, R3:25-54 | codec modules | prose only | `[read]` |
| N7 | Syntax tree and node | The result of `parse_G(B)` | R3:160 | not named | prose only | `[read]` |
| N8 | Node kind | The type a node has and an edit expects (`toml.scalar`, `sh.word`) | R3:44, R3:155-157 | `node_kind`, `expected_kind` strings | prose only | `[read]` |
| N9 | Container | The parent an insertion goes into, found by `parent_path` | R3:156 | `parent_path` | prose only | `[read]` |
| N10 | Key path | The list of keys that leads to a value | R3:44 | `key_path: Vec<String>` | prose only | `[read]` |
| N11 | YAML anchor | `&name` on a node | R3:48, R3:161-164 | `anchor` (may be absent) | prose only | `[read]` |
| N12 | YAML alias | `*name`, a use of an anchor; never expanded | R3:48 | `alias_target` | prose only | `[read]` |
| N13 | Heredoc | A shell block with a delimiter and a quoting mode | R3:37, R4:43 | `quoted_heredoc`, `depth` | prose only | `[read]` |
| N14 | Complement | Everything an edit did not name: comments, blanks, order, quotes | R1:31, R1:112 | none | prose only | `[read]` |
| N15 | Tree context `C_G[.]` | The tree with the edited nodes taken out | R3:166-169 | `tree_context::validate` | prose only | `[read]` |
| N16 | Hole | The numbered gap left where a node was | R1:119 | none | prose only | `[read]` |
| N17 | Edit request | One of `ReplaceBytes`, `ReplaceNode`, `InsertChild`, `DeleteNode` | R3:153-157, R4:47-66 | `SpliceReqV1`, kernel `Edit` | prose only | `[read]` |
| N18 | Piece | A literal, or a copy of a range of the original | R4:63 | `SplicePieceV1` (#15), kernel `Piece` | prose only | `[read]` |
| N19 | Batch | Requests grouped by `(path, sha256)`, at most 4096 | R4:49, R1:110 | none | prose only | `[read]` |
| N20 | Overlay | A second document whose values are merged in | R3:171-174 | none | prose only | `[read]` |
| N21 | Candidate `B'` | The new bytes before or without writing | R3:165 | kernel `Rendered` | prose only | `[read]` |
| N22 | Splice report | One line per file: digests, edit count, written, rebound anchors | R4:68-69 | `SpliceReportV1` | prose only | `[read]` |
| N23 | Projection record | One JSONL line per syntax item (md, sh, toml, yaml) | R4:40-43 | `MdRecordV1`, `ShRecordV1`, `TomlRecordV1`, `YamlRecordV1` | prose only | `[read]` |
| N24 | Location record | 7-field `collet.loc.v1` | R4:71-75 | `ColletLocV1` | prose only | `[read]` |
| N25 | Unified patch and hunk | A diff read from a file or stdin | R3:52-54 | `DiffRecordV1` (fields given nowhere) | prose only | `[read]` |
| N26 | Blob pair, directory pair | The complete old and new files to compare | R3:55 | none | prose only | `[read]` |
| N27 | Token stream, trivia | The tokens of a file; comments and insignificant blanks are trivia | R3:56-64 | none | prose only | `[read]` |
| N28 | Language `L` | One of 13 lexers, or Unknown | R3:57, R3:67 | `lang` | prose only | `[read]` |
| N29 | Classification verdict | `semantic_change`, `byte_identical`, first mismatch | R4:44 | `DiffClassifyV1` | prose only | `[read]` |
| N30 | `.kerf` pattern table | Named rules over typed atoms | R3:71-113 | `kerf_lang` (#13) | prose only | `[read]` |
| N31 | Ruleset | TOML list of patterns with severity and message | R3:115-133 | none | prose only | `[read]` |
| N32 | Region selector | `--in md:prose` and 6 others | R3:135 | none | prose only | `[read]` |
| N33 | Scan record | One match with its captures | R4:45 | `ScanRecordV1` | prose only | `[read]` |
| N34 | JSON Schema `S(G)` | Closed draft-2020-12 schema derived from a grammar | R3:139-145 | `schema::derive` | prose only | `[read]` |
| N35 | Diagnostic | Code, span, help line | R4:79-111, `AGENTS.md:95` | `Diagnostic`, `DiagRecordV1` | prose only | `[read]` |
| N36 | Worktree and `--root` | The live directory tree and the directory writes must stay in | R1:33, R4:26, R4:141 | `root_fd` | prose only | `[read]` |
| N37 | File transaction, temp file | `.kerf-tmp-<pid>-<seq>` beside the target, then rename | R4:144-147 | `AtomicFileTx` | prose only | `[read]` |
| N38 | Advisory lock | Non-blocking `flock` on the target | R4:146 | none | prose only | `[read]` |
| N39 | Files authority | The only capability the program gets | R1:91, R4:139 | `FsRead`, `Fs`, `Files` | prose only | `[read]` |
| N40 | Basis task and tool | The 24 workflows and the tool edges they use | `docs/basis/*.toml` | read by `scripts/check_basis.py:14-16` | both | `[read]` |

Note on N17, N18 and N21: types with these names exist in Splicery (`SPL/crates/splicery-splice/src/splice.rs:48-84`). R2:36 plans to copy them. `[read]`

## B. Outside actors

| id | Actor | What it changes without Kerf | Where stated | Mark |
|---|---|---|---|---|
| A1 | Human in an editor (`strop`) | Any file in the worktree, at any time | R1:33 | `[read]` |
| A2 | `git` | Worktree files; also supplies old blobs through `/dev/fd/*` | R1:33, R1:146 | `[read]` |
| A3 | Coding agents (four are named in the source) | Files; also send Kerf requests with stale offsets or bad payloads | R1:33-34, A4 R1:43 | `[read]` |
| A4 | CI gates (`tally gate`) | Nothing stated; they call Kerf | R1:34 | `[read]` |
| A5 | A writer that ignores `flock` | The target, between the last digest check and the rename | R4:148, R1:52 | `[read]` |
| A6 | Untrusted repository | Input bytes: quadratic patterns, YAML alias bombs, 10^5 open delimiters | A2 R1:41 | `[read]` |
| A7 | Hostile request author | Replacement text that injects a sibling key or closes a heredoc; paths with `..` | A5 R1:44, A7 R1:46 | `[read]` |
| A8 | Someone who plants symlinks | Parent directories and leaves of the path | A7 R1:46, R4:142 | `[read]` |
| A9 | Power loss or crash | Cuts a write at any point | R1:33, H1 R1:52 | `[read]` |
| A10 | Destructive formatters (`yq`, `taplo`, `shfmt`) | Comments, order and layout of files | A1 R1:40 | `[read]` |
| A11 | Pipe consumers (`jq`, `duckdb`, `seam`, `stride`, `tally`) | The records between two Kerf stages; `jq` writes the edit requests | H4 R1:55, R4:157-177 | `[read]` |
| A12 | The real parsers (Cargo `toml`, `serde_json`, `bash`, and so on) | Nothing, but they decide what a file really means | H5 R1:56 | `[read]` |
| A13 | A second Kerf process | The same target file, between the first one's reading and its rename. Named as an actor in no document; only the lock refusal (R12) touches it | R4:146, R4:104 | `[inferred]` |
| A14 | A program that replaces a file by rename without taking Kerf's lock | The path then names a new file while an open descriptor still names the old one. Haft's `patch` is specified this way | Haft `docs/rfcs/2026-12-31-providers-transcript-and-runtime.md:104` | `[read]` |

## C. Verbs

### C1. As designed

None exists. V1 to V19 are the modes of the eight commands in R4:14-23; V20 to V22 are only mentioned. All reads go through one read-only port; only `splice --in-place` writes (R4:118). Each verb also refuses on R1, R2, R3 and R19 where they apply. Exit codes: 0 clean, 1 finding, 2 refusal or error (R4:27-30).

| id | Verb | Reads | Emits | Refuses | Changes or observes | Status, source | Mark |
|---|---|---|---|---|---|---|---|
| V1 | `kerf md [--select ...]` | Markdown files or stdin | `kerf.md.v1` JSONL (R4:42) | `E0201` unclosed frontmatter, only with `--select frontmatter` (R3:29) | observes | designed R3:27-33 | `[read]` |
| V2 | `kerf sh [FILE \| -c CMD]` | shell text | `kerf.sh.v1` (R4:43) | `E0202` | observes | designed R3:35-39 | `[read]` |
| V3 | `kerf toml [--select items\|comments]` | TOML | `kerf.toml.v1` (R4:40) | `E0203` | observes | designed R3:41-44 | `[read]` |
| V4 | `kerf yaml` | YAML 1.2, many documents | `kerf.yaml.v1` (R4:41) | `E0204` | observes | designed R3:48 | `[read]` |
| V5 | `kerf yaml --json` | strict JSON | `kerf.yaml.v1` | `E0204` | observes | designed R3:47 | `[read]` |
| V6 | `kerf diff [PATCH]` | unified diff | `DiffRecordV1` (fields not given) | `E0205` | observes | designed R3:52-54 | `[read]` |
| V7 | `kerf diff --old A --new B --classify [--lang L]` | two whole files | `kerf.diff.classify.v1` (R4:44) | `E0402` if only a patch is given; a lex error does not refuse, it gives `semantic_change = true` (R3:67) | observes | designed R3:55-67 | `[read]` |
| V8 | `kerf diff --old-dir D1 --new-dir D2 --classify` | two trees | same, one per pair | same | observes | designed R3:55 (pairing not specified) | `[read]` |
| V9 | `kerf scan -g FILE` or `-e EXPR [--in SEL]` | pattern and text | `kerf.scan.v1` (R4:45) | `E0301`-`E0306`, `E0401` | observes | designed R3:71-113 | `[read]` |
| V10 | `kerf scan --rules RULES.toml` | ruleset and files | scan records or locations | same | observes | designed R3:115-135 | `[read]` |
| V11 | `kerf scan ... --fail-on-match` | same | same, exit 1 on a match | same | observes | designed R4:28-29 | `[read]` |
| V12 | `kerf splice` (raw) | requests, targets | candidate bytes on stdout | `E0106`, `E0501`, `E0502`, `E0506` | observes | designed R3:153 | `[read]` |
| V13 | `kerf splice --grammar G` | same, with typed operations | candidate bytes | also source syntax `E0201`-`E0204`, `E0503`, `E0504`, `E0505`, `E0506` on raw edits | observes | designed R3:154-169 | `[read]` |
| V14 | `kerf splice ... --diff` | same | unified diff | as V12 or V13 | observes | designed R4:22 | `[read]` |
| V15 | `kerf splice ... --check` | same | `kerf.splice.rep.v1`; exit 1 if changes are pending | as V12 or V13 | observes | designed R4:28-29, R4:68 | `[read]` |
| V16 | `kerf splice ... --in-place [--root]` | same | writes files; one report per file | also `E0104`, `E0105` | changes and observes | designed R4:137-150 | `[read]` |
| V17 | `kerf splice --grammar toml\|yaml\|json --merge OVERLAY` | overlay, base document | as the output mode | also `E0507` | as the output mode | designed R3:171-174 (how the base file is named is not specified, L1) | `[read]` |
| V18 | `kerf schema <fmt>` | nothing | one JSON Schema | `E0601` unknown format | observes | designed R3:141, R4:23 | `[read]` |
| V19 | `kerf schema -g FILE.kerf` | pattern file | one JSON Schema | `E0301`-`E0305` | observes | designed R3:141 | `[inferred]` |
| V20 | `kerf sh` fed with `kerf md` records (`T04`) | fence records | `SpannedJsonl<ShNode>` | not given | observes | mentioned: R1:172, #10; no CLI form in R4:17 | `[read]` |
| V21 | `kerf diff --old A --new B` without `--classify` | two files | not given | not given | observes | mentioned: the syntax R4:20 allows it | `[read]` |
| V22 | `--help`, `--version` | nothing | text | none | observes | mentioned: #17, #18 | `[read]` |

Flags that cut across: `--locs` turns V1 to V6, V9 and V10 into `collet.loc.v1` (R4:16-21); `--allow-alias-rebind` lifts R16 (R3:161); `--error-format=json` appears only in R4:30. `[read]`

### C2. Expected by a sibling project, in no Kerf document

| id | Verb | Who expects it, where | What Kerf's documents say | Mark |
|---|---|---|---|---|
| V23 | A filter: text on standard input, edited text on standard output, no write to disk | Strop: "exact byte-span piping ... through stateless ... tools (`kerf`, `jq`, `sd`)", `docs/rfcs/2026-12-31-first-principles-model-axioms-and-basis.md:58`; `docs/basis/tools.toml:433-443`, where it is marked `shipped` | Half of it. Plain `splice` prints the new bytes, but it opens the file that each edit names; text that arrives on standard input has the label `"<stdin>"`, which no edit can name (R4:22, R4:25, R4:49) | `[read]` |
| V24 | Syntax-tree refactors across files in general | Haft, ledger row B3 | Five formats: `toml`, `json`, `yaml`, `sh`, `md` (R3:154) | `[read]` |

### C3. Where the documents disagree, or leave a hole

There is no code, so both sides are documents. None of these rows has an issue.

| id | One side | The other side | Mark |
|---|---|---|---|
| X1 | `--merge` takes an overlay and no base argument (R4:22) | The algorithm needs the parsed base (R3:172), and `README.md:50` calls every edit "digest-pinned"; no digest is described for a merge | `[read]` |
| X2 | Merge puts each new key "at the canonical insertion offset of the nearest existing ancestor container", so two new keys in one table share an offset (R3:174) | The kernel refuses two insertions at one offset, and an insertion that touches a replaced or deleted span (R2:54, R1:110, `SPL/crates/splicery-splice/src/splice.rs:232-243`) | `[read]` |
| X3 | `DeleteNode` removes exactly the node's span; `InsertChild` tolerates only blanks around the new node (R3:157, R3:165) | JSON and flow YAML need a comma between members, and every other token must stay identical (R3:169). Deleting one of two JSON members leaves a stray comma | `[inferred]` |
| X4 | `T04` and #10 pipe `kerf md` into `kerf sh` (R1:172) | `kerf sh` takes files or `-c` only (R4:17) | `[read]` |
| X5 | The anchor rule refuses on any anchor (R3:162) | Its stated reason is about aliases that use the anchor (R3:163) | `[read]` |
| X6 | Merge inserts nodes of kind `"<G>.item"` (R3:174) | Inserted kinds are `yaml.entry` and `json.member` (R3:156) | `[read]` |
| X7 | Edits name a node kind for five formats (R3:155-156) | Only TOML has a closed list of kinds (R3:44); the `sh` and `md` records have no kind field (R4:42-43) | `[read]` |
| X8 | `..` is refused when the path escapes the root (R4:141) | The Alloy model refuses every `..` (ALS:333) | `[read]` |
| X9 | "zero multi-process lock protocols" (`AGENTS.md:82`, VB:19) | An advisory `flock` with its own refusal (R4:146) | `[read]` |
| X10 | `README.md:66` classifies `/dev/fd/N` against a path and gives no `--lang` | An unknown extension counts as a semantic change (R3:67) | `[read]` |
| X11 | Directory classification is a mode (R3:55) | The record needs both paths and both digests (R4:44); added, deleted and renamed files are not described | `[read]` |
| X12 | A batch may name several files (R4:49) | Plain `splice` prints "candidate bytes" with no separator or path (R4:22) | `[read]` |
| X13 | `sh --locs` turns records into places (R4:17) | `README.md:68` and R4:74 show only commands whose name is computed | `[read]` |
| X14 | "100% of emitted records validate" against a derived schema (R1:133) | `schema` has no entry for scan records, and no route for `-e` or `--rules` (R4:23, R3:141) | `[read]` |
| X15 | `DiffRecordV1` and `kerf.diag.v1` are named (R4:20, R4:30) | Their fields are given nowhere | `[read]` |
| X16 | The place of an insertion is `anchor_span` (R1:117) | It is `span` (R3:156, R4:55) | `[read]` |
| X17 | Directory walks do not follow linked directories; splice targets refuse links (R4:25, R4:142) | Whether a reader follows a linked file is not stated | `[read]` |
| X18 | The GitHub description says "lens CLI" | R1:9-17 says that it is not a lens | `[read]` |
| X19 | Every file must pass before any file is written (R4:143) | Files are then written one at a time, and a failure at file `k` leaves the earlier ones written (R4:149). What the user does next is not stated. The same batch then refuses whole with R12 | `[inferred]` |
| X20 | Only "an uncooperative external process ignoring `flock`" can slip between the last check and the rename, in a "microsecond" gap (R4:148, R1:52) | The lock is taken on the opened file, not on the name, and no step looks at the name again after the lock is held (R4:146). A second Kerf that opened the file before the first one's rename gets the lock afterwards, finds the old contents it expected in the replaced file, and renames over the first result. For a program that saves by rename the gap runs from that opening, not from the last digest check | `[inferred]` |
| X21 | `yq` "clobbers inline `# comments`" (`README.md:13`, R1:40) | `yq`'s own README: "Keeps yaml formatting and comments when updating (though there are issues with whitespace)" (github.com/mikefarah/yq, read 2027-01-01) | `[read]` |

For comparison with X20, Strop's file guard states the missing step: "Every participant checks the pathname after flock. A waiter on this unlinked inode therefore refuses" (Strop `crates/strop-host/src/fs/guard/cleanup.rs:187-188`). `[read]`

## D. Composition

None was tried; there is nothing to run.

| id | Producer | Consumer | Format, where | What the consumer's documents say | Mark |
|---|---|---|---|---|---|
| P1 | V3, V5 (also V2, V4, V9) | `jq`, then `splice` | `path`, `sha256`, `span`, kind (R4:157-177) | Same project | `[read]` |
| P2 | V1, V2, V6, V10 with `--locs` | Collet `seam --locate` | `collet.loc.v1` (R1:169-187, `README.md:69`) | Collet has a reader (`crates/collet-diff/src/lib.rs:86`) and the seven fields match (`crates/collet-schema/src/loc.rs:32-44`) | `[read]` |
| P3 | V3 | Collet `stride pick --jsonl` | JSONL (R4:174-177) | Dotted field names are read (`crates/collet-index/src/pick_record.rs:102`) | `[read]` |
| P4 | V1, V3, V4, V9 | `duckdb` | JSONL (`README.md:63`, R1:171-188) | Not looked at | `[read]` |
| P5 | V1 | `kerf sh` (V20) | fence records (R1:172) | No input form (X4) | `[read]` |
| P6 | V7, V8 | `tally witness --trivia-diff` | `kerf.diff.classify.v1` (R4:166) | Ledger row C3. `witness` has five other subcommands (Tally `docs/rfcs/2026-12-31-model-and-completeness-basis.md:237`); a reformatted slice is stale there (`:119`) | `[read]` |
| P7 | V9 | `tally ingest --citations` | `kerf.scan.v1` (R4:163, `README.md:54`) | Ledger rows C1, C2 and C4. `ingest` takes raw bytes with `--uri`, 1 MiB unless set otherwise (Tally `docs/rfcs/2026-12-31-lock-free-index-gates-and-packets.md:37`) | `[read]` |
| P8 | any verb, as a gate command | `tally gate` | exit code (R1:82, R1:145) | Ledger row C5. Any non-zero exit is one value, so a finding (1) and a refusal (2) look alike | `[read]` |
| P9 | V14 | Collet `seam` | unified diff (R1:190) | Not looked at | `[read]` |
| P10 | V18, V19 | any JSON Schema validator | draft-2020-12 (R1:133) | Not looked at | `[read]` |
| P11 | `git show` | V7 | `/dev/fd/N` (`README.md:66`, R1:146) | Not applicable | `[read]` |
| P12 | Haft | `kerf.splice_ast` | `SpliceSpec` in, `UnifiedPatch` out | Ledger rows B1 to B5. Neither name exists in Kerf; V14 is the nearest. Haft's three-stage path has no reading that would supply digests and spans | `[read]` |
| P13 | Strop | V23 | a byte range in, a changed range out | Ledger section 6, last part | `[read]` |

## E. Refusing states

27 codes (R4:83-111) in 19 rows. R4 gives triggers and no exits. `AGENTS.md:95` requires an "actionable help line" for each; none is written. "Implied" means that the trigger names what to change. Two codes have a stated way out: R11 and R16.

| id | Code | How it is reached | Way out the design gives | Mark |
|---|---|---|---|---|
| R1 | `E0101` IO error | missing file, permission | none stated | `[read]` |
| R2 | `E0102` too large | input over 16 MiB | none stated | `[read]` |
| R3 | `E0103` bad UTF-8 | non-UTF-8 text; also blocks raw splice | none stated | `[read]` |
| R4 | `E0104` path escape or symlink | `..` out of root, absolute path outside, any symlink in the path or at the leaf | implied for escapes (`--root DIR`); **none for symlinks** | `[read]` |
| R5 | `E0105` not a regular file | FIFO, device, directory as the `--in-place` target | none stated | `[read]` |
| R6 | `E0106` cut inside `\r\n` | offset between the two bytes | none stated | `[read]` |
| R7 | `E0201`-`E0205` source syntax | malformed Markdown frontmatter, shell, TOML, YAML/JSON, diff; nesting over 64 for shell and YAML/JSON | none stated; raw splice still works on such a file | `[inferred]` |
| R8 | `E0301`-`E0305` pattern errors | nullable loop, rule cycle, overlapping choice, depth, size or syntax | implied: change the pattern | `[read]` |
| R9 | `E0306` integer overflow | a matched number exceeds 64 bits | none stated; "never coerced to string" R3:101 | `[read]` |
| R10 | `E0401` unknown selector | `--in` typo | implied: the code lists the 7 selectors | `[read]` |
| R11 | `E0402` classify on a patch | only hunks were given | stated: pass `--old/--new` or `--old-dir/--new-dir` R3:54 | `[read]` |
| R12 | `E0501` stale digest | the file changed since projection; the lock is held; drift before rename | none stated. Re-project, or wait; one code covers both cases | `[inferred]` |
| R13 | `E0502` batch refused | out of bounds, an edit inside a character, overlap, over 4096 edits, replacement text or result over 16 MiB | none stated | `[read]` |
| R14 | `E0503` candidate does not parse | the edit broke the syntax | none stated | `[read]` |
| R15 | `E0504` context changed | wrong node or kind, injection, escaped heredoc | none stated; dropping `--grammar` avoids the check | `[inferred]` |
| R16 | `E0505` anchor | target, ancestor or container carries an anchor, or the new text adds one | stated: `--allow-alias-rebind` R3:161. The flag covers the whole invocation | `[read]` |
| R17 | `E0506` bad request | bad JSONL, two digests for one path, raw edit under `--grammar` | implied | `[read]` |
| R18 | `E0507` merge error | no grammar given, scalar against container | implied for the first; none for the second | `[read]` |
| R19 | `E0601` bad arguments | flag conflict, unknown schema | implied | `[read]` |
| R20 | No code: a batch over several files stopped part-way | file `k` fails after files `1..k-1` were written (R4:149) | none stated (X19) | `[read]` |

## F. Converging verbs

| id | Claim | Where claimed | Mark |
|---|---|---|---|
| C1 | Any order of the same edits gives the same bytes | K3.2, R1:111 | `[read]` |
| C2 | `no_change` performs zero writes | R1:112, R4:143 | `[read]` |
| C3 | Preview and `--in-place` run "the exact same" pipeline | M2, R1:91 | `[read]` |
| C4 | Directory arguments are walked in lexicographic order | R4:25 | `[read]` |
| C5 | `kerf schema` is deterministic | R1:133, R3:139 | `[read]` |
| C6 | `classify` is a function of the two token streams | R3:66 | `[read]` |
| C7 | Merge is called "deterministic" | R3:171 | `[read]` |

What a second run of the same batch does is not stated. By the rules, a batch that changed the file refuses with R12 the second time, because the digest is old; a repeated `--merge` has no such rule (X1). `[inferred]`

## G. Evidence for each menu entry

There is no history of failures, because there is no code. "Scenario" is a move that a named actor can make under the text as written.

#### Safety
Ingredient present: yes (N1, N2, N21, N37, N38; A1 to A5, A9, A13, A14)
Scenarios:
  - a second Kerf process replaces the first one's result (A13, X20) `[inferred]`
  - a program saves the file by rename while Kerf is between opening and renaming (A14, X20) `[inferred]`
  - a merge works from a base that no digest pins (X1) `[read]`
  - a raw edit built from a scan record whose text is in several pieces removes the `> ` marks between them, because the request has one range and no field for pieces (R3:21, R4:49) `[inferred]`
Evidence that exists: none for Kerf. Argued in R1:52 and R4:137-150

#### Controllability
Ingredient present: yes (R1 to R20)
Scenarios: a target reached through a symbolic link can never be edited in place (R4); a retry after a batch stopped part-way refuses whole (R20, X19); R12 does not tell a changed file from a held lock
Evidence that exists: none

#### Faithfulness
Ingredient present: yes (N22, N36, N37)
Scenarios: an unclosed front-matter block is reported only under one flag (R3:29); owner, hard links and extended attributes of a replaced file are not mentioned (H12); what the report says after a part-way stop is not given (X19)
Evidence that exists: none

#### Closure
Ingredient present: yes (P1 to P13)
Scenarios: P5, P6, P7 and P13 have no consumer or no input form; a match in several pieces has several ranges (N5), and a record with one range cannot carry it; one exit code for two cases at a gate (P8)
Evidence that exists: none

#### Idempotence and determinism
Ingredient present: yes (C1 to C7)
Scenarios: two insertions at one offset (X2); a repeated batch exits 2, not 0 (F)
Evidence that exists:
  - none for Kerf
  - for another project's code, Splicery's in-memory splice: proved for the kernel functions of `splicery-splice` (`prepare`, `render` and those they call) under the assumptions of `SPL/proofs/README.md`, "Trust base". 25 named theorems (`SPL/proofs/Audit.lean:20-46`), among them that two accepted orders of one edit list give the same canonical list. The build was not run here `[read]`
  - what those theorems do not cover: computing the digest ("The kernel compares them; it does not compute them"), any read or write on disk, an offset inside `\r\n`, UTF-8 of the result, and any order of two insertions at one offset other than refusal `[read]`
  - the earlier Kerf model does not use them (J), and Kerf's plan splits the code into four modules, which needs a new translation (S26) `[read]`

#### Coverage
Ingredient present: yes (N6, N8), stated as 24 workflows and not as a class of objects (R1:150-192)
Scenarios: two new keys in one table (X2); a comma in JSON (X3); replacing a scalar by an array, because the expected kind is the same before and after (R3:155, R3:165)
Evidence that exists: none

#### Minimality
Ingredient present: yes, overlapping pairs exist: `yaml --json` and `yaml`; `toml --select comments` and `scan --in toml:comments`; `splice --merge` and project, `jq`, `splice`; `--check` and `--diff`; `--locs` and `jq` over full records
Evidence that exists: `scripts/check_basis.py:149-163` removes whole commands from a table written by hand (J)

## H. Recurring concerns that fit no entry

H1 to H10 are about parsing; the rest are not.

| id | Concern | Where | Mark |
|---|---|---|---|
| H1 | Agreement with five real parsers (`toml`, `serde_json`, `pulldown-cmark`, `bash -n` and `shfmt`, `saphyr`) is an assumption, H5, to be tested | R1:56, R2:176-182 | `[read]` |
| H2 | K4 holds only "relative to `kerf`'s" own parser | R1:56 | `[read]` |
| H3 | `bash -n` accepts or rejects; it reports no word boundaries, so only `shfmt` can back `argv_spans` | R2:181 | `[inferred]` |
| H4 | Single-pass and linear time for all five codecs, "total" | R1:104, R3:41, R3:47 | `[read]` |
| H5 | Nesting over 64 has a code for shell and YAML/JSON only; not for TOML arrays or Markdown quotes | R4:91-94, ARCH:35 | `[read]` |
| H6 | Significant newlines are specified for Python, YAML, Go, JS/TS and shell only; the list of 13 languages also has rust, c, cpp, toml, json, md, lean, with no rule. TOML ends a pair at a newline, and a C `#define` ends at one, so joining lines there could be called trivia | R3:57-64 | `[inferred]` |
| H7 | Comments are always trivia. Comments that tools obey (`//go:build`, `# type: ignore`) are not discussed | R3:58 | `[read]` |
| H8 | ASI rule for JS lists specific contexts, not the whole rule | R3:62 | `[read]` |
| H9 | `E0303` needs choices with different first bytes, a limit on what `.kerf` can express | R3:82, R3:110 | `[read]` |
| H10 | YAML allows one anchor name to be declared twice; the guard text and the model (ALS:108-110, "unique per symbol") do not treat it. The YAML rule is from general knowledge | R3:161-164 | `[inferred]`, not confirmed (K) |
| H11 | The temp file left after a crash: no name cleanup is described; the crash statement covers only the target | R4:145, R1:52 | `[read]` |
| H12 | Rename gives the file a new inode; hard links and owner are not mentioned | R4:145-147 | `[read]` |
| H13 | The kernel sorts by insertion over up to 4096 edits; "linear" is claimed for projection, not for splice | `SPL/crates/splicery-splice/src/splice.rs:220-230` | `[read]` |
| H14 | Classification is called `O(1)` token memory, but the port returns the whole file as `Vec<u8>` | R3:56, R4:122 | `[read]` |
| H15 | Two copies of one proved kernel (Splicery stays read-only, #5); no rule for keeping them in step | R1:78, #5 | `[read]` |
| H16 | The crash, lock and two-writer behaviour is given to a fake file system; TLA+ is excluded because there are "zero cross-process lock protocols" | VB:19, R2:192 | `[read]` |
| H17 | Release, SBOM and offline installer checks exist only as an issue | #18 | `[read]` |

## I. Strong statements in the project's own documents

"What backs it" says what exists today. Nothing is backed by a test or proof of Kerf code.

| id | Statement | Where | What backs it | Mark |
|---|---|---|---|---|
| S1 | "approved by the owner" (RFCs and basis); "**Status:** Accepted" on all four RFCs | `README.md:2`; line 3 of each RFC | nothing in the repo records the sign-off that `AGENTS.md:12` requires | `[read]` |
| S2 | "Harvests `splicery-splice`'s **25 Aeneas-proved Lean 4 theorems**: verifies `sha256(disk) == capture` ... performs zero disk writes ... commits via ... `AtomicFileTx`" | `README.md:31` | the theorems exist in Splicery; they cover none of hashing, disk writes or commit (see the next table) | `[read]` |
| S3 | "**Completely proves `K3`** (SHA-256 capture identity, ...)" | R1:78 | partly: Splicery says the kernel "compares them; it does not compute them" (`SPL/proofs/README.md:67-68`). Also outside the theorems: `E0106` and the disk part | `[read]` |
| S4 | "calibrated to `failures = 0` via `Tauten.Calibrate`" | R1:92, R2:45 | nothing in Kerf; no `proofs/`. Splicery calibrates with 23 mutants in `proofs/mutants.py` | `[read]` |
| S5 | "guaranteed O(\|G\|*\|B\|)" | `README.md:30`, R1:104 | nothing yet | `[read]` |
| S6 | "guaranteeing `--in md:prose` **never** matches examples inside code blocks" | R3:33 | nothing yet | `[read]` |
| S7 | "rejects 100% of sibling-key injections ... heredoc-escape injections" | R2:174 | nothing; the fuzz target does not exist | `[read]` |
| S8 | "100% accept/reject ... parity" | R2:178 | nothing; a planned suite | `[read]` |
| S9 | "`kani_...` **proves**" (4 harnesses) | R2:160-163 | nothing; three are bounded to N at most 16 | `[read]` |
| S10 | "closing the intermediate parent-symlink escape hole completely" | R4:142 | the Alloy model (a claim, J) | `[read]` |
| S11 | "All 6 Host Caveats!" | R4:115 | prose; hard links, owner and leftover temp files are not among the six | `[read]` |
| S12 | "proving hole-plugged context isomorphism blocks injected sibling keys ..." | R2:186 | a bounded model that assumes the mechanism (J) | `[read]` |
| S13 | "0 / 24" for existing tools, "24 / 24" for Kerf | R1:157, CB:14-24 | flags typed by hand in `tools.toml` (J) | `[read]` |
| S14 | "**proving** `kerf` wins strictly on physical conservation and LangSec soundness" | R1:157 | the same flags | `[read]` |
| S15 | "All 7 Real Competing CLI Tools Modeled Honestly" | CB:8 | nothing; no run, version or output of any of the seven is recorded | `[read]` |
| S16 | "Codomain Fallacy **proof**" | R1:60-70 | an argument in prose | `[read]` |
| S17 | `tally` and the Collet tools carry `status = "shipped"` | `docs/basis/tools.toml` | true for Collet; Tally has no code | `[read]` |
| S18 | "preserving Collet's proved `\|Tier 1\| = 4` interactive TTY theorem" | R1:32 | not checked here | `[inferred]`, not confirmed (K) |
| S19 | "100% Stateless on Disk" | R1:202 | prose | `[read]` |

Where Kerf relies on Splicery, both sides:

| id | Kerf says | Splicery provides | Mark |
|---|---|---|---|
| S20 | 25 theorems with the names in R2:47-71 | yes: all 25 are the required claims in `SPL/proofs/Audit.lean:20-46`. They rest on other lemmas (105 audited declarations, `SPL/proofs/README.md:45-47`), which the port needs too | `[read]` |
| S21 | `409` and `110` SLOC, no dependencies, `no_std` | yes as line counts including comments (`splice.rs` 409, `convenience.rs` 110); `no_std` and no dependencies hold | `[read]` |
| S22 | `prepared_ready`: "render never fails with OutOfBounds or Overlap" R2:65 | that theorem gives `RenderReady` (`Render.lean:419-422`); the refusal statement is in `render_spec` and `prepare_render` (`:404`, `:444`, outcome `:258-265`). True together | `[read]` |
| S23 | `render_empty`: an empty batch renders `B` unchanged R2:70 | yes, only for inputs up to 16 MiB (`Render.lean:507-509`); Kerf omits the condition, its input cap is the same size | `[read]` |
| S24 | Order independence of edits **and bytes** R2:61 | the theorem gives the same canonical edit list for two accepted orders; the bytes follow from `render_spec` (`Render.lean:561-570`) | `[read]` |
| S25 | Touching spans are allowed only if both are nonempty R2:54 | yes (`Order.lean:31-32`, `splice.rs:232-243`): "coincident insertions and an insertion at either end of a replacement refuse" | `[read]` |
| S26 | "HARVEST AS-IS" R1:78 | the theorems are about one extracted module, `Extracted/SplicerySplice.lean`; Kerf plans four modules and a new extraction (R2:29-39), so they must be re-checked | `[read]` |
| S27 | "Preview-only CLI" R1:82 | yes: "never writes to disk" (`SPL/README.md`, "Try it"); `--out` writes a new file outside the root (`SPL/docs/offline-preview.md:55`) | `[read]` |
| S28 | `.spl` "competed with `jq` using fragile `one text` anchors" R1:80 | `one text` exists; it refuses on zero or several matches (`SPL/README.md:33-36`). "Fragile" is a judgement | `[read]` |
| S29 | UTF-8 of the candidate | tested in Splicery's facade, not proved (`SPL/proofs/README.md:58-62`); Kerf does not harvest the facade and does not mention a re-check | `[read]` |

## J. Earlier verdicts, recorded as claims only

Not used in A to I.

- **Alloy model.** R2:184-189 and VB:14 report three assertions without counterexample and 16 of 16 altered copies caught. `README.md:84`, `AGENTS.md:79` and #12, #15, #16, #17 describe an earlier version of it.
  Note added later on 2027-01-01: this model is no longer in the repository. Every `ALS` line number in this file, and rows X8 and S10 where they cite the model, refer to it at `47b3dd4`. Its replacement is `models/relational/KerfInPlace.als` and `KerfEditSets.als`, which cover neither `..` nor symbolic links.
- **Restated premises.** An earlier audit found that assertion lines ALS:370-372, 421-422 and 441 repeat lines of the mechanism they test (205, 207, 209; 270-271; 342). A second review disputes the finding on line 441. Not resolved.
- **The model and the RFC.** The model keeps anchors of the surrounding tree identical (ALS:208); no assertion asks for it, and the RFC's list of what is compared (R3:169) does not name anchors. The model treats one edit at a time (ALS:119-130); the RFC checks batches. Splicery's theorems appear in its header comment only (ALS:8-11).
- **Basis table.** `scripts/check_basis.py` is reported to print 0/24, 10/24 and 24/24. The earlier survey ran it. Each tool row has five flags set by hand, and every Kerf row is marked free of faults though none exists. The table marks Tally as `shipped`; Tally has no code.
- **Task list.** `T01` to `T24` and the tool table were written together, by the author of the script that counts them.

## K. Not confirmed

- Whether the owner accepted the RFCs and the basis (S1).
- S18, and H10 on YAML allowing one anchor name twice.
- X20 is a reading of the order of steps in the text. No program exists to replay it on.
- Every row marked `[inferred]`.
- Unit of a column in Collet's location record; Kerf says "UTF-8 scalar values" (R3:14).

## Corrections made when sampling, 2027-01-01

Sampled against the documents: N2, N4, N5, N37, A3, A7, V12, V14, V16, V17, V18, X1, X2, X3, X9, P2, P6, P7, P12, R13, S1, S3, S20, S23, S25, S27 and H14.

1. R13 left out two causes: an edit that cuts a character, and replacement text over the size limit (R4:105).
2. A13, A14 and X20 are new. The survey repeated the RFC's statement that only a writer which ignores the lock can slip in.
3. X21 is new. The survey had recorded the claim about `yq` as having no evidence; `yq`'s own README contradicts it.
4. S1 now names the "Accepted" line of each RFC as well as the README.
5. P6: Tally's `witness` has five subcommands, not four (`status` was missing).
6. C2 is new: V23 and V24 come from the siblings' documents.
7. G no longer lists choices. The survey's questions are in C3 as disagreements.
