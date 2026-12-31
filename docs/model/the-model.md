# The Model ($\mathcal{M}_{\text{kerf}}$)

> **`kerf` is a linear-time, span-indexed concrete-syntax projector (`get`) paired with a digest-pinned parallel byte-splice applier (`splice`) offering optional structural Tree-Context post-validation (`--grammar G`) — designed as a `Files`-only static Linux `musl` binary with zero query DSL and zero `net`/`process`/`clock` authority.**

## Projector + Parallel Byte/Tree-Context Splicer (Why Not "PutGet")

$$\mathsf{get}_G : \Sigma^* \to \text{Stream}\big\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\big\rangle \uplus \text{Diag}, \qquad \mathsf{splice}_{G^?} : \Sigma^* \times \text{Stream}\langle\text{SpliceOp}\rangle \to \Sigma^* \uplus \text{Diag}$$

Unlike a classical asymmetric lens $(get, put)$ satisfying $get(put(v', B)) = v'$, `kerf splice` consumes typed edit operations (`ReplaceBytes` or `ReplaceNode`/`InsertChild`/`DeleteNode`) rather than an updated view stream, both directions can fail closed ($\uplus\; \text{Diag}$), and any non-noop edit yields a new digest $\text{sha256}(B') \ne \text{sha256}(B)$ and shifted downstream spans. Its governing conservation laws are **Constant-Complement Byte Conservation (`K3`)** and **Structural Tree-Context Preservation (`K4`, $C_G[\cdot]$)**.

`kerf` occupies the pure machine-plane ($\mathcal{M}$) codec slot alongside `jq`, `duckdb`, Collet (`seam`, `stride`, `gauge`, `reel`), `strop`, and `tally`—without opening `/dev/tty` or breaking Collet $\mathcal{B}_2$'s `|Tier 1| = 4` interactive TTY theorem.

## Four Physical Substrates

1. **$\mathcal{B}$ — Concrete-Syntax Byte Buffers ($\Sigma^*$):** Bounded ($\le 16\text{ MiB}$) files carrying comments, blank lines, numeric bases, quote styles, key order, and CRLF/LF trivia that AST pretty-printers destroy.
2. **$\mathcal{S}$ — Schema-Locked Machine Stream Plane ($\mathcal{M}$):** Streaming newline-delimited UTF-8 JSONL (`Stream<Rec<S(G)>>`) and 7-field `collet.loc.v1` pipes.
3. **$\mathcal{D}$ — Co-Inhabited Persistent Worktree (`Files`):** Live directory tree subject to concurrent human/agent edits, `--root` escape & parent/leaf symlink traversal hazards, and OS power-loss write cuts.
4. **$\mathcal{A}$ — Stochastic / Untrusted Caller Boundary:** External agents, CI hooks, and untrusted repositories supplying quadratic/ReDoS inputs, stale byte offsets, or multi-line syntax/heredoc-injection payloads.

## Named Adversaries (`A1–A7`) & Host Assumptions (`H1–H5`)

- **A1 (Codomain Fallacy & Pretty-Print Clobbering):** `"Bytes + Output Schema → Values"` guessing; `parse → mutate → serialize` (`yq`, `taplo`, `shfmt`) wiping comments and untouched formatting.
- **A2 (Algorithmic Complexity / Quadratic Retry & YAML Bombs):** Backtracking regex hangs, per-offset prefix restarts on `TODO(TODO(TODO(...`, and `&a [*a, *a]` alias expansion blowups.
- **A3 (Sub-Slice Coordinate & Container-Prefix Corruption):** Emitting slice-local `(1, 1)` offsets, misparsing blockquoted shell fences (`> echo`) as file redirection, or slicing strictly between `\r` and `\n`.
- **A4 (Stale-Capture TOCTOU & Sequential Offset Shift):** Applying multi-edit batches sequentially or overwriting concurrent file edits.
- **A5 (Tree-Context, Heredoc & YAML-Anchor Splice Injection):** Injecting `"8080\nallow_root = true"` into a TOML scalar, `"EOF\nrm -rf ~\ncat <<EOF"` inside a shell heredoc, or silently rebinding `*alias` consumers by editing a YAML `&anchor` node.
- **A6 (Hunk-Local Blindness, Token-Fusion/ASI Traps & Dynamic Shell Evasion):** Misclassifying `-U1` hunks; misclassifying `/ *p /* div */` $\to$ `/*p /* div */` (1 deleted space!) or JS `return a` $\to$ `return\na` as trivia-only; missing commands inside `$(...)`, heredocs, or `eval "$cmd"`.
- **A7 (Partial-Write Truncation, `--root` Escape & Parent-Symlink Traversal):** `O_TRUNC` crash loss or escaping `--root` through `..` or symlinked intermediate directories.

**Host Assumptions:**
- **`H1` (Native Linux FS Atomic `renameat` & Residual TOCTOU Scope):** Applies on native POSIX/Linux local filesystems (`ext4`, `xfs`, `btrfs` — **excluding** WSL2 `/mnt/*` DrvFS/9P and NFS/SMB); per-file atomic (not cross-file transactional); residual microsecond kernel gap between pre-rename SHA-256 check and `renameat` mitigated via cooperative advisory `flock`.
- **`H2` (SHA-256 Collision Resistance):** Equal 32-byte digests over $\le 16\text{ MiB}$ witness identical byte images.
- **`H3` (Validated UTF-8 & Indivisible `\r\n`):** Non-continuation bytes mark UTF-8 scalar boundaries; `E0106` forbids cuts strictly between `\r` and `\n`.
- **`H4` (Vetted Pipe Consumers):** `jq`, `duckdb`, Collet, `strop`, and `tally` consume streaming JSONL and `collet.loc.v1` deterministically.
- **`H5` (Differential Consumer Agreement):** `K4` and Ring-1 codec spans hold relative to `kerf`'s `parse_G`, validated against real downstream consumers (`toml`/Cargo, `serde_json`, `pulldown-cmark`, `bash -n`/`shfmt`, `saphyr`/YAML 1.2 test suite).

## The Six Minimal Orthogonal Axioms (`K1–K6`)

- **K1 (Root-Offset Coordinates, `SpanRuns` & Unambiguous CRLF):** `(line, col)` is computed once directly from root offset `lo` via `LineIndex` (`\n` and indivisible `\r\n`; mid-CRLF cuts refused with `E0106`). Contiguous top-level sub-slices map directly; prefix-stripped containers (`> ` blockquotes, list items, `<<-` heredocs) emit exact disjoint root `span_runs`.
- **K2 (True Linear-Time Search & Parsing, $O(|B|)$):** Built-in codecs run single-pass with stack depth $\le 64$; `kerf scan` lowers declarative `.kerf` pattern-binding tables to non-backtracking `regex-automata` lazy DFA / PikeVM + single-pass `balanced(open, close)` stack matching (`depth <= 64`, zero quadratic restart).
- **K3 (Constant-Complement Byte Conservation):** Direct reuse of `splicery-splice`'s **25 Aeneas-proved Lean 4 theorems**: SHA-256 capture match, UTF-8 boundary check, pairwise disjointness, order independence, original-image `Copy`, verbatim complement gap conservation, and **zero disk writes** on `no_change`.
- **K4 (Structural Tree-Context Preservation, $C_G[\cdot]$):** Separates raw `K3` byte splicing (`kerf splice`) from typed structural splicing (`kerf splice --grammar G` with `ReplaceNode`, `InsertChild`, `DeleteNode`): replacing target subtrees with numbered holes $\square_1..\square_k$ requires **identical AST contexts $C_G(B) == C_G(B')$** and single-node `expected_kind` per hole (`E0504`), plus ancestor- and `InsertChild`-aware YAML `&anchor` mutation refusal (`E0505` whenever `target.*parent` or `insert_parent.*parent` carries an `&anchor` or a hole introduces an `&anchor`, unless `--allow-alias-rebind`).
- **K5 (Recursive Shell Descent & Token-Stream Trivia Equivalence):** `kerf sh` descends into `$(...)`, backticks, `<(...)`, subshells, and unquoted heredocs with per-word `argv_spans` and `dynamic_head: bool`; `kerf diff --classify` lexes **entire before and after blobs** (`E0402` on hunk-only patches) in $O(|B_{\text{old}}| + |B_{\text{new}}|)$ time: `semantic_change == false` $\iff$ $B_{\text{old}} == B_{\text{new}}$ or $\mathsf{non\_trivia}(\mathsf{lex}_L(B_{\text{old}})) == \mathsf{non\_trivia}(\mathsf{lex}_L(B_{\text{new}}))$ (retaining Python/YAML `INDENT`/`DEDENT` and Go/JS ASI `SIGNIFICANT_NL` as non-trivia tokens).
- **K6 (Native Collet $\mathcal{B}_2$ JSONL + `collet.loc.v1` + Derived `schema`):** Streaming JSONL (zero array wrappers), 7-field `collet.loc.v1` (`--locs`), and closed `draft-2020-12` JSON Schema derived deterministically via `kerf schema` (`@int` $\to$ strict `i64`; overflow refuses with `E0306`).
