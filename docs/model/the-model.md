# The Model ($\mathcal{M}_{\text{kerf}}$)

> **`kerf` is a pure, linear-time, span-indexed parsing and byte-splicing lens CLI that maps concrete-syntax files (Markdown, Bash, TOML, YAML, Unified Diffs, and declarative $O(n)$ micro-grammars) to schema-locked streaming JSONL carrying exact root-file `collet.loc.v1` and `[lo, hi)` byte spans — and applies digest-verified, comment-preserving, `PutGet`-checked parallel byte splices back to disk with zero query DSL and zero `net`/`process`/`clock` authority.**

## Bidirectional Constant-Complement Lens

$$\Sigma^* \text{ (Concrete Syntax } G\text{)} \;\underset{\text{kerf splice (put)}}{\overset{\text{kerf }\langle G\rangle\text{ (get)}}{\rightleftarrows}}\; \text{Stream}\big\langle\text{Spanned}\langle\text{Rec}\langle S(G)\rangle\rangle\big\rangle$$

`kerf` occupies the pure machine-plane ($\mathcal{M}$) codec slot alongside `jq`, `duckdb`, Collet (`seam`, `stride`, `gauge`, `reel`), `strop`, and `tally`—without opening `/dev/tty` or breaking Collet $\mathcal{B}_2$'s `|Tier 1| = 4` interactive TTY theorem.

## Four Physical Substrates

1. **$\mathcal{B}$ — Concrete-Syntax Byte Buffers ($\Sigma^*$):** Bounded ($\le 16\text{ MiB}$) files carrying comments, blank lines, numeric formatting, key order, and CRLF/LF trivia that AST pretty-printers destroy.
2. **$\mathcal{S}$ — Schema-Locked Machine Stream Plane ($\mathcal{M}$):** Streaming newline-delimited UTF-8 JSONL (`Stream<Rec<S(G)>>`) and 7-field `collet.loc.v1` pipes.
3. **$\mathcal{D}$ — Co-Inhabited Persistent Worktree (`Files`):** Live POSIX/WSL2 directory tree subject to concurrent human/agent edits, symlink traversal hazards, and OS power-loss write cuts.
4. **$\mathcal{A}$ — Stochastic / Untrusted Caller Boundary:** External agents, CI hooks, and untrusted inputs supplying pathological ReDoS payloads, stale byte offsets, or multi-line syntax-injection replacements.

## Named Adversaries (`A1–A7`) & Host Assumptions (`H1–H4`)

- **A1 (Codomain Fallacy & Pretty-Print Clobbering):** `"Bytes + Output Schema → Values"` guessing; `parse → mutate → serialize` wiping comments and untouched formatting.
- **A2 (Algorithmic Complexity / ReDoS & YAML Alias Bombs):** Backtracking regex hangs, nullable loops, and `&a [*a, *a]` expansion blowups.
- **A3 (Sub-Slice Coordinate Drift):** Stripping Markdown fences/prose before inner scanning and emitting slice-local `(1, 1, [0, k))` offsets instead of root-file coordinates.
- **A4 (Stale-Capture TOCTOU & Sequential Offset Shift):** Applying multi-edit batches sequentially (corrupting later offsets) or overwriting concurrent file edits.
- **A5 (Syntax & Sibling-Splice Injection):** Replacing a scalar span with `"8080\nallow_root = true"` to inject a new sibling AST key while keeping the document syntactically valid.
- **A6 (Hunk-Local Lexer Blindness & Dynamic Shell Evasion):** Misclassifying `-U1` diff hunks inside multi-line comments/strings opened outside the hunk; missing commands inside `$(...)`, heredocs, or `eval "$cmd"`.
- **A7 (Partial-Write Truncation & Symlink Escape):** `O_TRUNC` data loss on crash or `--in-place` writes following symlinks out of the worktree.

**Host Assumptions:** `H1` (POSIX atomic same-directory `temp + fsync + renameat + fsync(dir)`), `H2` (SHA-256 collision resistance over $\le 16\text{ MiB}$ buffers), `H3` (validated UTF-8 text captures align non-continuation bytes with scalar boundaries), `H4` (vetted downstream JSONL/`collet.loc.v1` consumers `jq`, `duckdb`, Collet, `strop`, `tally`).

## The Six Minimal Orthogonal Axioms (`K1–K6`)

- **K1 (Span-Composition Functoriality):** Sub-slice lenses (`--in md:prose`, `--in md:fences[sh]`) emit `[lo, hi)` byte intervals and 1-based `(line, col)` in **root buffer coordinates** (`B[lo..hi] == slice[lo - p_lo .. hi - p_lo]`, `compose_loc(loc_B(p_lo), rel) == loc_B(lo)`).
- **K2 (Static Linear-Time Totality, $O(|G|\cdot|B|)$):** Every built-in codec and admitted `.kerf` grammar compiles to a deterministic non-backtracking automaton + bounded delimiter stack ($\le 64$); nullable loops, rule cycles, and ambiguous branches are refused statically before reading byte 0.
- **K3 (Constant-Complement Byte Conservation):** Direct reuse of `splicery-splice`'s 25 Aeneas-proved Lean 4 theorems: SHA-256 capture match, UTF-8 boundary check, pairwise disjointness, order independence, original-image `Copy`, verbatim complement gap copying, and **zero disk writes** on `no_change`.
- **K4 (`PutGet` & Sibling-Conservation Closure):** Under `kerf splice --grammar G`, candidate $B'$ is re-parsed before commit and accepted iff zero syntax diagnostics occur, edited targets parse as their expected construct, and untouched siblings map bijectively to `shift_Δ(s_j)` with identical kind and value digest.
- **K5 (Honest Construct Soundness, Fail-Closed):** `kerf sh` descends into `$(...)`, backticks, `<(...)`, subshells, and unquoted heredocs, flagging non-literal heads with `dynamic_head: true`; `kerf diff --classify` lexes **entire before and after blobs** (refusing hunk-only streams with `E0402`), setting `semantic_change == false` iff `code + string + unknown == 0`.
- **K6 (Native Collet $\mathcal{B}_2$ JSONL + `collet.loc.v1` + Derived `schema`):** Streaming JSONL (zero array wrappers), 7-field `collet.loc.v1` (`--locs`), and closed `draft-2020-12` JSON Schema derived deterministically from grammar $G$ via `kerf schema`.
