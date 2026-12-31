# Kerf RFC Registry

This directory holds the accepted design contracts for **`kerf`**.

## Governance (Iron Laws 1–3 — NO Accept-by-Default, Codomain Law, `Files`-Only)

- **No agent may mark an RFC `Accepted` unilaterally.** Every new RFC or contract amendment requires **explicit owner sign-off**.
- **The Codomain Law:** No RFC may introduce `"Unstructured Bytes + Output Schema → Values"` magic, LLM inference, heuristic guessing, backtracking regex/PEG grammars, an embedded query DSL, or an interactive TUI. Concrete total grammar $G$ always precedes and mechanically derives JSON Schema $S(G)$.
- **Permanent `Files`-Only Authority:** No RFC may grant `"net"`, `"process"`, `"clock"`, or `"unsafe"` authority to any crate in `kerf`.
- Every RFC that adds or alters a CLI subcommand, flag, persisted wire record, or Ring-0 calculus **must**:
  1. Name the specific task(s) in [`docs/basis/tasks.toml`](../basis/tasks.toml) (`T01–T24`) that it moves from `FAIL` $\to$ `PASS` at $k \le 3$ under Collet closures **C1–C5**.
  2. Pass the `tests/basis.rs` **deletion-irredundancy check** across all 8 CLI subcommands (`md`, `sh`, `toml`, `yaml`, `diff`, `scan`, `splice`, `schema`).
  3. Specify its authoritative non-overlapping formal verification boundary (Tauten v2.11, Lean 4 + `Tauten.Calibrate`, surgical `#[cfg(kani)]` + `libFuzzer`, or `MemFs` crash-cut conformance) alongside a **Degenerate-Tool Stress Test** and **Decommissioning & Coherence Map**.

---

## Accepted RFCs (Kerf 1.0 Clean-Slate Foundation)

| RFC | Status | Date | Scope | Axioms / Tasks Covered |
| :--- | :--- | :--- | :--- | :--- |
| [2026-12-31-model-and-completeness-basis.md](2026-12-31-model-and-completeness-basis.md) | **Accepted** | 2026-12-31 | **RFC 1 — Master Mathematical Model ($\mathcal{M}_{\text{kerf}}$) & `T01–T24` Completeness Basis:** 4 physical substrates ($\mathcal{B}, \mathcal{S}, \mathcal{D}, \mathcal{A}$), Adversaries (`A1–A7`), Host Assumptions (`H1–H4`), Proof of the Codomain Fallacy, Splicery Retrospective, Meta-Axioms (`M1–M3`), Orthogonal Axioms (`K1–K6`) + Degenerate-Tool Stress Tests, Ownership Ladder, and 24-Task Executable Completeness & Irredundancy Basis (`T01–T24`) | `M1–M3`, `K1–K6`, `T01–T24` |
| [2026-12-31-kernel-splice-and-verification.md](2026-12-31-kernel-splice-and-verification.md) | **Accepted** | 2026-12-31 | **RFC 2 — Ring 0 `kerf-kernel`, Harvested Splicery Proofs & Non-Overlapping Verification Matrix:** 4 pure `#![no_std]` calculi (`span`, `automaton`, `splice`, `classify`), Charon/Aeneas extraction (`split = "module"`), **40 Lean 4 headline claims** (25 harvested from `splicery-splice` + 15 new for `K1`/`K2`/`K4`/`K5`) with `< 2 min` `Tauten.Calibrate`, zero-ratchet `tauten.v2.toml` + `tests/tauten-planted/`, surgical Kani + 7 fuzz targets, and omission rationale for TLC/Alloy/Loom | `M3`, `K1–K5`, `T04`, `T07`, `T09`, `T12`, `T13`, `T15–T22` |
| [2026-12-31-builtin-codecs-and-micro-grammars.md](2026-12-31-builtin-codecs-and-micro-grammars.md) | **Accepted** | 2026-12-31 | **RFC 3 — Ring 1 Built-in $O(n)$ Codecs, `.kerf` Micro-Grammars, Schema Derivation & `PutGet` Validator:** Pure linear-time span-indexed codecs (`md`, `sh`, `toml`, alias-safe `yaml` + strict `--json`, `diff` + full-blob language lexers), `.kerf` micro-grammar EBNF & static totality compiler, `--in` sub-slice composition, `draft-2020-12` `kerf schema` derivation, `PutGet` sibling-conservation validator, and deterministic `splice --merge` lowering | `K1`, `K2`, `K4`, `K5`, `K6`, `T01–T24` |
| [2026-12-31-cli-collet-interop-and-splice-port.md](2026-12-31-cli-collet-interop-and-splice-port.md) | **Accepted** | 2026-12-31 | **RFC 4 — Ring 2/3 CLI, Collet $\mathcal{B}_2$ Interop, Diagnostic Catalogue & `Files`-Only Atomic Splice Port:** 8 subcommand CLI grammar, `#[tauten::persisted]` JSONL & 7-field `collet.loc.v1` wire contracts, `E01xx–E06xx` permanent diagnostics (`every_code`), narrow `FsRead`/`Fs` ports, `#[tauten::must_finish]` `AtomicFileTx` (`temp + fsync + O_NOFOLLOW verify + renameat + fsync(dir)`), `MemFs::explore_cuts` conformance, and $k \le 3$ `tally`/Collet/`jq`/`duckdb` pipelines | `M1`, `M2`, `K3`, `K4`, `K6`, `T01–T24` |
