# Kerf Living Model Documentation

This directory holds the concise, version-controlled living model documentation for **`kerf`** (mirrored 1:1 to the `kerftools/kerf` GitHub Wiki):

- [The Model](the-model.md) — Physical substrates ($\mathcal{B}, \mathcal{S}, \mathcal{D}, \mathcal{A}$), adversaries (`A1–A7`), host assumptions (`H1–H4`), proof of the Codomain Fallacy, and the Six Orthogonal Axioms (`K1–K6`).
- [Verification Boundaries](verification-boundaries.md) — One authoritative formal verifier per failure class (Tauten v2.11, 40 Lean 4 theorems + `< 2 min` `Tauten.Calibrate`, surgical `#[cfg(kani)]` + 7 `libFuzzer` targets, `MemFs::explore_cuts`, and `tests/basis.rs`).
- [Completeness Basis](completeness-basis.md) — The 24-task Executable Completeness Catalogue (`T01–T24`), stage-counting rules ($k \le 3$, Collet C1–C5), and 8-subcommand deletion irredundancy.
- [Architecture](architecture.md) — The strict 4-ring zero-ratchet Tauten v2.11 workspace (`~9,500` prod SLOC), `Files`-only capability boundary, and permanent exclusions.

Authoritative design contracts live in [`docs/rfcs/`](../rfcs/README.md).
