> [!IMPORTANT]
> **Project Status: Design & Specification Phase** — Clean-slate baseline RFCs (`RFC 1`–`RFC 4`) and non-circular completeness basis manifests (`docs/basis/`) are approved by the owner; **no Rust crates or binaries have shipped yet** (implementation is tracked sequentially across `1.0-M1`–`1.0-M5` in [GitHub Issues `#1`–`#18`](https://github.com/kerftools/kerf/issues)).

# Kerf Living Model Documentation

This directory holds the concise, version-controlled living model documentation for **`kerf`** (mirrored 1:1 to the `kerftools/kerf` GitHub Wiki via `scripts/sync_wiki.sh`):

- [The Model](the-model.md) — True projector (`get`) + parallel byte/tree-context splicer (`splice`) identity, substrates ($\mathcal{B}, \mathcal{S}, \mathcal{D}, \mathcal{A}$), adversaries (`A1–A7`), host assumptions (`H1–H5`), Codomain Fallacy proof, and Axioms `K1–K6`.
- [Verification Boundaries](verification-boundaries.md) — Right-sized verification matrix: Tauten v2.11, **25 harvested `splicery-splice` Lean 4 theorems (`K3`)** + `Tauten.Calibrate`, two bounded Alloy 6 models of the design (`models/relational/`), surgical `#[cfg(kani)]` + 7 `libFuzzer` targets, **5 differential consumer suites (`H5`)**, `MemFs::explore_cuts`, and the non-circular Basis Gate.
- [Completeness Basis](completeness-basis.md) — The non-circular 24-task workflow catalogue (`T01–T24`, 29 shared carriers, 7 real competing tools `taplo`/`yq`/`shfmt`/`ast-grep`/`difftastic`/`rg`/`sd`), re-sequenced `M1–M5` progression (`0/24 -> 10/24 -> 24/24`), and 8-subcommand deletion irredundancy ($\ge 1$ task broken).
- [Architecture](architecture.md) — The strict 4-ring zero-ratchet Tauten v2.11 workspace, flexible advisory SLOC scale bands, hardened `--root` + component-wise `O_NOFOLLOW` `AtomicFileTx`, and permanent exclusions.

Authoritative design contracts live in [`docs/rfcs/`](../rfcs/README.md).
