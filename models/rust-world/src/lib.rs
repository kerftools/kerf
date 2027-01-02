#![forbid(unsafe_code)]

//! Executable hostile-filesystem world for `kerf`'s `splice --in-place` protocol.
//!
//! This crate implements a deterministic, fast, pure-Rust state-space model of the
//! in-place write protocol described in `docs/checks/in-place-protocol-facts.md`,
//! `docs/world-charter.md`, and RFC 4 §4.2, together with:
//!
//! - Real wire/protocol types and port traits (`wire`),
//! - Pure edit-set, merge-coalescing, filter (`O3`), and `SpanRuns` checks (`edit_sets`),
//! - A hostile POSIX-faithful in-memory filesystem (`memfs`) with movable parent
//!   directories, `(dev, ino)` file identity, symlinks, separate `flock`/`fcntl` locks,
//!   crash-vs-`SIGKILL` durability, I/O fault injection, and two-clone leftovers,
//! - The step-by-step `kerf` protocol state machine (`protocol`) parameterized by
//!   `ProtocolConfig` (`BaselineBuggy`, `Repaired`, and targeted mutants),
//! - Multi-actor world simulation and all 13 fact-sheet statement checkers (`world`),
//! - Bounded exhaustive BFS interleaving explorer (`explorer`), and
//! - A safe Linux syscall replay driver (`real_os`) for real OS sandbox verification.

pub mod edit_sets;
pub mod explorer;
pub mod memfs;
pub mod protocol;
pub mod real_os;
pub mod wire;
pub mod world;
