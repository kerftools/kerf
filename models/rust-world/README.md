# Design Sketch: Executable Hostile-Filesystem World for `kerf splice --in-place`

> [!NOTE]
> **Status — Design-Stage Executable Sketch (`W1`):** `kerf` has no shipped in-place Rust implementation yet. `src/protocol.rs` and `src/real_os.rs` are two independent encodings of the protocol specified in `docs/checks/in-place-protocol-facts.md` and RFC 4 §4.2, and `ProtocolConfig::baseline_buggy()` is a configurable pre-repair baseline rather than shipped product code. Passing tests here verify the **protocol design**, not a shipped binary; once `kerf`'s Ring-2/Ring-3 `AtomicFileTx` crate lands, this world is intended to drive the real implementation directly through its `Fs` port.

Following the owner's decision of 3 January 2027, the long temporal model (`models/relational/KerfInPlace.als`) is frozen and `kerf`'s in-place file protocol (`docs/checks/in-place-protocol-facts.md`, `docs/world-charter.md`, RFC 4 §4.2) is checked here as a fast, deterministic, pure-Rust executable world (`#![forbid(unsafe_code)]`, `BTreeMap`/`BTreeSet` state representation).

## Quick Start

```sh
cd models/rust-world
cargo fmt --all -- --check
nice -n 10 cargo clippy --all-targets -- -D warnings
nice -n 10 cargo test --release
```

Measured runtime (`cargo test --release`, 41 active tests + 1 child-process probe): **~0.83 s total**
- `tests/findings_and_statements.rs` (20 tests, including exhausted 2-Kerf BFS & 2-file DFS): **0.11 s**
- `tests/memfs_linux_diff.rs` (6,000-sequence `MemFs` vs Linux differential test + `flock` OFD check): **0.45 s**
- `tests/os_replays.rs` (7 real Linux syscall replays in RAII `TempDir` sandboxes): **0.00 s**
- `tests/proptest_schedules.rs` (10,000 hostile schedules with `W4` reach floors + 400 negative-control schedules): **0.23 s**
- `tests/switches_and_mutants.rs` (10 tests: `W3`/`W7` exhausted crash+kill BFS, `W5`/`W6` 16-switch/fault matrix, `W8` disk-observed `froe` facts): **0.04 s**

## Crate Layout

| Module / Test | Responsibility |
| :--- | :--- |
| `src/wire.rs` | Wire types (`SpliceReqV1`, `SpliceReportV1`, `ScanRecordV1`, `FileId`, `PortError`, 3-way `ReplaceOutcome`) and legacy vs repaired port traits (`LegacyFs` vs `RepairedFs`, #34). |
| `src/edit_sets.rs` | Pure edit-set validation (`O2` independent permutation oracle, D4(a) vs D4(b), #35 merge-last-key coalescing), `O3` filter half (D7), and non-contiguous `SpanRuns` handoff (F-3, #32 item 3). |
| `src/memfs.rs` | Hostile POSIX-faithful in-memory filesystem: movable parent directories (#26), symlinks, `(dev, ino)` identity, per-process FD tables, open-file-description `flock` separate from `fcntl` locks (#24), 5 crash policies (`DropAllUnflushed`, `KeepAllUnflushed`, `KeepFilesDropDirs`, `KeepDirsDropUnflushedFiles`, and independent per-inode `PerInodeMask`), `SIGKILL`, I/O fault injection (#28), and CSPRNG temp nonces (#31). |
| `src/protocol.rs` | Step-by-step Kerf state machine (Steps 0–9 plus proposed steps 6a `FlushLocked`, 6b `SecondLook`, 6c `RootRecheck` before Step 2/3/7, 6d `StagedRecheck`) parameterized by `ProtocolConfig` (`baseline_buggy()`, `repaired()`, and single-switch/planted-fault toggles). |
| `src/world.rs` | Multi-actor scheduler and checkers for all 13 statements of `docs/checks/in-place-protocol-facts.md` §6: per-path Statement 3 isolation, every-step Statement 8 outside-root check, mode preservation, and per-commit POSIX final-gap accounting with **zero permanent `Foreign` taint waiver**. |
| `src/explorer.rs` | Bounded exhaustive BFS & DFS with strict `W3` bound-red enforcement (`exhausted`, `frontier_remaining`, `assert_exhausted_clean()`), `W7` progress-in-search checks (deadlock detection + post-leaf recovery), and `W8` `froe --facts <facts.jsonl>` emitter derived strictly from observed `MemFs` disk mutations. |
| `src/real_os.rs` | Safe Linux syscall step-driver (`rustix::fs`: `openat(O_NOFOLLOW \| O_DIRECTORY)`, `S_ISREG`, `fstat`, `statat`, `flock`, `fcntl_lock`, `renameat`, `fsync`, `unlinkat`) over throwaway `TempDir` sandboxes. |
| `tests/findings_and_statements.rs` | Before-vs-after matrix for all 9 review findings, all 13 fact-sheet statements, all 8 §7 schedules, issues #22/#24/#26/#28/#29/#31/#34/#35, and positive reachability witnesses. |
| `tests/memfs_linux_diff.rs` | Standing `W2` differential suite running 6,000 random syscall sequences against both `MemFs` and real Linux (`rustix::fs`), asserting 0 differences. |
| `tests/switches_and_mutants.rs` | `W3`/`W5`/`W6`/`W7`/`W8` hardening suite: exhaustive crash+kill BFS, single-switch red matrix for all 16 switches/faults, and regression checks. |
| `tests/proptest_schedules.rs` | 10,000 randomized long hostile schedules with printed reach metrics and enforced `W4` coverage floors, plus a 400-schedule negative control killing `BaselineBuggy`. |
| `tests/os_replays.rs` | 7 real Linux filesystem replays inside RAII `tempfile::TempDir` sandboxes. |

---

## `MemFs` vs Linux Equivalence & Known Boundaries (`W2`)

`tests/memfs_linux_diff.rs` executes 6,000 random sequences (17,349 applied syscalls across `Create`, `OpenFile`, `OpenDir`, `Write`, `Read`, `Fsync`, `Close`, `Stat`, `Rename`, `Unlink`, `Flock`, `SymlinkOver`) against both `MemFs` and real Linux (`rustix::fs`) and enforces **0 differences** (6,000/6,000 clean), including:
- Open-file-description-scoped `flock` (two opens by the same process contend; re-locking the same FD is idempotent), separate from `fcntl(F_SETLK)`.
- `renameat` type & directory rules (`EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EINVAL` moving dir into subtree, unlinked directory handling, same-entry no-op).
- `unlinkat` refusing missing entries (`ENOENT`) and directories (`EISDIR`).
- `statat(..., AT_SYMLINK_NOFOLLOW)` succeeding on symlinks and returning the symlink's own inode.

**Linux behaviors `MemFs` intentionally does NOT express:**
1. **Hard links (`linkat`):** every regular file has at most one directory entry in `MemFs` (charter S-5 notes hard links are outside O1's byte promise; #26 case 3 tracks hard-link probes).
2. **Inode number reuse:** real Linux filesystems can recycle a freed `st_ino` after `unlink` + `create`; `MemFs` allocates monotonically increasing `InodeId`s, making `(dev, ino)` strictly stronger in `MemFs` than on disk.
3. **Partial / short `write(2)` calls:** `MemFs::write_all_and_chmod` writes the full buffer atomically in memory (short-write handling is tracked in #28).
4. **Cross-device `renameat` (`EXDEV`):** `MemFs` models a single device (`DEV_ID = 1`); staging is always in the target's parent directory.
5. **UID/GID & DAC permission enforcement:** file mode bits are stored, preserved, and checked as an invariant, but `MemFs` does not enforce `EACCES` or `chown` semantics.
6. **Hardware power-cut block reordering:** `MemFs` models 5 crash policies including independent per-inode/per-dir `PerInodeMask(u64)`, not block-level `dm-log-writes` replay (#27).

---

## Mapping Matrix: The 9 Review Findings (PR #33 Table)

| # | Finding | Test(s) | Before Repair / Mutant | After Repair (`Repaired`) |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Dead `replace`, forever-locking Kerf passes safety-only checks | `finding_1_dead_replace_and_forever_locking_killed_before_pass_after`, `w7_search_catches_dead_replace_inside_bfs_and_dfs` | **FAIL**: `mutant_dead_replace` stalls in `Step7Rename` (caught inside BFS/DFS via `deadlocked_non_terminal_leaves > 0`); `mutant_leak_lock` violates Statement 11 | **PASS**: terminates cleanly, commits batch, holds 0 locks |
| 2 | Multi-file batches never finish / write before validating all files | `finding_2_two_file_batch_completion_and_prevalidation_before_vs_after`, `bfs_two_file_batch_with_second_kerf_and_outside_move` | **FAIL**: `mutant_stop_after_first_file` skips file 2; `validate_all_before_write=false` violates Statement 9; `BaselineBuggy` fails 2-file BFS | **PASS**: pre-validates all files; 2-file + 2nd Kerf + outsider DFS **exhausts** all 4,899 states (`frontier=0`, 234 two-file batches completed) |
| 3 | Request without a hash (`--merge`) exempted from `O1` | `finding_3_hashless_merge_exempted_from_o1_before_refused_after`, `w5_every_repaired_switch_and_w6_planted_fault_turns_a_real_test_red` | **FAIL**: `BaselineBuggy` / `d3a_require_hash=false` writes without a hash (violates D3(a) & D3(b) in BFS) | **PASS**: D3(a) refuses `sha256: None` with `E0506` before touching disk |
| 4 | Waived restatement hides broken `O2` conflict detection | `finding_4_o2_order_independence_without_restatement` | **FAIL**: independent permutation oracle catches `BuggyIgnoreSameOffsetInserts` | **PASS**: `D4aStrictRefuse` refuses colliding insertions in all arrival orders |
| 5 | `Edit.rank` breaks wire seam and fails merge updating last key + adding key (#35) | `finding_5_rank_seam_and_merge_last_key_coalescing_issue_35` | **FAIL**: `SeparateWithRank` under `D4bStatedOrderRank` refused with `E0502` | **PASS**: `CoalescedOverlay` under `D4aStrictRefuse` succeeds with zero `rank` on wire |
| 6 | `O3` filter half omitted | `finding_6_o3_filter_half_before_vs_after` | **FAIL**: `buggy_emit_on_refusal` emits stdout on refusal | **PASS**: emits exact spliced selection on valid hash/edits, or zero stdout on refusal |
| 7 | Non-contiguous `SpanRuns` strips `> ` container markers (#32 item 3, F-3) | `finding_7_non_contiguous_span_runs_strips_blockquote_before_refused_after` | **FAIL**: bounding `span: Some(bounds)` deletes second `> ` prefix | **PASS**: `span: None` when `!contiguous` refused cleanly with `E0506` |
| 8 | Permanent `Foreign` taint excuses staged tampering / later faults (#26 case 4) | `finding_8_staged_tampering_and_no_permanent_foreign_waiver`, `w5_every_repaired_switch_and_w6_planted_fault_turns_a_real_test_red` | **FAIL**: `BaselineBuggy` renames tampered `.kerf-tmp-*` and reports `written: true` (Statement 6); naive refusal deletes foreign file | **PASS**: step 6d refuses `StagedFileTampered` without deleting foreign-owned inode; zero permanent `Foreign` waiver |
| 9 | Moved parent directory escapes `--root` (#26 case 5, Replay 2) | `finding_9_moved_parent_escapes_root_before_refused_after`, `w5_every_repaired_switch_and_w6_planted_fault_turns_a_real_test_red` | **FAIL**: even with `SecondLook`, parent move before Step 2, Step 3, or Step 7 mutates outside `--root` (Statements 7 & 8) | **PASS**: root re-walk before Step 2, Step 3, Step 7, and refusal `unlinkat` prevents outside mutation (`E0104`) |

---

## Mapping Matrix: All 13 Statements (`docs/checks/in-place-protocol-facts.md` §6)

| Stmt | Statement Summary | Test(s) | Before Repair / Mutant | After Repair |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `O1`: replaced file matches request hash (D2(b) gap-honest) | `bfs_statements_1_and_3_two_kerfs_replay_1_before_vs_after`, `w3_w7_exhaustive_bfs_*`, `proptest_10k_*` | **FAIL** (minimal BFS trace: Replay 1) | **PASS** (exhausted BFS + 10k proptest with `W4` floors) |
| 2 | Hashless request never writes under D3(a) (and pins step 1 under D3(b)) | `finding_3_hashless_merge_exempted_from_o1_before_refused_after` | **FAIL** (minimal BFS trace) | **PASS** (`E0506` before any disk write) |
| 3 | Two Kerfs alone never lose a reported write (per-path isolated!) | `bfs_statements_1_and_3_two_kerfs_replay_1_before_vs_after`, `regression_statement_3_not_disabled_by_unrelated_file_edit` | **FAIL** (minimal BFS trace, even when `other.toml` is edited) | **PASS** (exhausted 363-state BFS, `frontier=0`) |
| 4 | Crash leaves old or new, whole (#22 item 3) | `statement_4_crash_brings_back_older_file_issue_22_before_vs_after`, `w5_*` (`flush_locked_6a`, `flush_locked_file_6a`, `flush_staged_step3`) | **FAIL** (`v0` resurrected, or 0-byte file on dropped staged `fsync`) | **PASS** (step 3 + step 6a file & dir flush) |
| 5 | Reported write survives a crash (#28 case C) | `statement_5_reported_write_survives_crash_and_step8_eio_issue_28_case_c`, `regression_per_inode_mask_crash_kills_unflushed_staged_file` | **FAIL** (step 8 EIO reports `written: true`, or dropped step 3/8 flush lost on crash) | **PASS** (emits `ReplacedDurabilityUnknown`, not `written: true`) |
| 6 | Installed bytes & mode match request result; no permanent Foreign waiver | `finding_8_staged_tampering_and_no_permanent_foreign_waiver`, `w5_*` (`preserve_mode`) | **FAIL** (staged swap installs `EVIL`, or mode lost) | **PASS** (step 6d refuses `StagedFileTampered`, mode preserved) |
| 7 | `written: true` only of a file renamed at the path under `--root` | `finding_9_moved_parent_escapes_root_before_refused_after`, `w5_*` (`mutant_ignore_rename_error`) | **FAIL** (Replay 2 or ignored rename error) | **PASS** (step 6c refuses `E0104`, rename error aborts) |
| 8 | Nothing outside `--root` changes at ANY step (2, 3, 7, refusal) | `finding_9_*`, `w5_*` (`root_recheck_6c`), `w3_w7_exhaustive_bfs_one_kerf_*` | **FAIL** (Replay 2 + Step 2/3/refusal escape) | **PASS** (root re-walk before Step 2/3/7 & refusal unlink) |
| 9 | No file of a batch is written before every file is read and fitted | `finding_2_two_file_batch_completion_and_prevalidation_before_vs_after` | **FAIL** (`validate_all_before_write=false` mutant) | **PASS** (file 1 untouched when file 2 fails step 1) |
| 10 | Undisturbed 2+ file batch writes and reports every file | `finding_2_*`, `positive_reachability_*`, `bfs_two_file_batch_*` | **FAIL** (`dead_replace` and `stop_after_first_file` mutants) | **PASS** (2-file batch completes in happy path & inside exhausted DFS) |
| 11 | Terminates, reports outcome, leaves no lock, and recovers after crash/kill | `finding_1_*`, `w7_search_catches_dead_replace_*`, `w3_w7_exhaustive_bfs_*` | **FAIL** (`dead_replace` caught inside search; `leak_lock` violates Statement 11) | **PASS** (0 deadlocks, 0 leaked locks, 0 post-leaf recovery failures) |
| 12 | Leftover temporary file never breaks an unrelated Kerf (#31) | `statement_12_*`, `regression_container_repeated_kills_with_same_id_and_pid_never_block_later_kerf` | **FAIL** (`EEXIST` on `.kerf-tmp-<pid>-0`) | **PASS** (CSPRNG unique name + retry; 12+ identical-PID kills never block) |
| 13 | `no_change` writes nothing; report speaks of step 1 (#29) | `statement_13_no_change_zero_writes_issue_29_before_vs_after` | **FAIL** (`skip_on_no_change=false` mutant replaces inode) | **PASS** (0 write ops, inode unchanged, `no_change: true`) |

---

## Real OS Filesystem Sandbox Replays (`tests/os_replays.rs`)

All OS replays run directly on the host Linux filesystem inside RAII-cleaned `tempfile::TempDir` directories using safe `rustix::fs` syscalls (`#![forbid(unsafe_code)]`):

| Replay | Source | Test | Before Repair | After Repair |
| :--- | :--- | :--- | :--- | :--- |
| **OS Replay 1** | PR #33 Replay 1 | `os_replay_1_two_kerfs_rfc4_lost_write_before_refused_after` | **FAIL**: Kerf B renames `v = 2` over Kerf A's `v = 1` | **PASS**: Kerf B refuses at step 6b (`E0501`), `v = 1` preserved |
| **OS Replay 2** | PR #33 Replay 2 / #26 case 5 | `os_replay_2_moved_parent_escapes_root_before_refused_after` | **FAIL**: even with `SecondLook`, `outside/sub/t.toml` becomes `v = 1` while `root/sub/t.toml` stays `v = 0` | **PASS**: step 6c root re-walk refuses `E0104`, both files stay `v = 0` |
| **OS Replay 3** | #26 case 4 | `os_replay_3_staged_temp_tampering_issue_26_case_4_before_vs_after` | **FAIL**: swapped `.kerf-tmp-*` installs `v = EVIL` | **PASS**: step 6d staged check refuses `StagedFileTampered`, `v = 0` preserved |
| **OS Replay 4** | PR #33 Replay 3 / #24 case 4 | `os_replay_4_flock_granted_while_fcntl_lock_held_across_processes_issue_24_case_4` | Cross-process empirical probe confirming `fcntl(F_SETLK)` blocks another `fcntl` caller while `flock(LOCK_EX \| LOCK_NB)` is still granted on Linux | Documented kernel limit (D2(a) must specify `flock`) |
| **OS Replay 5** | #26 case 2 | `os_replay_5_symlink_traversal_refused_e0104_issue_26_case_2` | — | **PASS**: directory and leaf symlinks refused with `E0104` |
| **OS Replay 6** | #29 | `os_replay_6_no_change_zero_writes_real_inode_unchanged_issue_29` | — | **PASS**: real OS inode unchanged, 0 temp files created |
| **OS Replay 7** | #31 | `os_replay_7_leftover_collision_issue_31_before_vs_after` | **FAIL**: fails with `EEXIST` (`E0101`) | **PASS**: retries with unique name, commits cleanly, preserves leftover |

---

## Honest POSIX Limits & Open Owner Decisions

This world does **not** invent non-POSIX atomic syscalls. `honest_posix_limits_facts_section_7` and `regression_d2b_in_gap_overwrite_then_save_by_rename_crash_limit_documented` explicitly witness the irreducible POSIX limits documented in `docs/checks/in-place-protocol-facts.md` §7 and issue #22:
1. `Limit_SavedByRenameAfterTheSecondLook` (outside `rename` strictly between step 6b/6d and step 7).
2. `Limit_OverwrittenAfterTheHash` (outside in-place overwrite strictly between step 6 and step 7).
3. `Limit_OneRenameSetsOffAChain` (one outside `rename` after Kerf A's step 6b lets Kerf B lock the new inode and collide with A).
4. `Limit_TheHashOfAFileThatNeverWas` (chunked step 6 read torn by concurrent outside writes).
5. `Limit_ParentMovedInFinalGap` (parent directory moved strictly between root re-walk and Step 2/Step 3/Step 7; re-walking shortens each gap and does not close it because Linux has no root-anchored `renameat`).
6. `Limit_InGapOverwriteThenSaveByRenameCrash` (#22): if an outside writer performs an unflushed in-place overwrite of the locked inode **and** an unflushed `saveByRename` strictly inside the final gap after step 6a/6b, and a `KeepFilesDropDirs` crash follows Step 7, the directory reverts to the locked inode holding those outsider-written bytes.

**Open items awaiting owner sign-off (not unilaterally accepted here):**
- **Charter progress row (Statements 10 & 11):** proposed wording in `docs/checks/in-place-protocol-facts.md` §6 needs owner sign-off.
- **Contested charter rows D2, D3, D4, D7:** provisional defaults are tested here (`D2(b)`, `D3(a)`, `D4(a)` coalesced merge per #35, `D7(a)`).
- **Port & durability contract (#28 case C, #34):** carrying opaque `FileId` across `FsRead`/`Fs` and naming the third outcome (`ReplacedDurabilityUnknown`) when step 8 `fsync(parent)` returns `EIO`.
- **Unsupported filesystems (#31 / RFC 4 §4.2(6)):** whether to refuse `--in-place` on network/DrvFS mounts by default with an explicit override flag.
