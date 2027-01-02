# Executable Hostile-Filesystem World for `kerf splice --in-place`

Following the owner's decision of 3 January 2027, the long temporal model (`models/relational/KerfInPlace.als`) is frozen and `kerf`'s in-place file protocol (`docs/checks/in-place-protocol-facts.md`, `docs/world-charter.md`, RFC 4 §4.2) is checked here as a fast, deterministic, pure-Rust executable world (`#![forbid(unsafe_code)]`, `BTreeMap`/`BTreeSet` state representation).

## Quick Start

```sh
cd models/rust-world
nice -n 10 cargo test
nice -n 10 cargo test --release
nice -n 10 cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

Typical runtime (full suite including bounded BFS/DFS interleaving search, 10,000 randomized `proptest` hostile schedules, and 7 real Linux OS syscall replays):
- **Debug (`cargo test`):** ~3.6 s
- **Release (`cargo test --release`):** ~0.5 s

## Crate Layout

| Module / Test | Responsibility |
| :--- | :--- |
| `src/wire.rs` | Wire types (`SpliceReqV1`, `SpliceReportV1`, `ScanRecordV1`, `FileId`, `PortError`, 3-way `ReplaceOutcome`) and legacy vs repaired port traits (`LegacyFs` vs `RepairedFs`, #34). |
| `src/edit_sets.rs` | Pure edit-set validation (`O2` independent permutation oracle, D4(a) vs D4(b), #35 merge-last-key coalescing), `O3` filter half (D7), and non-contiguous `SpanRuns` handoff (F-3, #32 item 3). |
| `src/memfs.rs` | Hostile POSIX-faithful in-memory filesystem: movable parent directories (#26), symlinks, `(dev, ino)` identity, open descriptors surviving rename/unlink, inode-scoped `flock` separate from `fcntl` locks (#24), crash vs `SIGKILL` durability (#22, #28), I/O fault injection (#28), and two-clone leftovers (#31). |
| `src/protocol.rs` | Step-by-step Kerf state machine (Steps 0–9 plus proposed steps 6a `FlushLocked`, 6b `SecondLook`, 6c `RootRecheck`, 6d `StagedRecheck`) parameterized by `ProtocolConfig` (`baseline_buggy()`, `repaired()`, and targeted mutants). |
| `src/world.rs` | Multi-actor scheduler and checkers for all 13 statements of `docs/checks/in-place-protocol-facts.md` §6, using per-commit POSIX final-gap accounting with **zero permanent `Foreign` taint waiver**. |
| `src/explorer.rs` | Bounded exhaustive BFS (shortest minimal counterexample), full-depth DFS (reaching 2-file batch completion under concurrent interleavings), and `froe --facts <facts.jsonl>` observed write-set & crash-atomic-group emitter (`FroeFactRecord` / `observe_froe_fact_from_crash_cuts`). |
| `src/real_os.rs` | Safe Linux syscall step-driver (`rustix::fs`: `openat(O_NOFOLLOW \| O_DIRECTORY)`, `fstat`, `statat`, `flock`, `fcntl_lock`, `renameat`, `fsync`, `unlinkat`) over throwaway `TempDir` sandboxes. |
| `tests/findings_and_statements.rs` | Before-vs-after matrix for all 9 review findings, all 13 fact-sheet statements, all 8 §7 schedules (including honest POSIX `Limit_*` witnesses), issues #22/#24/#26/#28/#29/#31/#34/#35, and positive reachability witnesses. |
| `tests/proptest_schedules.rs` | 10,000 randomized long hostile schedules over 2-file batches and 2 concurrent Kerfs (`Repaired` = 0 violations), plus a deterministic negative control confirming the harness kills `BaselineBuggy`. |
| `tests/os_replays.rs` | 7 real Linux filesystem replays inside RAII `tempfile::TempDir` sandboxes. |

---

## Mapping Matrix: The 9 Review Findings (PR #33 Table)

| # | Finding | Test (`tests/findings_and_statements.rs`) | Before Repair / Mutant | After Repair (`Repaired`) |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Dead `replace`, forever-locking Kerf passes safety-only checks | `finding_1_dead_replace_and_forever_locking_killed_before_pass_after` | **FAIL**: `mutant_dead_replace` stalls in `Step7Rename` holding `flock`; `mutant_leak_lock` violates Statement 11 | **PASS**: terminates cleanly, commits batch, holds 0 locks |
| 2 | Multi-file batches never finish / write before validating all files | `finding_2_two_file_batch_completion_and_prevalidation_before_vs_after`, `bfs_two_file_batch_with_second_kerf_and_outside_move` | **FAIL**: `mutant_stop_after_first_file` skips file 2; `validate_all_before_write=false` violates Statement 9; `BaselineBuggy` fails 2-file BFS | **PASS**: pre-validates all files, completes 2-file batches in happy path and inside full-depth DFS |
| 3 | Request without a hash (`--merge`) exempted from `O1` | `finding_3_hashless_merge_exempted_from_o1_before_refused_after` | **FAIL**: `BaselineBuggy` writes without a hash (violates D3(a) & D3(b) in BFS) | **PASS**: D3(a) refuses `sha256: None` with `E0506` before touching disk |
| 4 | Waived restatement hides broken `O2` conflict detection | `finding_4_o2_order_independence_without_restatement` | **FAIL**: independent permutation oracle catches `BuggyIgnoreSameOffsetInserts` | **PASS**: `D4aStrictRefuse` refuses colliding insertions in all arrival orders |
| 5 | `Edit.rank` breaks wire seam and fails merge updating last key + adding key (#35) | `finding_5_rank_seam_and_merge_last_key_coalescing_issue_35` | **FAIL**: `SeparateWithRank` under `D4bStatedOrderRank` refused with `E0502` | **PASS**: `CoalescedOverlay` under `D4aStrictRefuse` succeeds with zero `rank` on wire |
| 6 | `O3` filter half omitted | `finding_6_o3_filter_half_before_vs_after` | **FAIL**: `buggy_emit_on_refusal` emits stdout on refusal | **PASS**: emits exact spliced selection on valid hash/edits, or zero stdout on refusal |
| 7 | Non-contiguous `SpanRuns` strips `> ` container markers (#32 item 3, F-3) | `finding_7_non_contiguous_span_runs_strips_blockquote_before_refused_after` | **FAIL**: bounding `span: Some(bounds)` deletes second `> ` prefix | **PASS**: `span: None` when `!contiguous` refused cleanly with `E0506` |
| 8 | Permanent `Foreign` taint excuses staged tampering / later faults (#26 case 4) | `finding_8_staged_tampering_and_no_permanent_foreign_waiver` | **FAIL**: `BaselineBuggy` renames tampered `.kerf-tmp-*` and reports `written: true` (Statement 6) | **PASS**: step 6d staged inode+hash check refuses `StagedFileTampered`; no permanent `Foreign` waiver |
| 9 | Moved parent directory escapes `--root` (#26 case 5, Replay 2) | `finding_9_moved_parent_escapes_root_before_refused_after` | **FAIL**: even with `SecondLook`, `renameat(parent_fd, ...)` mutates file outside `--root` (Statements 7 & 8) | **PASS**: step 6c root re-walk catches moved parent before rename (`E0104`); honest final-gap limit witnessed separately |

---

## Mapping Matrix: All 13 Statements (`docs/checks/in-place-protocol-facts.md` §6)

| Stmt | Statement Summary | Test(s) | Before Repair / Mutant | After Repair |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `O1`: replaced file matches request hash (D2(b) gap-honest) | `bfs_statements_1_and_3_two_kerfs_replay_1_before_vs_after`, `proptest_10k_hostile_schedules_repaired_zero_violations` | **FAIL** (minimal BFS trace: Replay 1) | **PASS** (0 counterexamples in BFS + 10k proptest) |
| 2 | Hashless request never writes under D3(a) (and pins step 1 under D3(b)) | `finding_3_hashless_merge_exempted_from_o1_before_refused_after` | **FAIL** (minimal BFS trace) | **PASS** (`E0506` before any disk write) |
| 3 | Two Kerfs alone never lose a reported write | `bfs_statements_1_and_3_two_kerfs_replay_1_before_vs_after` | **FAIL** (minimal BFS trace) | **PASS** (0 counterexamples in exhaustive BFS) |
| 4 | Crash leaves old or new, whole (#22 item 3) | `statement_4_crash_brings_back_older_file_issue_22_before_vs_after` | **FAIL** (`v0` resurrected after A+B) | **PASS** (step 6a `FlushLocked` leaves `v1` whole) |
| 5 | Reported write survives a crash (#28 case C) | `statement_5_reported_write_survives_crash_and_step8_eio_issue_28_case_c` | **FAIL** (step 8 EIO reports `written: true`, lost on crash) | **PASS** (emits `ReplacedDurabilityUnknown`, not `written: true`) |
| 6 | Installed bytes match request result; no permanent Foreign waiver | `finding_8_staged_tampering_and_no_permanent_foreign_waiver`, `proptest_10k_hostile_schedules_repaired_zero_violations` | **FAIL** (staged swap installs `EVIL`) | **PASS** (step 6d refuses `StagedFileTampered`) |
| 7 | `written: true` only of a file at the path under `--root` | `finding_9_moved_parent_escapes_root_before_refused_after` | **FAIL** (Replay 2) | **PASS** (step 6c refuses `E0104`) |
| 8 | Nothing outside `--root` changes, also if parent moves | `finding_9_moved_parent_escapes_root_before_refused_after`, `os_replay_5_symlink_traversal_refused_e0104_issue_26_case_2` | **FAIL** (Replay 2) | **PASS** (step 6c + `O_NOFOLLOW`; final-gap limit witnessed) |
| 9 | No file of a batch is written before every file is read and fitted | `finding_2_two_file_batch_completion_and_prevalidation_before_vs_after` | **FAIL** (`validate_all_before_write=false` mutant) | **PASS** (file 1 untouched when file 2 fails step 1) |
| 10 | Undisturbed 2+ file batch writes and reports every file | `finding_2_two_file_batch_completion_and_prevalidation_before_vs_after`, `positive_reachability_2_and_3_file_batches_and_crash_recovery` | **FAIL** (`dead_replace` and `stop_after_first_file` mutants) | **PASS** (2-file batch completes & reports all files) |
| 11 | Terminates, reports outcome, and leaves no lock | `finding_1_dead_replace_and_forever_locking_killed_before_pass_after`, `proptest_10k_hostile_schedules_repaired_zero_violations` | **FAIL** (`dead_replace` and `leak_lock` mutants) | **PASS** (all terminal runs hold 0 locks; `SIGKILL` recovery succeeds) |
| 12 | Leftover temporary file never breaks an unrelated Kerf (#31) | `statement_12_leftover_from_clone_or_crash_issue_31_before_vs_after` | **FAIL** (`EEXIST` on `.kerf-tmp-<pid>-0`) | **PASS** (unique name + retry; existing leftover preserved) |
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

This world does **not** invent non-POSIX atomic syscalls. `honest_posix_limits_facts_section_7` explicitly witnesses the irreducible POSIX limits documented in `docs/checks/in-place-protocol-facts.md` §7:
1. `Limit_SavedByRenameAfterTheSecondLook` (outside `rename` strictly between step 6b/6d and step 7).
2. `Limit_OverwrittenAfterTheHash` (outside in-place overwrite strictly between step 6 and step 7).
3. `Limit_OneRenameSetsOffAChain` (one outside `rename` after Kerf A's step 6b lets Kerf B lock the new inode and collide with A).
4. `Limit_TheHashOfAFileThatNeverWas` (chunked step 6 read torn by concurrent outside writes).
5. `Limit_ParentMovedInFinalGap` (parent directory moved strictly between step 6c root re-walk and step 7 `renameat`; re-walking shortens the gap and does not close it because Linux has no root-anchored `renameat`).

**Open items awaiting owner sign-off (not unilaterally accepted here):**
- **Charter progress row (Statements 10 & 11):** proposed wording in `docs/checks/in-place-protocol-facts.md` §6 needs owner sign-off.
- **Contested charter rows D2, D3, D4, D7:** provisional defaults are tested here (`D2(b)`, `D3(a)`, `D4(a)` coalesced merge per #35, `D7(a)`).
- **Port & durability contract (#28 case C, #34):** carrying opaque `FileId` across `FsRead`/`Fs` and naming the third outcome (`ReplacedDurabilityUnknown`) when step 8 `fsync(parent)` returns `EIO`.
- **Unsupported filesystems (#31 / RFC 4 §4.2(6)):** whether to refuse `--in-place` on network/DrvFS mounts by default with an explicit override flag.
