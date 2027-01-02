#![forbid(unsafe_code)]

//! High-throughput `proptest` randomized long-schedule fuzzer with `W4` coverage floors.
//!
//! Covers 10,000 hostile schedules over 2-file batches, 2 concurrent Kerfs (both contending
//! on shared files AND writing concurrently on overlapping/disjoint files), outside editors,
//! `saveByRename`, staged `.kerf-tmp-*` tampering, moved parent directories, symlinks, `SIGKILL`,
//! and all 5 `CrashPolicy` modes (including `PerInodeMask`).
//!
//! Prints exact reach counters AND asserts strict non-trivial coverage floors (`W4`) so
//! degenerate generators that rarely reach Step 7 or post-rename crashes immediately fail!

use std::sync::atomic::{AtomicUsize, Ordering};

use kerf_in_place_world::memfs::{CrashPolicy, MemFs};
use kerf_in_place_world::protocol::{BatchTarget, KerfRun, Phase, ProtocolConfig};
use kerf_in_place_world::wire::sha256_hex;
use kerf_in_place_world::world::{CheckOptions, WorldAction, WorldState};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

/// Scenario family ensuring rich joint interleavings (both contending AND disjoint/staggered).
#[derive(Copy, Clone, Debug)]
enum ScenarioKind {
    /// Both Kerfs target `[sub/a.toml, sub/b.toml]` (high contention on same files).
    BothContendSameTwoFiles,
    /// Kerf 1 targets `[sub/a.toml, sub/b.toml]`; Kerf 2 targets `[sub/c.toml, sub/b.toml]`
    /// (so BOTH Kerfs frequently commit files concurrently AND contend on `sub/b.toml`!).
    OverlapTwoFileBatches,
    /// Kerf 1 targets `[sub/a.toml, sub/b.toml]`; Kerf 2 targets `[sub/c.toml]` (disjoint concurrent commits).
    DisjointConcurrent,
    /// Kerf 1 carries a hashless `--merge` request (`sha256: None`); Kerf 2 carries valid hashes.
    WithHashlessMerge,
}

#[derive(Clone, Debug)]
enum FuzzOp {
    StepKerf(u8),
    OutsideOverwrite { file: u8, tag: u8, flush: bool },
    OutsideSaveByRename { file: u8, tag: u8, flush: bool },
    OutsideTamperStaged { swap: bool },
    OutsideMoveParent,
    OutsideSymlinkLeaf,
    Sigkill(u8),
    Crash(u8, u64),
}

fn scenario_strategy() -> impl Strategy<Value = ScenarioKind> {
    prop_oneof![
        3 => Just(ScenarioKind::BothContendSameTwoFiles),
        4 => Just(ScenarioKind::OverlapTwoFileBatches),
        2 => Just(ScenarioKind::DisjointConcurrent),
        1 => Just(ScenarioKind::WithHashlessMerge),
    ]
}

fn fuzz_op_strategy() -> impl Strategy<Value = FuzzOp> {
    prop_oneof![
        48 => (0u8..2).prop_map(FuzzOp::StepKerf),
        2 => (0u8..3, 0u8..4, any::<bool>()).prop_map(|(file, tag, flush)| {
            FuzzOp::OutsideOverwrite { file, tag, flush }
        }),
        2 => (0u8..3, 0u8..4, any::<bool>()).prop_map(|(file, tag, flush)| {
            FuzzOp::OutsideSaveByRename { file, tag, flush }
        }),
        2 => any::<bool>().prop_map(|swap| FuzzOp::OutsideTamperStaged { swap }),
        1 => Just(FuzzOp::OutsideMoveParent),
        1 => Just(FuzzOp::OutsideSymlinkLeaf),
        2 => (0u8..2).prop_map(FuzzOp::Sigkill),
        3 => (0u8..5, any::<u64>()).prop_map(|(kind, mask)| FuzzOp::Crash(kind, mask)),
    ]
}

fn build_world(
    cfg: ProtocolConfig,
    scenario: ScenarioKind,
    seed_pid_collision: bool,
) -> WorldState {
    let mut fs = MemFs::new();
    let a0 = b"a = 0\n";
    let b0 = b"b = 0\n";
    let c0 = b"c = 0\n";
    fs.seed_file_in_root("sub/a.toml", a0, 0o644).unwrap();
    fs.seed_file_in_root("sub/b.toml", b0, 0o644).unwrap();
    fs.seed_file_in_root("sub/c.toml", c0, 0o644).unwrap();
    if seed_pid_collision {
        fs.seed_leftover_in_root("sub", ".kerf-tmp-101-0", b"stale leftover")
            .unwrap();
    }

    let ha = sha256_hex(a0);
    let hb = sha256_hex(b0);
    let hc = sha256_hex(c0);

    let (b1, b2) = match scenario {
        ScenarioKind::BothContendSameTwoFiles => (
            vec![
                BatchTarget {
                    rel_path: "sub/a.toml".into(),
                    expected_sha256: Some(ha.clone()),
                    new_bytes: b"a = 1\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "sub/b.toml".into(),
                    expected_sha256: Some(hb.clone()),
                    new_bytes: b"b = 1\n".to_vec(),
                },
            ],
            vec![
                BatchTarget {
                    rel_path: "sub/a.toml".into(),
                    expected_sha256: Some(ha),
                    new_bytes: b"a = 2\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "sub/b.toml".into(),
                    expected_sha256: Some(hb),
                    new_bytes: b"b = 2\n".to_vec(),
                },
            ],
        ),
        ScenarioKind::OverlapTwoFileBatches => (
            vec![
                BatchTarget {
                    rel_path: "sub/a.toml".into(),
                    expected_sha256: Some(ha),
                    new_bytes: b"a = 1\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "sub/b.toml".into(),
                    expected_sha256: Some(hb.clone()),
                    new_bytes: b"b = 1\n".to_vec(),
                },
            ],
            vec![
                BatchTarget {
                    rel_path: "sub/c.toml".into(),
                    expected_sha256: Some(hc),
                    new_bytes: b"c = 2\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "sub/b.toml".into(),
                    expected_sha256: Some(hb),
                    new_bytes: b"b = 2\n".to_vec(),
                },
            ],
        ),
        ScenarioKind::DisjointConcurrent => (
            vec![
                BatchTarget {
                    rel_path: "sub/a.toml".into(),
                    expected_sha256: Some(ha),
                    new_bytes: b"a = 1\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "sub/b.toml".into(),
                    expected_sha256: Some(hb),
                    new_bytes: b"b = 1\n".to_vec(),
                },
            ],
            vec![BatchTarget {
                rel_path: "sub/c.toml".into(),
                expected_sha256: Some(hc),
                new_bytes: b"c = 2\n".to_vec(),
            }],
        ),
        ScenarioKind::WithHashlessMerge => (
            vec![BatchTarget {
                rel_path: "sub/a.toml".into(),
                expected_sha256: None,
                new_bytes: b"a = 1\n".to_vec(),
            }],
            vec![
                BatchTarget {
                    rel_path: "sub/a.toml".into(),
                    expected_sha256: Some(ha),
                    new_bytes: b"a = 2\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "sub/b.toml".into(),
                    expected_sha256: Some(hb),
                    new_bytes: b"b = 2\n".to_vec(),
                },
            ],
        ),
    };

    WorldState::new(
        fs,
        vec![KerfRun::new(1, 101, cfg, b1), KerfRun::new(2, 102, cfg, b2)],
    )
}

#[derive(Default)]
struct ScheduleStats {
    commits_during_fuzz: usize,
    two_file_batch_completed: bool,
    both_kerfs_committed: bool,
    crash_in_rename_window: bool,
    crash_after_commit: bool,
    moved_parent_while_active: bool,
    staged_tamper_while_active: bool,
    sigkill_while_locked: bool,
}

fn run_fuzz_schedule(
    cfg: ProtocolConfig,
    scenario: ScenarioKind,
    seed_pid_collision: bool,
    warmup_steps: u8,
    ops: &[FuzzOp],
) -> (WorldState, ScheduleStats) {
    let mut world = build_world(cfg, scenario, seed_pid_collision);
    let mut stats = ScheduleStats::default();

    // Warm up a random prefix of pure Kerf interleaving (0..18 steps) so schedules
    // actually reach deep phases (Steps 2–8) BEFORE hostile moves fire (`W4`)!
    for s in 0..usize::from(warmup_steps) {
        let _ = world.apply(&WorldAction::KerfStep(s % 2));
    }

    let any_active = |w: &WorldState| w.runs.iter().any(|r| r.active.is_some());

    for op in ops {
        match *op {
            FuzzOp::StepKerf(idx) => {
                let _ = world.apply(&WorldAction::KerfStep(idx as usize));
            }
            FuzzOp::OutsideOverwrite { file, tag, flush } => {
                let path = match file % 3 {
                    0 => "sub/a.toml",
                    1 => "sub/b.toml",
                    _ => "sub/c.toml",
                };
                let bytes = format!("ext = {tag}\n").into_bytes();
                let _ = world.apply(&WorldAction::OutsideOverwrite {
                    rel_path: path.into(),
                    bytes,
                    flush,
                });
            }
            FuzzOp::OutsideSaveByRename { file, tag, flush } => {
                let path = match file % 3 {
                    0 => "sub/a.toml",
                    1 => "sub/b.toml",
                    _ => "sub/c.toml",
                };
                let bytes = format!("ren = {tag}\n").into_bytes();
                let _ = world.apply(&WorldAction::OutsideSaveByRename {
                    rel_path: path.into(),
                    bytes,
                    flush,
                });
            }
            FuzzOp::OutsideTamperStaged { swap } => {
                let staged = world.fs.list_staged_names("sub");
                if let Some(name) = staged.into_iter().find(|n| n != ".kerf-tmp-101-0") {
                    let was_active = any_active(&world);
                    let act = if swap {
                        WorldAction::OutsideSwapStaged {
                            parent_rel: "sub".into(),
                            staged_name: name,
                            foreign_bytes: b"TAMPERED\n".to_vec(),
                        }
                    } else {
                        WorldAction::OutsideOverwriteStaged {
                            parent_rel: "sub".into(),
                            staged_name: name,
                            foreign_bytes: b"TAMPERED\n".to_vec(),
                        }
                    };
                    if world.apply(&act) && was_active {
                        stats.staged_tamper_while_active = true;
                    }
                }
            }
            FuzzOp::OutsideMoveParent => {
                let was_active = any_active(&world);
                if world.apply(&WorldAction::OutsideMoveParentOutOfRoot {
                    sub_name: "sub".into(),
                    recreate_leaf: Some(("a.toml".into(), b"a = 0\n".to_vec())),
                }) && was_active
                {
                    stats.moved_parent_while_active = true;
                }
            }
            FuzzOp::OutsideSymlinkLeaf => {
                let _ = world.apply(&WorldAction::OutsideReplaceWithSymlink {
                    rel_path: "sub/b.toml".into(),
                    target: "/etc/passwd".into(),
                });
            }
            FuzzOp::Sigkill(idx) => {
                let run_idx = idx as usize;
                let held_lock = world
                    .runs
                    .get(run_idx)
                    .is_some_and(|r| world.fs.locks_held_by(r.actor()) > 0);
                if world.apply(&WorldAction::SigkillKerf(run_idx)) && held_lock {
                    stats.sigkill_while_locked = true;
                }
            }
            FuzzOp::Crash(kind, mask) => {
                let in_window = world
                    .path_tracks
                    .values()
                    .any(|t| t.kerf_rename_window.is_some());
                let had_commit = world.runs.iter().any(|r| !r.commits.is_empty());
                let policy = match kind % 5 {
                    0 => CrashPolicy::DropAllUnflushed,
                    1 => CrashPolicy::KeepAllUnflushed,
                    2 => CrashPolicy::KeepFilesDropDirs,
                    3 => CrashPolicy::KeepDirsDropUnflushedFiles,
                    _ => CrashPolicy::PerInodeMask(mask),
                };
                if world.apply(&WorldAction::SystemCrash(policy)) {
                    stats.crash_in_rename_window |= in_window;
                    stats.crash_after_commit |= had_commit;
                }
            }
        }
    }

    stats.commits_during_fuzz = world.runs.iter().map(|r| r.commits.len()).sum();

    // Drain remaining non-killed runs to termination so lock-release invariant always fires!
    for idx in 0..world.runs.len() {
        for _ in 0..60 {
            if world.runs[idx].is_terminal() {
                break;
            }
            let _ = world.apply(&WorldAction::KerfStep(idx));
        }
    }

    stats.two_file_batch_completed = world
        .runs
        .iter()
        .any(|r| r.phase == Phase::Finished && r.batch.len() >= 2 && r.commits.len() == 2);
    stats.both_kerfs_committed = world.runs.iter().filter(|r| !r.commits.is_empty()).count() == 2;

    (world, stats)
}

/// 10,000 randomized hostile schedules over 2-file batches & 2 concurrent Kerfs with
/// explicit `W4` reach printing & strict coverage floor assertions!
#[test]
fn proptest_10k_hostile_schedules_repaired_zero_violations_with_w4_coverage_floors() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strat = (
        scenario_strategy(),
        any::<bool>(),
        0u8..34,
        prop::collection::vec(fuzz_op_strategy(), 12..48),
    );

    let c_renamed_in_fuzz = AtomicUsize::new(0);
    let c_two_file_completed = AtomicUsize::new(0);
    let c_both_kerfs_committed = AtomicUsize::new(0);
    let c_crash_in_window = AtomicUsize::new(0);
    let c_crash_after_commit = AtomicUsize::new(0);
    let c_moved_parent_active = AtomicUsize::new(0);
    let c_tamper_staged_active = AtomicUsize::new(0);
    let c_sigkill_locked = AtomicUsize::new(0);

    for case in 0..10_000 {
        let (scenario, seed_pid_collision, warmup, ops) =
            strat.new_tree(&mut runner).unwrap().current();
        let (world, stats) = run_fuzz_schedule(
            ProtocolConfig::repaired(),
            scenario,
            seed_pid_collision,
            warmup,
            &ops,
        );
        let violations = world.check_invariants(CheckOptions::default());
        assert!(
            violations.is_empty(),
            "Repaired violated invariant(s) on case {case}: {violations:?}\nscenario={scenario:?} warmup={warmup} ops={ops:?}"
        );
        for run in &world.runs {
            assert!(
                run.is_terminal(),
                "Run {} failed to terminate on case {case}: {:?}",
                run.id,
                run.phase
            );
        }
        assert_eq!(world.fs.total_flocks_held(), 0);

        if stats.commits_during_fuzz > 0 {
            c_renamed_in_fuzz.fetch_add(1, Ordering::Relaxed);
        }
        if stats.two_file_batch_completed {
            c_two_file_completed.fetch_add(1, Ordering::Relaxed);
        }
        if stats.both_kerfs_committed {
            c_both_kerfs_committed.fetch_add(1, Ordering::Relaxed);
        }
        if stats.crash_in_rename_window {
            c_crash_in_window.fetch_add(1, Ordering::Relaxed);
        }
        if stats.crash_after_commit {
            c_crash_after_commit.fetch_add(1, Ordering::Relaxed);
        }
        if stats.moved_parent_while_active {
            c_moved_parent_active.fetch_add(1, Ordering::Relaxed);
        }
        if stats.staged_tamper_while_active {
            c_tamper_staged_active.fetch_add(1, Ordering::Relaxed);
        }
        if stats.sigkill_while_locked {
            c_sigkill_locked.fetch_add(1, Ordering::Relaxed);
        }
    }

    let renamed = c_renamed_in_fuzz.load(Ordering::Relaxed);
    let two_file = c_two_file_completed.load(Ordering::Relaxed);
    let both = c_both_kerfs_committed.load(Ordering::Relaxed);
    let crash_win = c_crash_in_window.load(Ordering::Relaxed);
    let crash_after = c_crash_after_commit.load(Ordering::Relaxed);
    let moved_act = c_moved_parent_active.load(Ordering::Relaxed);
    let tamper_act = c_tamper_staged_active.load(Ordering::Relaxed);
    let kill_lock = c_sigkill_locked.load(Ordering::Relaxed);

    println!(
        "W4 10,000-schedule reach:\n  renamed_during_fuzz={renamed}\n  two_file_batch_completed={two_file}\n  both_kerfs_committed={both}\n  crash_in_rename_window={crash_win}\n  crash_after_commit={crash_after}\n  moved_parent_while_active={moved_act}\n  staged_tamper_while_active={tamper_act}\n  sigkill_while_locked={kill_lock}"
    );

    // W4 strict non-trivial coverage floors (every critical interaction must occur frequently!)
    assert!(
        renamed >= 3_000,
        "W4 floor failed: renamed_during_fuzz={renamed} < 3000"
    );
    assert!(
        two_file >= 400,
        "W4 floor failed: two_file_batch_completed={two_file} < 400"
    );
    assert!(
        both >= 1_000,
        "W4 floor failed: both_kerfs_committed={both} < 1000"
    );
    assert!(
        crash_win >= 250,
        "W4 floor failed: crash_in_rename_window={crash_win} < 250"
    );
    assert!(
        crash_after >= 1_000,
        "W4 floor failed: crash_after_commit={crash_after} < 1000"
    );
    assert!(
        moved_act >= 1_000,
        "W4 floor failed: moved_parent_while_active={moved_act} < 1000"
    );
    assert!(
        tamper_act >= 1_000,
        "W4 floor failed: staged_tamper_while_active={tamper_act} < 1000"
    );
    assert!(
        kill_lock >= 500,
        "W4 floor failed: sigkill_while_locked={kill_lock} < 500"
    );
}

/// Negative control proving the randomized schedule harness DOES kill `BaselineBuggy` rapidly!
#[test]
fn fuzz_harness_negative_control_kills_baseline_buggy() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strat = (
        scenario_strategy(),
        any::<bool>(),
        0u8..20,
        prop::collection::vec(fuzz_op_strategy(), 12..44),
    );
    let mut caught = 0usize;
    for _ in 0..400 {
        let (scenario, seed_pid_collision, warmup, ops) =
            strat.new_tree(&mut runner).unwrap().current();
        let (world, _) = run_fuzz_schedule(
            ProtocolConfig::baseline_buggy(),
            scenario,
            seed_pid_collision,
            warmup,
            &ops,
        );
        if !world.check_invariants(CheckOptions::default()).is_empty() {
            caught += 1;
        }
    }
    println!("W4 negative control: killed BaselineBuggy in {caught}/400 schedules");
    assert!(
        caught >= 50,
        "Randomized fuzz harness MUST catch BaselineBuggy repeatedly, caught only {caught}/400"
    );
}
