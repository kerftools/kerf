#![forbid(unsafe_code)]
//! Windows of the author's new generator, counted inside a run that is still going. The generator and
//! the world below are a copy of `proptest_schedules.rs`; only the counting is new.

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

/// Counted just before a move that changes something.
#[derive(Default)]
struct Reach {
    crash_between_rename_and_sync: bool,
    kill_between_rename_and_sync: bool,
    write_between_hash_and_rename: bool,
    save_between_look_and_rename: bool,
    parent_moved_between_walk_and_rename: bool,
    staged_changed_between_check_and_rename: bool,
    both_hold_the_same_path_open: bool,
    crash_when_all_runs_have_ended: bool,
}

impl Reach {
    fn apply(&mut self, w: &mut WorldState, act: &WorldAction) -> bool {
        let live = |r: &&KerfRun| !r.is_terminal();
        let on = |p: &str, f: &dyn Fn(&kerf_in_place_world::protocol::ActiveCommit) -> bool| {
            w.runs.iter().filter(live).any(|r| {
                r.active.as_ref().is_some_and(|a| {
                    let path = &r.prepared[a.file_idx].rel_path;
                    (p.is_empty() || path == p) && before_rename(r) && f(a)
                })
            })
        };
        let unsynced = |r: &&KerfRun| r.phase == Phase::Step8FlushDir;
        let mut hits = [false; 8];
        match act {
            WorldAction::SystemCrash(_) => {
                hits[0] = w.runs.iter().any(|r| unsynced(&r));
                hits[7] = w.runs.iter().all(|r| r.is_terminal());
            }
            WorldAction::SigkillKerf(i) => hits[1] = unsynced(&&w.runs[*i]),
            WorldAction::OutsideOverwrite { rel_path, .. } => {
                hits[2] = on(rel_path, &|a| a.step6_verified);
            }
            WorldAction::OutsideSaveByRename { rel_path, .. } => {
                hits[3] = on(rel_path, &|a| a.step6b_passed);
            }
            WorldAction::OutsideMoveParentOutOfRoot { .. } => {
                hits[4] = on("", &|a| a.step6c_passed)
            }
            WorldAction::OutsideSwapStaged { .. } | WorldAction::OutsideOverwriteStaged { .. } => {
                hits[5] = on("", &|a| a.step6d_passed);
            }
            _ => {}
        }
        let open: Vec<_> = w
            .runs
            .iter()
            .filter(live)
            .filter_map(|r| {
                let a = r.active.as_ref()?;
                a.verify_fd.map(|_| r.prepared[a.file_idx].rel_path.clone())
            })
            .collect();
        hits[6] = open.len() == 2 && open[0] == open[1];
        let changed = w.apply(act);
        if changed {
            for (flag, hit) in [
                &mut self.crash_between_rename_and_sync,
                &mut self.kill_between_rename_and_sync,
                &mut self.write_between_hash_and_rename,
                &mut self.save_between_look_and_rename,
                &mut self.parent_moved_between_walk_and_rename,
                &mut self.staged_changed_between_check_and_rename,
                &mut self.both_hold_the_same_path_open,
                &mut self.crash_when_all_runs_have_ended,
            ]
            .into_iter()
            .zip(hits)
            {
                *flag |= hit;
            }
        }
        changed
    }
}

fn before_rename(r: &KerfRun) -> bool {
    !matches!(r.phase, Phase::Step8FlushDir | Phase::Step9ReportAndClose)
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
    reach: Reach,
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
        let _ = stats.reach.apply(&mut world, &WorldAction::KerfStep(s % 2));
    }

    let any_active = |w: &WorldState| w.runs.iter().any(|r| r.active.is_some());

    for op in ops {
        match *op {
            FuzzOp::StepKerf(idx) => {
                let _ = stats
                    .reach
                    .apply(&mut world, &WorldAction::KerfStep(idx as usize));
            }
            FuzzOp::OutsideOverwrite { file, tag, flush } => {
                let path = match file % 3 {
                    0 => "sub/a.toml",
                    1 => "sub/b.toml",
                    _ => "sub/c.toml",
                };
                let bytes = format!("ext = {tag}\n").into_bytes();
                let _ = stats.reach.apply(
                    &mut world,
                    &WorldAction::OutsideOverwrite {
                        rel_path: path.into(),
                        bytes,
                        flush,
                    },
                );
            }
            FuzzOp::OutsideSaveByRename { file, tag, flush } => {
                let path = match file % 3 {
                    0 => "sub/a.toml",
                    1 => "sub/b.toml",
                    _ => "sub/c.toml",
                };
                let bytes = format!("ren = {tag}\n").into_bytes();
                let _ = stats.reach.apply(
                    &mut world,
                    &WorldAction::OutsideSaveByRename {
                        rel_path: path.into(),
                        bytes,
                        flush,
                    },
                );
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
                    if stats.reach.apply(&mut world, &act) && was_active {
                        stats.staged_tamper_while_active = true;
                    }
                }
            }
            FuzzOp::OutsideMoveParent => {
                let was_active = any_active(&world);
                if stats.reach.apply(
                    &mut world,
                    &WorldAction::OutsideMoveParentOutOfRoot {
                        sub_name: "sub".into(),
                        recreate_leaf: Some(("a.toml".into(), b"a = 0\n".to_vec())),
                    },
                ) && was_active
                {
                    stats.moved_parent_while_active = true;
                }
            }
            FuzzOp::OutsideSymlinkLeaf => {
                let _ = stats.reach.apply(
                    &mut world,
                    &WorldAction::OutsideReplaceWithSymlink {
                        rel_path: "sub/b.toml".into(),
                        target: "/etc/passwd".into(),
                    },
                );
            }
            FuzzOp::Sigkill(idx) => {
                let run_idx = idx as usize;
                let held_lock = world
                    .runs
                    .get(run_idx)
                    .is_some_and(|r| world.fs.locks_held_by(r.actor()) > 0);
                if stats
                    .reach
                    .apply(&mut world, &WorldAction::SigkillKerf(run_idx))
                    && held_lock
                {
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
                if stats
                    .reach
                    .apply(&mut world, &WorldAction::SystemCrash(policy))
                {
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
            let _ = stats.reach.apply(&mut world, &WorldAction::KerfStep(idx));
        }
    }

    stats.two_file_batch_completed = world
        .runs
        .iter()
        .any(|r| r.phase == Phase::Finished && r.batch.len() >= 2 && r.commits.len() == 2);
    stats.both_kerfs_committed = world.runs.iter().filter(|r| !r.commits.is_empty()).count() == 2;

    (world, stats)
}

#[test]
fn measure_the_windows_of_the_new_generator() {
    for (name, cfg, n, warm, len) in [
        (
            "repaired",
            ProtocolConfig::repaired(),
            10_000,
            0u8..34,
            12..48,
        ),
        (
            "baseline",
            ProtocolConfig::baseline_buggy(),
            400,
            0u8..20,
            12..44,
        ),
    ] {
        let mut runner = proptest::test_runner::TestRunner::deterministic();
        let strat = (
            scenario_strategy(),
            any::<bool>(),
            warm,
            prop::collection::vec(fuzz_op_strategy(), len),
        );
        let mut c = std::collections::BTreeMap::<String, usize>::new();
        for _ in 0..n {
            let (scenario, leftover, warmup, ops) = strat.new_tree(&mut runner).unwrap().current();
            let (w, s) = run_fuzz_schedule(cfg, scenario, leftover, warmup, &ops);
            let r = &s.reach;
            let mut add = |k: &str, yes: bool| *c.entry(k.into()).or_default() += usize::from(yes);
            add(
                "crash, a run between step 7 and its sync",
                r.crash_between_rename_and_sync,
            );
            add(
                "kill, between step 7 and its sync",
                r.kill_between_rename_and_sync,
            );
            add(
                "write between step 6 and 7",
                r.write_between_hash_and_rename,
            );
            add(
                "save by rename between 6b and 7",
                r.save_between_look_and_rename,
            );
            add(
                "parent moved between 6c and 7",
                r.parent_moved_between_walk_and_rename,
            );
            add(
                "staged changed between 6d and 7",
                r.staged_changed_between_check_and_rename,
            );
            add(
                "both runs hold one path open",
                r.both_hold_the_same_path_open,
            );
            add(
                "crash when every run has ended",
                r.crash_when_all_runs_have_ended,
            );
            add("author's crash_in_rename_window", s.crash_in_rename_window);
            let bad = w.check_invariants(CheckOptions::default());
            let commits: usize = w.runs.iter().map(|r| r.commits.len()).sum();
            add("fails a statement", !bad.is_empty());
            add("silent, no rename happened", bad.is_empty() && commits == 0);
            add("silent, one or more renames", bad.is_empty() && commits > 0);
            let stmts: std::collections::BTreeSet<u8> = bad.iter().map(|v| v.statement).collect();
            for s in stmts {
                add(&format!("  fails statement {s}"), true);
            }
        }
        println!("{name}, {n} schedules");
        for (k, v) in c {
            println!("{v:6}  {k}");
        }
    }
}
