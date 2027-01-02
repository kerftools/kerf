#![forbid(unsafe_code)]

//! How much the 10,000 random schedules of `proptest_schedules.rs` reached at the first attack. The
//! generator and the world below are a copy of that file as it was then; only the counting is new.
//! `attack_windows.rs` measures the generator that took its place.

use kerf_in_place_world::memfs::{CrashPolicy, MemFs};
use kerf_in_place_world::protocol::{BatchTarget, KerfRun, ProtocolConfig};
use kerf_in_place_world::wire::sha256_hex;
use kerf_in_place_world::world::{WorldAction, WorldState};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

#[derive(Clone, Debug)]
enum FuzzOp {
    StepKerf(u8),
    OutsideOverwrite { file: u8, tag: u8, flush: bool },
    OutsideSaveByRename { file: u8, tag: u8, flush: bool },
    OutsideTamperStaged { swap: bool },
    OutsideMoveParent,
    OutsideSymlinkLeaf,
    Sigkill(u8),
    Crash(u8),
}

fn fuzz_op_strategy() -> impl Strategy<Value = FuzzOp> {
    prop_oneof![
        24 => (0u8..2).prop_map(FuzzOp::StepKerf),
        2 => (0u8..2, 0u8..4, any::<bool>()).prop_map(|(file, tag, flush)| {
            FuzzOp::OutsideOverwrite { file, tag, flush }
        }),
        2 => (0u8..2, 0u8..4, any::<bool>()).prop_map(|(file, tag, flush)| {
            FuzzOp::OutsideSaveByRename { file, tag, flush }
        }),
        2 => any::<bool>().prop_map(|swap| FuzzOp::OutsideTamperStaged { swap }),
        2 => Just(FuzzOp::OutsideMoveParent),
        1 => Just(FuzzOp::OutsideSymlinkLeaf),
        1 => (0u8..2).prop_map(FuzzOp::Sigkill),
        1 => (0u8..3).prop_map(FuzzOp::Crash),
    ]
}

fn build_world(
    cfg: ProtocolConfig,
    include_hashless: bool,
    seed_pid_collision: bool,
) -> WorldState {
    let mut fs = MemFs::new();
    let a0 = b"a = 0\n";
    let b0 = b"b = 0\n";
    fs.seed_file_in_root("sub/a.toml", a0, 0o644).unwrap();
    fs.seed_file_in_root("sub/b.toml", b0, 0o644).unwrap();
    if seed_pid_collision {
        // Seed a leftover from another container with matching PID 101 (#31)
        fs.seed_leftover_in_root("sub", ".kerf-tmp-101-0", b"stale leftover")
            .unwrap();
    }

    let ha = sha256_hex(a0);
    let hb = sha256_hex(b0);

    let run1 = KerfRun::new(
        1,
        101,
        cfg,
        vec![
            BatchTarget {
                rel_path: "sub/a.toml".into(),
                expected_sha256: if include_hashless {
                    None
                } else {
                    Some(ha.clone())
                },
                new_bytes: b"a = 1\n".to_vec(),
            },
            BatchTarget {
                rel_path: "sub/b.toml".into(),
                expected_sha256: Some(hb.clone()),
                new_bytes: b"b = 1\n".to_vec(),
            },
        ],
    );
    let run2 = KerfRun::new(
        2,
        102,
        cfg,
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
    );
    WorldState::new(fs, vec![run1, run2])
}

/// What one schedule did. Actions that changed nothing are left out of the trace.
#[derive(Default)]
struct Seen {
    trace: Vec<WorldAction>,
    drain: bool,
    commits_before_drain: usize,
    crash_in_window: bool,
    crash_after_commit: bool,
}

impl Seen {
    fn apply(&mut self, world: &mut WorldState, act: &WorldAction) {
        let in_window = world
            .path_tracks
            .values()
            .any(|t| t.kerf_rename_window.is_some());
        let committed = world.runs.iter().any(|r| !r.commits.is_empty());
        let before = world.clone();
        if world.apply(act) && *world != before {
            if matches!(act, WorldAction::SystemCrash(_)) {
                self.crash_in_window |= in_window;
                self.crash_after_commit |= committed;
            }
            self.trace.push(act.clone());
        }
        if !self.drain {
            self.commits_before_drain = world.runs.iter().map(|r| r.commits.len()).sum();
        }
    }
}

fn run_fuzz_schedule(
    cfg: ProtocolConfig,
    include_hashless: bool,
    seed_pid_collision: bool,
    ops: &[FuzzOp],
    seen: &mut Seen,
) -> WorldState {
    let mut world = build_world(cfg, include_hashless, seed_pid_collision);
    for op in ops {
        match *op {
            FuzzOp::StepKerf(idx) => {
                seen.apply(&mut world, &WorldAction::KerfStep(idx as usize));
            }
            FuzzOp::OutsideOverwrite { file, tag, flush } => {
                let path = if file == 0 {
                    "sub/a.toml"
                } else {
                    "sub/b.toml"
                };
                let bytes = format!("ext = {tag}\n").into_bytes();
                seen.apply(
                    &mut world,
                    &WorldAction::OutsideOverwrite {
                        rel_path: path.into(),
                        bytes,
                        flush,
                    },
                );
            }
            FuzzOp::OutsideSaveByRename { file, tag, flush } => {
                let path = if file == 0 {
                    "sub/a.toml"
                } else {
                    "sub/b.toml"
                };
                let bytes = format!("ren = {tag}\n").into_bytes();
                seen.apply(
                    &mut world,
                    &WorldAction::OutsideSaveByRename {
                        rel_path: path.into(),
                        bytes,
                        flush,
                    },
                );
            }
            FuzzOp::OutsideTamperStaged { swap } => {
                // Find any live staged temp file inside sub/ and tamper with it
                let staged = world.fs.list_staged_names("sub");
                if let Some(name) = staged.into_iter().find(|n| n != ".kerf-tmp-101-0") {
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
                    seen.apply(&mut world, &act);
                }
            }
            FuzzOp::OutsideMoveParent => {
                seen.apply(
                    &mut world,
                    &WorldAction::OutsideMoveParentOutOfRoot {
                        sub_name: "sub".into(),
                        recreate_leaf: Some(("a.toml".into(), b"a = 0\n".to_vec())),
                    },
                );
            }
            FuzzOp::OutsideSymlinkLeaf => {
                seen.apply(
                    &mut world,
                    &WorldAction::OutsideReplaceWithSymlink {
                        rel_path: "sub/b.toml".into(),
                        target: "/etc/passwd".into(),
                    },
                );
            }
            FuzzOp::Sigkill(idx) => {
                seen.apply(&mut world, &WorldAction::SigkillKerf(idx as usize));
            }
            FuzzOp::Crash(kind) => {
                let policy = match kind % 3 {
                    0 => CrashPolicy::DropAllUnflushed,
                    1 => CrashPolicy::KeepAllUnflushed,
                    _ => CrashPolicy::KeepFilesDropDirs,
                };
                seen.apply(&mut world, &WorldAction::SystemCrash(policy));
            }
        }
    }
    seen.drain = true;
    // Drain remaining non-killed runs to termination so lock-release invariant always fires!
    for idx in 0..world.runs.len() {
        for _ in 0..60 {
            if world.runs[idx].is_terminal() {
                break;
            }
            seen.apply(&mut world, &WorldAction::KerfStep(idx));
        }
    }
    world
}

#[test]
fn measure_what_the_ten_thousand_schedules_reach() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strat = (
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(fuzz_op_strategy(), 1..40),
    );
    let mut raw = std::collections::BTreeSet::new();
    let mut effective = std::collections::BTreeSet::new();
    let mut n = std::collections::BTreeMap::<&str, usize>::new();
    for _ in 0..10_000 {
        let (hashless, leftover, ops) = strat.new_tree(&mut runner).unwrap().current();
        let mut seen = Seen::default();
        let w = run_fuzz_schedule(
            ProtocolConfig::repaired(),
            hashless,
            leftover,
            &ops,
            &mut seen,
        );
        raw.insert(format!("{hashless}{leftover}{ops:?}"));
        effective.insert(format!("{hashless}{leftover}{:?}", seen.trace));
        let commits: usize = w.runs.iter().map(|r| r.commits.len()).sum();
        let both = w.runs.iter().filter(|r| !r.commits.is_empty()).count() == 2;
        let mut count = |k, yes: bool| *n.entry(k).or_default() += usize::from(yes);
        count("first Kerf refused at step 0 (no hash)", hashless);
        count("no rename by any Kerf", commits == 0);
        count(
            "a rename while the random part runs",
            seen.commits_before_drain > 0,
        );
        count(
            "a batch of two renamed",
            w.runs.iter().any(|r| r.commits.len() == 2),
        );
        count("both Kerfs renamed something", both);
        count("crash after a rename", seen.crash_after_commit);
        count("crash between step 7 and step 9", seen.crash_in_window);
    }
    println!(
        "distinct: {} as drawn, {} as run",
        raw.len(),
        effective.len()
    );
    for (k, v) in n {
        println!("{v:6}  {k}");
    }
}
