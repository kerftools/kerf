#![forbid(unsafe_code)]

//! High-throughput `proptest` randomized long-schedule fuzzer (10,000+ schedules in < 2s).
//!
//! Interleaves 2-file Kerf batches, concurrent Kerfs, outside editors, `saveByRename`,
//! staged `.kerf-tmp-*` tampering, moved parent directories, symlinks, `SIGKILL`, and
//! `SystemCrash` under all crash policies.

use kerf_in_place_world::memfs::{CrashPolicy, MemFs};
use kerf_in_place_world::protocol::{BatchTarget, KerfRun, ProtocolConfig};
use kerf_in_place_world::wire::sha256_hex;
use kerf_in_place_world::world::{CheckOptions, WorldAction, WorldState};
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

fn run_fuzz_schedule(
    cfg: ProtocolConfig,
    include_hashless: bool,
    seed_pid_collision: bool,
    ops: &[FuzzOp],
) -> WorldState {
    let mut world = build_world(cfg, include_hashless, seed_pid_collision);
    for op in ops {
        match *op {
            FuzzOp::StepKerf(idx) => {
                let _ = world.apply(&WorldAction::KerfStep(idx as usize));
            }
            FuzzOp::OutsideOverwrite { file, tag, flush } => {
                let path = if file == 0 {
                    "sub/a.toml"
                } else {
                    "sub/b.toml"
                };
                let bytes = format!("ext = {tag}\n").into_bytes();
                let _ = world.apply(&WorldAction::OutsideOverwrite {
                    rel_path: path.into(),
                    bytes,
                    flush,
                });
            }
            FuzzOp::OutsideSaveByRename { file, tag, flush } => {
                let path = if file == 0 {
                    "sub/a.toml"
                } else {
                    "sub/b.toml"
                };
                let bytes = format!("ren = {tag}\n").into_bytes();
                let _ = world.apply(&WorldAction::OutsideSaveByRename {
                    rel_path: path.into(),
                    bytes,
                    flush,
                });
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
                    let _ = world.apply(&act);
                }
            }
            FuzzOp::OutsideMoveParent => {
                let _ = world.apply(&WorldAction::OutsideMoveParentOutOfRoot {
                    sub_name: "sub".into(),
                    recreate_leaf: Some(("a.toml".into(), b"a = 0\n".to_vec())),
                });
            }
            FuzzOp::OutsideSymlinkLeaf => {
                let _ = world.apply(&WorldAction::OutsideReplaceWithSymlink {
                    rel_path: "sub/b.toml".into(),
                    target: "/etc/passwd".into(),
                });
            }
            FuzzOp::Sigkill(idx) => {
                let _ = world.apply(&WorldAction::SigkillKerf(idx as usize));
            }
            FuzzOp::Crash(kind) => {
                let policy = match kind % 3 {
                    0 => CrashPolicy::DropAllUnflushed,
                    1 => CrashPolicy::KeepAllUnflushed,
                    _ => CrashPolicy::KeepFilesDropDirs,
                };
                let _ = world.apply(&WorldAction::SystemCrash(policy));
            }
        }
    }
    // Drain remaining non-killed runs to termination so lock-release invariant always fires!
    for idx in 0..world.runs.len() {
        for _ in 0..60 {
            if world.runs[idx].is_terminal() {
                break;
            }
            let _ = world.apply(&WorldAction::KerfStep(idx));
        }
    }
    world
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 10_000,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// 10,000 randomized hostile schedules over 2-file batches & 2 concurrent Kerfs:
    /// Repaired protocol MUST have ZERO invariant violations across Statements 1..11!
    #[test]
    fn proptest_10k_hostile_schedules_repaired_zero_violations(
        include_hashless in any::<bool>(),
        seed_pid_collision in any::<bool>(),
        ops in prop::collection::vec(fuzz_op_strategy(), 1..40),
    ) {
        let world = run_fuzz_schedule(
            ProtocolConfig::repaired(),
            include_hashless,
            seed_pid_collision,
            &ops,
        );
        let violations = world.check_invariants(CheckOptions::default());
        prop_assert!(
            violations.is_empty(),
            "Repaired violated invariant(s): {violations:?}"
        );
        // Every run must have reached a terminal state and hold 0 locks!
        for run in &world.runs {
            prop_assert!(run.is_terminal(), "Run {} failed to terminate: {:?}", run.id, run.phase);
        }
        prop_assert_eq!(world.fs.total_flocks_held(), 0);
    }
}

/// Negative control proving the randomized schedule harness DOES kill `BaselineBuggy` rapidly!
#[test]
fn fuzz_harness_negative_control_kills_baseline_buggy() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strat = (
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(fuzz_op_strategy(), 15..45),
    );
    let mut caught = 0usize;
    for _ in 0..400 {
        let (include_hashless, seed_pid_collision, ops) =
            strat.new_tree(&mut runner).unwrap().current();
        let world = run_fuzz_schedule(
            ProtocolConfig::baseline_buggy(),
            include_hashless,
            seed_pid_collision,
            &ops,
        );
        if !world.check_invariants(CheckOptions::default()).is_empty() {
            caught += 1;
        }
    }
    assert!(
        caught >= 20,
        "Randomized fuzz harness MUST catch BaselineBuggy repeatedly, caught only {caught}/400"
    );
}
