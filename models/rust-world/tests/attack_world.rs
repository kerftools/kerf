#![forbid(unsafe_code)]
//! Attacks on the world itself. Each `hole_*` test passes while the hole is there: it asserts what
//! the world does today and says in its message what a believable world would do instead.

use kerf_in_place_world::explorer::{
    AdversaryBudget, ExplorationReport, drive_run_to_terminal, explore_bfs, explore_dfs,
    observe_froe_fact_from_crash_cuts,
};
use kerf_in_place_world::memfs::{ActorId, CrashPolicy, MemFs};
use kerf_in_place_world::protocol::{BatchTarget, KerfRun, Phase, ProtocolConfig};
use kerf_in_place_world::wire::{PortError, sha256_hex};
use kerf_in_place_world::world::{CheckOptions, WorldAction, WorldState};

fn target(path: &str, old: &[u8], new: &[u8]) -> BatchTarget {
    BatchTarget {
        rel_path: path.into(),
        expected_sha256: Some(sha256_hex(old)),
        new_bytes: new.to_vec(),
    }
}

fn one(path: &str, cfg: ProtocolConfig) -> WorldState {
    let mut fs = MemFs::new();
    fs.seed_file_in_root(path, b"v = 0\n", 0o644).unwrap();
    let batch = vec![target(path, b"v = 0\n", b"v = 1\n")];
    WorldState::new(fs, vec![KerfRun::new(1, 100, cfg, batch)])
}

fn two_kerfs(cfg: ProtocolConfig) -> WorldState {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
    fs.seed_file_in_root("other.toml", b"o = 0\n", 0o644)
        .unwrap();
    WorldState::new(
        fs,
        vec![
            KerfRun::new(1, 101, cfg, vec![target("t.toml", b"v = 0\n", b"v = 1\n")]),
            KerfRun::new(2, 102, cfg, vec![target("t.toml", b"v = 0\n", b"v = 2\n")]),
        ],
    )
}

fn run_until(w: &mut WorldState, idx: usize, phase: Phase) {
    while w.runs[idx].phase != phase {
        assert!(
            w.apply(&WorldAction::KerfStep(idx)),
            "stuck before {phase:?}"
        );
    }
}

/// Statement 8 is measured across step 7 only. Step 2 writes too.
#[test]
fn hole_repaired_kerf_leaves_a_file_outside_the_root_and_no_statement_sees_it() {
    let mut w = one("sub/t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step2CreateStaged);
    assert!(w.apply(&WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
    }));
    let before = w.fs.snapshot_outside_tree();
    run_until(&mut w, 0, Phase::Step4OpenLeafForVerify);
    assert!(w.apply(&WorldAction::SigkillKerf(0)));
    let after = w.fs.snapshot_outside_tree();
    println!("outside before {before:?}\noutside after  {after:?}");
    assert_ne!(
        before, after,
        "the whole new contents now lie outside the root"
    );
    assert!(
        w.check_invariants(CheckOptions {
            enforce_d3a: true,
            allow_posix_final_gap: false
        })
        .is_empty(),
        "statement 8 (nothing outside the root changes) should be reported here"
    );
}

/// Statement 3 has a waiver for the whole world: any outside write to any path, for ever.
#[test]
fn hole_statement_3_is_switched_off_by_an_edit_of_an_unrelated_file() {
    let replay_1 = |touch_other: bool| {
        let mut w = two_kerfs(ProtocolConfig::baseline_buggy());
        if touch_other {
            assert!(w.apply(&WorldAction::OutsideOverwrite {
                rel_path: "other.toml".into(),
                bytes: b"o = 1\n".to_vec(),
                flush: true,
            }));
        }
        run_until(&mut w, 0, Phase::Step5Flock);
        run_until(&mut w, 1, Phase::Step5Flock);
        drive_run_to_terminal(&mut w, 0, 40).unwrap();
        drive_run_to_terminal(&mut w, 1, 40).unwrap();
        w.check_invariants(CheckOptions::default())
            .iter()
            .any(|v| v.statement == 3)
    };
    assert!(
        replay_1(false),
        "statement 3 is seen when nobody else is there"
    );
    assert!(
        !replay_1(true),
        "statement 3 should still be reported when another path was edited"
    );
}

/// The search does not know statements 10 and 11: a run that can never move is a leaf like any other.
#[test]
fn hole_the_search_passes_a_kerf_that_can_never_rename() {
    let mut cfg = ProtocolConfig::repaired();
    cfg.mutant_dead_replace = true;
    for explore in [explore_bfs, explore_dfs] {
        let r = explore(
            two_kerfs(cfg),
            &AdversaryBudget::default(),
            CheckOptions::default(),
            60,
            1_000_000,
        );
        println!(
            "dead rename: states={} finished={} counterexample={:?}",
            r.states_visited, r.terminal_runs_completed, r.counterexample
        );
        assert!(r.counterexample.is_none());
        assert_eq!(r.terminal_runs_completed, 0, "no Kerf ever finished");
    }
}

/// A search that stops at a bound says "no counterexample" in the same words as one that finished.
#[test]
fn hole_a_search_cut_off_at_its_bound_reports_no_counterexample() {
    for (depth, states) in [(0, 1_000_000), (1, 1_000_000), (60, 0), (60, 1)] {
        let r = explore_bfs(
            two_kerfs(ProtocolConfig::baseline_buggy()),
            &AdversaryBudget::default(),
            CheckOptions::default(),
            depth,
            states,
        );
        println!(
            "baseline depth={depth} max_states={states}: visited={} counterexample={}",
            r.states_visited,
            r.counterexample.is_some()
        );
        assert!(r.counterexample.is_none());
    }
}

/// What the author's two searches of the repaired protocol cover, against the same searches unbounded.
#[test]
fn measure_how_much_of_the_space_the_searches_cover() {
    let two_file = || {
        let mut fs = MemFs::new();
        fs.seed_file_in_root("a.toml", b"a = 0\n", 0o644).unwrap();
        fs.seed_file_in_root("b.toml", b"b = 0\n", 0o644).unwrap();
        let cfg = ProtocolConfig::repaired();
        WorldState::new(
            fs,
            vec![
                KerfRun::new(
                    1,
                    101,
                    cfg,
                    vec![
                        target("a.toml", b"a = 0\n", b"a = 1\n"),
                        target("b.toml", b"b = 0\n", b"b = 1\n"),
                    ],
                ),
                KerfRun::new(2, 102, cfg, vec![target("b.toml", b"b = 0\n", b"b = 2\n")]),
            ],
        )
    };
    let outside = AdversaryBudget {
        outside_actions: vec![WorldAction::OutsideSaveByRename {
            rel_path: "a.toml".into(),
            bytes: b"a = OUT\n".to_vec(),
            flush: true,
        }],
        max_adversary_moves: 1,
        ..AdversaryBudget::default()
    };
    let none = AdversaryBudget::default();
    for (name, r) in [
        (
            "bfs two kerfs, as in the test (30000)",
            explore_bfs(
                two_kerfs(ProtocolConfig::repaired()),
                &none,
                CheckOptions::default(),
                45,
                30_000,
            ),
        ),
        (
            "bfs two kerfs, no bound",
            explore_bfs(
                two_kerfs(ProtocolConfig::repaired()),
                &none,
                CheckOptions::default(),
                1000,
                5_000_000,
            ),
        ),
        (
            "dfs two files, as in the test (15000)",
            explore_dfs(two_file(), &outside, CheckOptions::default(), 50, 15_000),
        ),
        (
            "dfs two files, 400000",
            explore_dfs(two_file(), &outside, CheckOptions::default(), 1000, 400_000),
        ),
    ] {
        println!(
            "{name}: visited={} depth={} batches={} counterexample={:?}",
            r.states_visited,
            r.max_depth_reached,
            r.multi_file_batches_completed,
            r.counterexample.map(|c| c.format_trace())
        );
    }
}

/// No search in the author's tests switches crash or kill on. Here they are on.
#[test]
fn measure_repaired_with_crash_and_kill_in_the_search() {
    let w = two_kerfs(ProtocolConfig::repaired());
    let over = |bytes: &[u8], flush| WorldAction::OutsideOverwrite {
        rel_path: "t.toml".into(),
        bytes: bytes.to_vec(),
        flush,
    };
    let ren = |bytes: &[u8], flush| WorldAction::OutsideSaveByRename {
        rel_path: "t.toml".into(),
        bytes: bytes.to_vec(),
        flush,
    };
    let crash = |p| WorldAction::SystemCrash(p);
    let budget = AdversaryBudget {
        outside_actions: vec![
            over(b"x = 1\n", false),
            ren(b"x = 2\n", false),
            ren(b"v = 0\n", false),
            WorldAction::OutsideRemove {
                rel_path: "t.toml".into(),
                flush: false,
            },
            crash(CrashPolicy::KeepAllUnflushed),
            crash(CrashPolicy::KeepFilesDropDirs),
        ],
        allow_sigkill: true,
        allow_crash_drop_unflushed: true,
        allow_all_crash_policies: false,
        check_post_leaf_recovery: false,
        max_adversary_moves: 2,
    };
    let r = explore_bfs(w, &budget, CheckOptions::default(), 60, 150_000);
    println!(
        "repaired, crash+kill+unflushed writers: visited={} depth={} counterexample={}",
        r.states_visited,
        r.max_depth_reached,
        r.counterexample.map_or("none".into(), |c| c.format_trace())
    );
}

/// Names are made unique by `KerfRun::id`, which the test hands out. A real Kerf has no such number.
#[test]
fn hole_leftovers_block_later_kerfs_when_the_id_is_not_given_by_the_test() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
    let kerf = || {
        // A container: same process number, same counter, and nothing else to tell runs apart.
        KerfRun::new(
            1,
            7,
            ProtocolConfig::repaired(),
            vec![target("t.toml", b"v = 0\n", b"v = 1\n")],
        )
    };
    let mut w = WorldState::new(fs, vec![]);
    for n in 0..8 {
        w.runs.push(kerf());
        run_until(&mut w, n, Phase::Step4OpenLeafForVerify);
        assert!(w.apply(&WorldAction::SigkillKerf(n)));
    }
    for n in 8..11 {
        w.runs.push(kerf());
        drive_run_to_terminal(&mut w, n, 60).unwrap();
        assert_eq!(
            w.runs[n].phase,
            Phase::Refused(PortError::E0101IoError),
            "every later run is refused for ever"
        );
    }
    println!("leftovers: {:?}", w.fs.list_staged_names(""));
    assert!(
        w.check_invariants(CheckOptions::default()).is_empty(),
        "statement 12 is no invariant of the world, so no search can report this"
    );
}

/// Step 6d sees that the staged name is another program's file, and then the refusal deletes that file.
#[test]
fn hole_the_repaired_refusal_deletes_another_programs_file() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step6dStagedRecheck);
    let name = w.runs[0]
        .active
        .as_ref()
        .unwrap()
        .staged_name
        .clone()
        .unwrap();
    assert!(w.apply(&WorldAction::OutsideSwapStaged {
        parent_rel: String::new(),
        staged_name: name.clone(),
        foreign_bytes: b"only copy\n".to_vec(),
    }));
    drive_run_to_terminal(&mut w, 0, 20).unwrap();
    assert_eq!(
        w.runs[0].phase,
        Phase::Refused(PortError::StagedFileTampered)
    );
    assert_eq!(
        w.fs.read_live_in_root(&name),
        None,
        "the foreign file is gone"
    );
    assert!(w.check_invariants(CheckOptions::default()).is_empty());
}

/// Crash: what it can show. All or nothing for the whole disk, one of three policies.
#[test]
fn crash_loses_unsynced_data_and_undoes_an_unsynced_rename() {
    let k = ActorId::Kerf(1);
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t", b"old", 0o644).unwrap();
    let d = fs.open_root(k);
    let s = fs.create_excl_nofollow(k, d, "s", 0o600).unwrap();
    fs.write_all_and_chmod(s, b"new", 0o644, true).unwrap();
    fs.fsync_file(s, true).unwrap();
    fs.renameat(d, "s", d, "t").unwrap();
    let mut undone = fs.clone();
    undone.system_crash(CrashPolicy::DropAllUnflushed);
    assert_eq!(
        undone.read_live_in_root("t").unwrap(),
        b"old",
        "rename undone"
    );
    let mut over = fs.clone();
    over.outside_overwrite_in_root("t", b"unsynced", false)
        .unwrap();
    over.fsync_dir(d, true).unwrap();
    over.system_crash(CrashPolicy::DropAllUnflushed);
    assert_eq!(
        over.read_live_in_root("t").unwrap(),
        b"new",
        "unsynced data lost"
    );
}

/// The classic empty file after a crash: the rename reached the disk, the contents did not.
/// And a torn write, and one of two directories kept. No policy gives any of them.
#[test]
fn hole_no_crash_keeps_a_rename_and_loses_the_contents_or_tears_a_write() {
    let k = ActorId::Kerf(1);
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t", b"old", 0o644).unwrap();
    let d = fs.open_root(k);
    let s = fs.create_excl_nofollow(k, d, "s", 0o600).unwrap();
    fs.write_all_and_chmod(s, b"new", 0o644, true).unwrap(); // no fsync of the staged file
    fs.renameat(d, "s", d, "t").unwrap();
    for p in [
        CrashPolicy::DropAllUnflushed,
        CrashPolicy::KeepAllUnflushed,
        CrashPolicy::KeepFilesDropDirs,
    ] {
        let mut c = fs.clone();
        c.system_crash(p);
        let got = c.read_live_in_root("t").unwrap();
        println!("{p:?}: {:?}", String::from_utf8_lossy(&got));
        assert!(
            got == b"old" || got == b"new",
            "a real disk may also give an empty or a partial file here"
        );
    }
}

/// The mode is carried along and never checked.
#[test]
fn hole_no_statement_is_about_the_mode() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step3WriteAndFlushStaged);
    w.runs[0].prepared[0].step1_mode = 0o777;
    drive_run_to_terminal(&mut w, 0, 30).unwrap();
    assert_eq!(w.runs[0].phase, Phase::Finished);
    assert!(w.check_invariants(CheckOptions::default()).is_empty());
}

/// `observed_writes` is what the run says of itself, not what changed on the disk.
#[test]
fn hole_froe_writes_are_read_from_the_report_and_not_from_the_disk() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    w.fs.faults.fail_dir_fsync_eio = true; // renamed, visible, reported as "durability unknown"
    let fact = observe_froe_fact_from_crash_cuts("v", &w, "e");
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    assert_eq!(w.fs.read_live_in_root("t.toml").unwrap(), b"v = 1\n");
    println!("{}", fact.to_jsonl_line());
    assert!(
        fact.observed_writes.is_empty(),
        "the file changed and the fact says nothing was written"
    );
}

// Schedules that the author's tests lack. They hold for `repaired()`; each goes red for one fault
// that all 29 tests let pass when it is planted in `protocol.rs`.

/// Red when step 6a syncs only the directory and not the locked file.
#[test]
fn schedule_old_file_was_never_synced_and_a_crash_follows_the_rename() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"older\n", 0o644).unwrap();
    fs.outside_overwrite_in_root("t.toml", b"v = 0\n", false)
        .unwrap();
    let batch = vec![target("t.toml", b"v = 0\n", b"v = 1\n")];
    let mut w = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    run_until(&mut w, 0, Phase::Step8FlushDir);
    assert!(w.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed)));
    assert_eq!(
        w.check_invariants(CheckOptions::default()),
        vec![],
        "neither the old file nor the new one"
    );
}

/// Red when the error of step 7 is ignored: `written: true` for a file that was not replaced.
#[test]
fn schedule_the_rename_fails() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    w.fs.faults.fail_rename_eio = true;
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    assert!(w.runs[0].reports.iter().all(|r| !r.written));
}

/// Red when step 6c lets a symbolic link on the way pass.
#[test]
fn schedule_the_parent_becomes_a_link_before_the_rename() {
    let mut w = one("sub/t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step6cRootRecheck);
    assert!(w.apply(&WorldAction::OutsideReplaceWithSymlink {
        rel_path: "sub".into(),
        target: "/elsewhere".into(),
    }));
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    assert!(w.runs[0].reports.iter().all(|r| !r.written));
}

/// Red when the mode of the old file is not kept.
#[test]
fn schedule_the_mode_is_kept() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    let d = w.fs.open_root(ActorId::Outside(1));
    let f =
        w.fs.openat_file_nofollow(ActorId::Outside(1), d, "t.toml")
            .unwrap();
    assert_eq!(w.fs.fstat(f).unwrap().1, 0o644);
}

/// Red when `carry_file_id` is off: the repair of #34 inside the protocol.
#[test]
fn schedule_same_bytes_in_another_file_after_step_1() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step2CreateStaged);
    assert!(w.apply(&WorldAction::OutsideSaveByRename {
        rel_path: "t.toml".into(),
        bytes: b"v = 0\n".to_vec(),
        flush: true,
    }));
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    assert_eq!(
        w.runs[0].phase,
        Phase::Refused(PortError::E0501StaleOrContended)
    );
}

/// One Kerf, every writer, kill and the three crashes at every step, up to three moves.
/// With the symbolic link among the moves the *repaired* protocol fails statement 4, and wrongly:
/// the outsider took the directory away after the rename, and the world blames Kerf for it.
#[test]
fn hole_the_repaired_protocol_gets_a_false_counterexample_when_everything_is_switched_on() {
    let r = search_one_kerf(true);
    let c = r.counterexample.expect("the false alarm is still there");
    println!("{}", c.format_trace());
    assert_eq!(c.violation.statement, 4);
}

#[test]
fn measure_one_repaired_kerf_with_everything_but_the_link() {
    let r = search_one_kerf(false);
    println!(
        "one Kerf: visited={} depth={} counterexample={}",
        r.states_visited,
        r.max_depth_reached,
        r.counterexample.map_or("none".into(), |c| c.format_trace())
    );
}

fn search_one_kerf(with_link: bool) -> ExplorationReport {
    let p = || "sub/t.toml".to_string();
    let mut budget = AdversaryBudget {
        outside_actions: vec![
            WorldAction::OutsideOverwrite {
                rel_path: p(),
                bytes: b"x = 1\n".to_vec(),
                flush: false,
            },
            WorldAction::OutsideSaveByRename {
                rel_path: p(),
                bytes: b"x = 2\n".to_vec(),
                flush: false,
            },
            WorldAction::OutsideSaveByRename {
                rel_path: p(),
                bytes: b"v = 0\n".to_vec(),
                flush: false,
            },
            WorldAction::OutsideRemove {
                rel_path: p(),
                flush: false,
            },
            WorldAction::OutsideMoveParentOutOfRoot {
                sub_name: "sub".into(),
                recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
            },
            WorldAction::SystemCrash(CrashPolicy::KeepAllUnflushed),
            WorldAction::SystemCrash(CrashPolicy::KeepFilesDropDirs),
        ],
        allow_sigkill: true,
        allow_crash_drop_unflushed: true,
        allow_all_crash_policies: false,
        check_post_leaf_recovery: false,
        max_adversary_moves: 3,
    };
    if with_link {
        budget
            .outside_actions
            .push(WorldAction::OutsideReplaceWithSymlink {
                rel_path: "sub".into(),
                target: "x".into(),
            });
    }
    explore_bfs(
        one("sub/t.toml", ProtocolConfig::repaired()),
        &budget,
        CheckOptions::default(),
        1000,
        1_000_000,
    )
}

/// The repaired protocol fails statement 4 here, by moves that `proptest_schedules.rs` can draw.
/// Thirteen longer runs of it met this after 62,000 to 2.7 million cases, about one in a million.
#[test]
fn hole_repaired_fails_statement_4_after_an_edit_and_a_save_in_the_last_gap() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step7Rename);
    for act in [
        WorldAction::OutsideOverwrite {
            rel_path: "t.toml".into(),
            bytes: b"x = 1\n".to_vec(),
            flush: false,
        },
        WorldAction::OutsideSaveByRename {
            rel_path: "t.toml".into(),
            bytes: b"x = 2\n".to_vec(),
            flush: false,
        },
        WorldAction::KerfStep(0),
        WorldAction::SystemCrash(CrashPolicy::KeepFilesDropDirs),
    ] {
        assert!(w.apply(&act));
    }
    let v = w.check_invariants(CheckOptions::default());
    println!("{v:?}");
    assert!(v.iter().any(|v| v.statement == 4));
}
