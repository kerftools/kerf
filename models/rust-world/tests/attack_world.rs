#![forbid(unsafe_code)]
//! Attacks on the world itself.
//!
//! - `closed_*`: a hole that the attack found and that was repaired. Red means it is back.
//! - `limit_*`: still open. It asserts the bad outcome and names its issue. Red means the limit was
//!   repaired: turn the test round then.
//! - `measure_*`: prints counts and asserts nothing about them.
//! - `schedule_*`: a schedule that the repaired protocol survives.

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

/// Step 2 creates a file too. It used to do so in a parent that had left the root.
#[test]
fn closed_no_file_is_left_outside_the_root_when_the_parent_moves_before_step_2() {
    let mut w = one("sub/t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step2CreateStaged);
    assert!(w.apply(&WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
    }));
    let before = w.fs.snapshot_outside_tree();
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    assert!(matches!(w.runs[0].phase, Phase::Refused(_)));
    assert_eq!(before, w.fs.snapshot_outside_tree());
    let strict = CheckOptions {
        enforce_d3a: true,
        allow_posix_final_gap: false,
    };
    assert_eq!(w.check_invariants(strict), vec![]);
}

/// Statement 3 used to be waived for the whole world by any outside write to any path.
#[test]
fn closed_statement_3_is_not_switched_off_by_an_edit_of_an_unrelated_file() {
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
        replay_1(true),
        "statement 3 is still reported when another path was edited"
    );
}

/// A run that can never move used to be a leaf like any other. Now the search counts it, and the
/// counts make `assert_exhausted_clean` fail.
#[test]
fn closed_the_search_reports_a_kerf_that_can_never_rename() {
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
        assert_eq!(r.terminal_runs_completed, 0, "no Kerf ever finished");
        assert!(r.exhausted);
        assert!(r.deadlocked_non_terminal_leaves > 0);
    }
}

/// A search that stops at a bound used to look like one that finished.
#[test]
fn closed_a_search_cut_off_at_its_bound_says_so() {
    for (depth, states) in [(0, 1_000_000), (1, 1_000_000), (60, 0), (60, 1)] {
        let r = explore_bfs(
            two_kerfs(ProtocolConfig::baseline_buggy()),
            &AdversaryBudget::default(),
            CheckOptions::default(),
            depth,
            states,
        );
        assert!(r.counterexample.is_none());
        assert!(!r.exhausted, "depth {depth}, states {states}");
        assert!(r.frontier_remaining > 0, "depth {depth}, states {states}");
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

/// Two runs on one file, with outside writers, crash and kill. It stops at README limit 3 (#22).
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

/// Runs with the same numbers, as in containers, used to be blocked for ever by eight leftovers (#31).
#[test]
fn closed_leftovers_of_killed_runs_with_the_same_numbers_block_no_later_run() {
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
    assert_eq!(w.fs.list_staged_names("").len(), 8);
    w.runs.push(kerf());
    drive_run_to_terminal(&mut w, 8, 60).unwrap();
    assert_eq!(w.runs[8].phase, Phase::Finished);
    assert_eq!(w.fs.read_live_in_root("t.toml").unwrap(), b"v = 1\n");
}

/// Step 6d sees that the staged name is another program's file. The refusal used to delete that file.
#[test]
fn closed_the_refusal_keeps_another_programs_file() {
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
        w.fs.read_live_in_root(&name).as_deref(),
        Some(&b"only copy\n"[..]),
    );
    assert!(w.check_invariants(CheckOptions::default()).is_empty());
}

/// Crash: unsynced data is lost, and an unsynced rename is undone.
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

/// A crash in the middle of writing out a file can leave a part of it. No policy of the world gives
/// that: a file keeps its old contents, its new ones, or none. Issue: #27 (what a power cut leaves).
/// That the rename lasts and the contents are lost can be shown now, see
/// `closed_a_crash_can_keep_a_rename_and_lose_the_contents`.
#[test]
fn limit_no_crash_leaves_a_part_of_a_write() {
    let k = ActorId::Kerf(1);
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t", b"old", 0o644).unwrap();
    let d = fs.open_root(k);
    let s = fs.create_excl_nofollow(k, d, "s", 0o600).unwrap();
    fs.write_all_and_chmod(s, b"new", 0o644, true).unwrap(); // no fsync of the staged file
    fs.renameat(d, "s", d, "t").unwrap();
    let whole = [
        CrashPolicy::DropAllUnflushed,
        CrashPolicy::KeepAllUnflushed,
        CrashPolicy::KeepFilesDropDirs,
        CrashPolicy::KeepDirsDropUnflushedFiles,
    ];
    for p in whole
        .into_iter()
        .chain((0..64).map(CrashPolicy::PerInodeMask))
    {
        let mut c = fs.clone();
        c.system_crash(p);
        let got = c.read_live_in_root("t").unwrap();
        assert!(
            got == b"old" || got == b"new" || got.is_empty(),
            "{p:?} leaves a part: {got:?}"
        );
    }
}

/// The installed mode is compared with what the run itself carried from step 1, not with the mode the
/// file had: when the run carries a wrong one, the file changes its mode and no statement fires.
/// Issue: #39.
#[test]
fn limit_the_mode_is_compared_with_the_record_of_the_run() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    run_until(&mut w, 0, Phase::Step3WriteAndFlushStaged);
    assert_eq!(w.fs.mode_in_root("t.toml"), Some(0o644));
    w.runs[0].prepared[0].step1_mode = 0o777;
    drive_run_to_terminal(&mut w, 0, 30).unwrap();
    assert_eq!(w.runs[0].phase, Phase::Finished);
    assert_eq!(w.fs.mode_in_root("t.toml"), Some(0o777));
    assert!(w.check_invariants(CheckOptions::default()).is_empty());
}

/// `observed_writes` used to be what the run says of itself, not what changed on the disk.
#[test]
fn closed_facts_name_a_write_that_the_run_does_not_report_as_written() {
    let mut w = one("t.toml", ProtocolConfig::repaired());
    w.fs.faults.fail_dir_fsync_eio = true; // renamed, visible, reported as "durability unknown"
    let fact = observe_froe_fact_from_crash_cuts("v", &w, "e");
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    assert_eq!(w.fs.read_live_in_root("t.toml").unwrap(), b"v = 1\n");
    assert!(!w.runs[0].reports.iter().any(|r| r.written));
    assert!(
        fact.to_jsonl_line()
            .contains(r#""observed_writes":["t.toml"]"#)
    );
}

// Schedules that hold for `repaired()`. Each goes red for one fault that the first 29 tests of the
// world let pass when it was planted in `protocol.rs`.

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

/// One Kerf, every writer, kill and the three crashes at every step, up to three moves. With the
/// symbolic link among the moves, the search used to blame Kerf (statement 4) for a directory that
/// an outside program took away after the rename.
#[test]
fn closed_no_false_counterexample_when_a_link_takes_the_place_of_the_directory() {
    let r = search_one_kerf(true);
    println!("one Kerf, with the link: visited={}", r.states_visited);
    r.assert_exhausted_clean("one Kerf, with the link");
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

/// An edit in place and a save by rename in the last gap, both without a sync, then a crash that keeps
/// files and loses directories: the path holds the bytes of the edit, neither the old file nor the
/// new one. README limit 6; the plain options excuse it. Issue: #22.
#[test]
fn limit_statement_4_fails_after_an_edit_and_a_save_in_the_last_gap() {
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
    assert_eq!(w.fs.read_live_in_root("t.toml").unwrap(), b"x = 1\n");
    assert!(w.check_invariants(CheckOptions::default()).is_empty());
    let strict = CheckOptions {
        enforce_d3a: true,
        allow_posix_final_gap: false,
    };
    let v = w.check_invariants(strict);
    assert!(v.iter().any(|v| v.statement == 4), "{v:?}");
}
