#![forbid(unsafe_code)]

//! Hardened `W3`, `W5`, `W6`, `W7`, `W8` test suite:
//! - `W3`: Exhaustive searches with `SIGKILL` and ALL 4 `SystemCrash` policies; red at bound!
//! - `W5`: Turning off EVERY SINGLE switch of `ProtocolConfig::repaired()` one at a time
//!   turns a real behavior/invariant test RED (including `carry_file_id`, `flush_staged_step3`,
//!   `flush_locked_file_6a`, `preserve_mode`, etc.).
//! - `W6`: Every planted fault from the differential attack is killed.
//! - `W7`: Progress checked INSIDE the exhaustive search (deadlock detection + post-leaf recovery).
//! - `W8`: `froe --facts` derived strictly from observed `MemFs` disk mutations (including `EIO`
//!   and `outside/` escapes), never from `SpliceReportV1`.

use kerf_in_place_world::explorer::{
    AdversaryBudget, drive_run_to_terminal, explore_bfs, explore_dfs,
    observe_froe_fact_from_crash_cuts,
};
use kerf_in_place_world::memfs::{CrashPolicy, MemFs};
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
    WorldState::new(
        fs,
        vec![KerfRun::new(
            1,
            100,
            cfg,
            vec![target(path, b"v = 0\n", b"v = 1\n")],
        )],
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

// =============================================================================
// W3 + W7: EXHAUSTIVE SEARCHES WITH CRASH/KILL, BOUND-RED & PROGRESS-IN-SEARCH
// =============================================================================

#[test]
fn w3_bound_cutoff_is_never_reported_as_exhausted() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
    let w = WorldState::new(
        fs,
        vec![
            KerfRun::new(
                1,
                101,
                ProtocolConfig::baseline_buggy(),
                vec![target("t.toml", b"v = 0\n", b"v = 1\n")],
            ),
            KerfRun::new(
                2,
                102,
                ProtocolConfig::baseline_buggy(),
                vec![target("t.toml", b"v = 0\n", b"v = 2\n")],
            ),
        ],
    );
    for (depth, states) in [(0, 10_000), (1, 10_000), (60, 0), (60, 60)] {
        let r = explore_bfs(
            w.clone(),
            &AdversaryBudget::default(),
            CheckOptions::default(),
            depth,
            states,
        );
        assert!(
            !r.exhausted,
            "cut-off search (depth={depth}, states={states}) MUST report exhausted=false!"
        );
    }
}

#[test]
fn w7_search_catches_dead_replace_inside_bfs_and_dfs() {
    let mut cfg = ProtocolConfig::repaired();
    cfg.mutant_dead_replace = true;
    let w = one("t.toml", cfg);
    for explore in [explore_bfs, explore_dfs] {
        let r = explore(
            w.clone(),
            &AdversaryBudget::default(),
            CheckOptions::default(),
            60,
            10_000,
        );
        assert!(
            r.deadlocked_non_terminal_leaves > 0,
            "W7 search MUST catch dead_replace mutant via deadlocked_non_terminal_leaves"
        );
        assert_eq!(r.terminal_runs_completed, 0);
    }
}

#[test]
fn w3_w7_exhaustive_bfs_one_kerf_with_all_writers_symlink_sigkill_and_all_4_crashes() {
    let p = || "sub/t.toml".to_string();
    let budget = AdversaryBudget {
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
            WorldAction::OutsideReplaceWithSymlink {
                rel_path: "sub".into(),
                target: "x".into(),
            },
        ],
        allow_sigkill: true,
        allow_crash_drop_unflushed: true,
        allow_all_crash_policies: true,
        max_adversary_moves: 2,
        check_post_leaf_recovery: true,
    };

    let r = explore_bfs(
        one("sub/t.toml", ProtocolConfig::repaired()),
        &budget,
        CheckOptions::default(),
        100,
        200_000,
    );
    println!(
        "W3/W7 1-Kerf full adversary+symlink+kill+4-crash BFS: visited={}, depth={}, frontier={}, exhausted={}, completed={}, recovery_failures={}",
        r.states_visited,
        r.max_depth_reached,
        r.frontier_remaining,
        r.exhausted,
        r.terminal_runs_completed,
        r.post_leaf_recovery_failures
    );
    r.assert_exhausted_clean("1-Kerf full hostile BFS");
    assert!(r.terminal_runs_completed > 0);
}

#[test]
fn w3_w7_exhaustive_bfs_two_kerfs_with_sigkill_and_all_4_crashes() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
    let w = WorldState::new(
        fs,
        vec![
            KerfRun::new(
                1,
                101,
                ProtocolConfig::repaired(),
                vec![target("t.toml", b"v = 0\n", b"v = 1\n")],
            ),
            KerfRun::new(
                2,
                102,
                ProtocolConfig::repaired(),
                vec![target("t.toml", b"v = 0\n", b"v = 2\n")],
            ),
        ],
    );
    let budget = AdversaryBudget {
        outside_actions: vec![],
        allow_sigkill: true,
        allow_crash_drop_unflushed: true,
        allow_all_crash_policies: true,
        max_adversary_moves: 1,
        check_post_leaf_recovery: true,
    };
    let r = explore_bfs(w, &budget, CheckOptions::default(), 100, 200_000);
    println!(
        "W3/W7 2-Kerf + kill + 4-crash BFS: visited={}, depth={}, frontier={}, exhausted={}, completed={}, recovery_failures={}",
        r.states_visited,
        r.max_depth_reached,
        r.frontier_remaining,
        r.exhausted,
        r.terminal_runs_completed,
        r.post_leaf_recovery_failures
    );
    r.assert_exhausted_clean("2-Kerf + kill + 4-crash BFS");
    assert!(r.terminal_runs_completed > 0);
}

// =============================================================================
// W5 + W6: ONE SWITCH OFF AT A TIME & ALL PLANTED FAULTS KILLED
// =============================================================================

/// Helper verifying a behavior oracle passes under `ProtocolConfig::repaired()` and FAILS
/// when a single switch or planted fault is toggled.
fn assert_switch_kills(
    name: &str,
    mutate: impl FnOnce(&mut ProtocolConfig),
    check: impl Fn(ProtocolConfig) -> bool,
) {
    assert!(
        check(ProtocolConfig::repaired()),
        "W5/W6 check '{name}' MUST pass on ProtocolConfig::repaired()!"
    );
    let mut broken = ProtocolConfig::repaired();
    mutate(&mut broken);
    assert!(
        !check(broken),
        "W5/W6 check '{name}' MUST turn RED when its single switch/fault is toggled!"
    );
}

#[test]
fn w5_every_repaired_switch_and_w6_planted_fault_turns_a_real_test_red() {
    // 1. `flush_locked_6a = false` -> Statement 4 fails on unflushed prior rename + crash (#22)
    assert_switch_kills(
        "flush_locked_6a",
        |c| c.flush_locked_6a = false,
        |cfg| {
            let mut fs = MemFs::new();
            fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
            let mut w = WorldState::new(
                fs,
                vec![
                    KerfRun::new(1, 101, cfg, vec![target("t.toml", b"v = 0\n", b"v = 1\n")]),
                    KerfRun::new(2, 102, cfg, vec![target("t.toml", b"v = 1\n", b"v = 2\n")]),
                ],
            );
            run_until(&mut w, 0, Phase::Step8FlushDir);
            w.apply(&WorldAction::SigkillKerf(0));
            run_until(&mut w, 1, Phase::Step8FlushDir);
            w.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed));
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 2. `flush_locked_file_6a = false` (syncing dir only, dropping verify_fd fsync!)
    assert_switch_kills(
        "flush_locked_file_6a",
        |c| c.flush_locked_file_6a = false,
        |cfg| {
            let mut fs = MemFs::new();
            fs.seed_file_in_root("t.toml", b"older\n", 0o644).unwrap();
            fs.outside_overwrite_in_root("t.toml", b"v = 0\n", false)
                .unwrap();
            let mut w = WorldState::new(
                fs,
                vec![KerfRun::new(
                    1,
                    100,
                    cfg,
                    vec![target("t.toml", b"v = 0\n", b"v = 1\n")],
                )],
            );
            run_until(&mut w, 0, Phase::Step8FlushDir);
            w.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed));
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 3. `second_look_6b = false` -> Replay 1 loses A's write
    assert_switch_kills(
        "second_look_6b",
        |c| c.second_look_6b = false,
        |cfg| {
            let mut fs = MemFs::new();
            fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
            let mut w = WorldState::new(
                fs,
                vec![
                    KerfRun::new(1, 101, cfg, vec![target("t.toml", b"v = 0\n", b"v = 1\n")]),
                    KerfRun::new(2, 102, cfg, vec![target("t.toml", b"v = 0\n", b"v = 2\n")]),
                ],
            );
            run_until(&mut w, 0, Phase::Step5Flock);
            run_until(&mut w, 1, Phase::Step5Flock);
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            drive_run_to_terminal(&mut w, 1, 40).unwrap();
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 4. `root_recheck_6c = false` -> catches BOTH Replay 2 moved parent AND parent-becomes-symlink AND Step 2 escape!
    assert_switch_kills(
        "root_recheck_6c (moved parent before step 2)",
        |c| c.root_recheck_6c = false,
        |cfg| {
            let mut w = one("sub/t.toml", cfg);
            run_until(&mut w, 0, Phase::Step2CreateStaged);
            w.apply(&WorldAction::OutsideMoveParentOutOfRoot {
                sub_name: "sub".into(),
                recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
            });
            let _ = drive_run_to_terminal(&mut w, 0, 40);
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );
    assert_switch_kills(
        "root_recheck_6c (parent replaced by symlink before step 6c)",
        |c| c.root_recheck_6c = false,
        |cfg| {
            let mut w = one("sub/t.toml", cfg);
            run_until(&mut w, 0, Phase::Step6bSecondLook);
            w.apply(&WorldAction::KerfStep(0)); // pass 6b
            w.apply(&WorldAction::OutsideReplaceWithSymlink {
                rel_path: "sub".into(),
                target: "/elsewhere".into(),
            });
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.runs[0].reports.iter().all(|r| !r.written)
        },
    );

    // 5. `staged_recheck_6d = false` -> swapped `.kerf-tmp-*` installs foreign bytes
    assert_switch_kills(
        "staged_recheck_6d",
        |c| c.staged_recheck_6d = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            run_until(&mut w, 0, Phase::Step4OpenLeafForVerify);
            let name = w.runs[0]
                .active
                .as_ref()
                .unwrap()
                .staged_name
                .clone()
                .unwrap();
            w.apply(&WorldAction::OutsideSwapStaged {
                parent_rel: String::new(),
                staged_name: name,
                foreign_bytes: b"EVIL\n".to_vec(),
            });
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 6. `d3a_require_hash = false` -> hashless `--merge` writes without a hash
    assert_switch_kills(
        "d3a_require_hash",
        |c| c.d3a_require_hash = false,
        |cfg| {
            let mut fs = MemFs::new();
            fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
            let mut w = WorldState::new(
                fs,
                vec![KerfRun::new(
                    1,
                    100,
                    cfg,
                    vec![BatchTarget {
                        rel_path: "t.toml".into(),
                        expected_sha256: None,
                        new_bytes: b"v = 1\n".to_vec(),
                    }],
                )],
            );
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 7. `carry_file_id = false` (#34) -> same bytes in a DIFFERENT inode replaced after step 1 MUST refuse!
    assert_switch_kills(
        "carry_file_id",
        |c| c.carry_file_id = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            run_until(&mut w, 0, Phase::Step2CreateStaged);
            w.apply(&WorldAction::OutsideSaveByRename {
                rel_path: "t.toml".into(),
                bytes: b"v = 0\n".to_vec(),
                flush: true,
            });
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.runs[0].phase == Phase::Refused(PortError::E0501StaleOrContended)
        },
    );

    // 8. `unique_temp_with_retry = false` (#31) -> PID-colliding leftover blocks clean run
    assert_switch_kills(
        "unique_temp_with_retry",
        |c| c.unique_temp_with_retry = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            w.fs.seed_leftover_in_root("", ".kerf-tmp-100-0", b"leftover")
                .unwrap();
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.runs[0].phase == Phase::Finished
        },
    );

    // 9. `three_way_durability_outcome = false` (#28 case C) -> step 8 EIO misreports written: true
    assert_switch_kills(
        "three_way_durability_outcome",
        |c| c.three_way_durability_outcome = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            w.fs.faults.fail_dir_fsync_eio = true;
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed));
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 10. `validate_all_before_write = false` -> Statement 9 violation
    assert_switch_kills(
        "validate_all_before_write",
        |c| c.validate_all_before_write = false,
        |cfg| {
            let mut fs = MemFs::new();
            fs.seed_file_in_root("a.toml", b"a = 0\n", 0o644).unwrap();
            fs.seed_file_in_root("b.toml", b"b = 0\n", 0o644).unwrap();
            let mut w = WorldState::new(
                fs,
                vec![KerfRun::new(
                    1,
                    100,
                    cfg,
                    vec![
                        target("a.toml", b"a = 0\n", b"a = 1\n"),
                        BatchTarget {
                            rel_path: "b.toml".into(),
                            expected_sha256: Some("stale".into()),
                            new_bytes: b"b = 1\n".to_vec(),
                        },
                    ],
                )],
            );
            drive_run_to_terminal(&mut w, 0, 60).unwrap();
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 11. `skip_on_no_change = false` (#29) -> writes disk when result == input
    assert_switch_kills(
        "skip_on_no_change",
        |c| c.skip_on_no_change = false,
        |cfg| {
            let mut fs = MemFs::new();
            fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
            let mut w = WorldState::new(
                fs,
                vec![KerfRun::new(
                    1,
                    100,
                    cfg,
                    vec![target("t.toml", b"v = 0\n", b"v = 0\n")],
                )],
            );
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.fs.write_ops_count == 0
        },
    );

    // 12. `flush_staged_step3 = false` -> `KeepDirsDropUnflushedFiles` crash leaves 0-byte empty file!
    assert_switch_kills(
        "flush_staged_step3",
        |c| c.flush_staged_step3 = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.apply(&WorldAction::SystemCrash(
                CrashPolicy::KeepDirsDropUnflushedFiles,
            ));
            w.check_invariants(CheckOptions::default()).is_empty()
                && w.fs.read_live_in_root("t.toml").as_deref() == Some(&b"v = 1\n"[..])
        },
    );

    // 13. `flush_dir_step8 = false` -> reported write lost on crash
    assert_switch_kills(
        "flush_dir_step8",
        |c| c.flush_dir_step8 = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed));
            w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 14. `preserve_mode = false` -> loses original 0o644 file mode!
    assert_switch_kills(
        "preserve_mode",
        |c| c.preserve_mode = false,
        |cfg| {
            let mut w = one("t.toml", cfg);
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.fs.mode_in_root("t.toml") == Some(0o644)
                && w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 15. `mutant_ignore_rename_error = true` -> reports written: true on failed renameat!
    assert_switch_kills(
        "mutant_ignore_rename_error",
        |c| c.mutant_ignore_rename_error = true,
        |cfg| {
            let mut w = one("t.toml", cfg);
            w.fs.faults.fail_rename_eio = true;
            drive_run_to_terminal(&mut w, 0, 40).unwrap();
            w.runs[0].reports.iter().all(|r| !r.written)
                && w.check_invariants(CheckOptions::default()).is_empty()
        },
    );

    // 16. `mutant_unlink_foreign_staged_on_refusal = true` -> deletes foreign swapped file!
    assert_switch_kills(
        "mutant_unlink_foreign_staged_on_refusal",
        |c| c.mutant_unlink_foreign_staged_on_refusal = true,
        |cfg| {
            let mut w = one("t.toml", cfg);
            run_until(&mut w, 0, Phase::Step6dStagedRecheck);
            let name = w.runs[0]
                .active
                .as_ref()
                .unwrap()
                .staged_name
                .clone()
                .unwrap();
            w.apply(&WorldAction::OutsideSwapStaged {
                parent_rel: String::new(),
                staged_name: name.clone(),
                foreign_bytes: b"only copy\n".to_vec(),
            });
            drive_run_to_terminal(&mut w, 0, 20).unwrap();
            w.fs.read_live_in_root(&name).as_deref() == Some(&b"only copy\n"[..])
        },
    );
}

// =============================================================================
// REGRESSIONS FOR SPECIFIC HOLES SURFACED BY THE DIFFERENTIAL ATTACK
// =============================================================================

#[test]
fn regression_statement_3_not_disabled_by_unrelated_file_edit() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
    fs.seed_file_in_root("other.toml", b"o = 0\n", 0o644)
        .unwrap();
    let mut w = WorldState::new(
        fs,
        vec![
            KerfRun::new(
                1,
                101,
                ProtocolConfig::baseline_buggy(),
                vec![target("t.toml", b"v = 0\n", b"v = 1\n")],
            ),
            KerfRun::new(
                2,
                102,
                ProtocolConfig::baseline_buggy(),
                vec![target("t.toml", b"v = 0\n", b"v = 2\n")],
            ),
        ],
    );
    // Editing an UNRELATED file `other.toml` MUST NOT disable Statement 3 on `t.toml`!
    assert!(w.apply(&WorldAction::OutsideOverwrite {
        rel_path: "other.toml".into(),
        bytes: b"o = 1\n".to_vec(),
        flush: true,
    }));
    run_until(&mut w, 0, Phase::Step5Flock);
    run_until(&mut w, 1, Phase::Step5Flock);
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    drive_run_to_terminal(&mut w, 1, 40).unwrap();
    assert!(
        w.check_invariants(CheckOptions::default())
            .iter()
            .any(|v| v.statement == 3),
        "Statement 3 MUST still fire on `t.toml` when only `other.toml` was edited"
    );
}

#[test]
fn regression_container_repeated_kills_with_same_id_and_pid_never_block_later_kerf() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t.toml", b"v = 0\n", 0o644).unwrap();
    let kerf = || {
        KerfRun::new(
            1,
            7,
            ProtocolConfig::repaired(),
            vec![target("t.toml", b"v = 0\n", b"v = 1\n")],
        )
    };
    let mut w = WorldState::new(fs, vec![]);
    for n in 0..12 {
        w.runs.push(kerf());
        run_until(&mut w, n, Phase::Step4OpenLeafForVerify);
        assert!(w.apply(&WorldAction::SigkillKerf(n)));
    }
    w.runs.push(kerf());
    drive_run_to_terminal(&mut w, 12, 60).unwrap();
    assert_eq!(w.runs[12].phase, Phase::Finished);
    assert_eq!(
        w.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 1\n"[..])
    );
    assert_eq!(w.fs.list_staged_names("").len(), 12);
}

#[test]
fn regression_w8_froe_facts_reads_disk_even_on_dir_fsync_eio_and_outside_escape() {
    // 1. Step 8 EIO: file WAS replaced on disk even though `written == false` in SpliceReportV1!
    let mut w = one("t.toml", ProtocolConfig::repaired());
    w.fs.faults.fail_dir_fsync_eio = true;
    let fact = observe_froe_fact_from_crash_cuts("splice --in-place", &w, "crash-cut eio test");
    assert_eq!(
        fact.observed_writes,
        vec!["t.toml"],
        "W8: froe facts MUST observe actual disk write even when report says written=false!"
    );

    // 2. Buggy run writing outside `--root` after parent move: froe facts MUST observe `outside/...`!
    let mut buggy = one("sub/t.toml", ProtocolConfig::baseline_buggy());
    run_until(&mut buggy, 0, Phase::Step2CreateStaged);
    assert!(buggy.apply(&WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
    }));
    let fact_escape =
        observe_froe_fact_from_crash_cuts("splice --in-place (buggy)", &buggy, "escape test");
    assert!(
        fact_escape
            .observed_writes
            .iter()
            .any(|p| p.starts_with("outside/")),
        "W8: froe facts MUST observe writes outside --root, got {:?}",
        fact_escape.observed_writes
    );
}

#[test]
fn regression_d2b_in_gap_overwrite_then_save_by_rename_crash_limit_documented() {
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
    // Under D2(b) (`allow_posix_final_gap: true`): excused as documented #22 final-gap limit!
    assert!(w.check_invariants(CheckOptions::default()).is_empty());
    // Under D2(c) (`allow_posix_final_gap: false`): explicitly witnessed as a Statement 4 limit!
    let strict = w.check_invariants(CheckOptions {
        enforce_d3a: true,
        allow_posix_final_gap: false,
    });
    assert!(strict.iter().any(|v| v.statement == 4));
}

#[test]
fn regression_per_inode_mask_crash_kills_unflushed_staged_file() {
    let mut cfg = ProtocolConfig::repaired();
    cfg.flush_staged_step3 = false;
    let mut w = one("t.toml", cfg);
    drive_run_to_terminal(&mut w, 0, 40).unwrap();
    // PerInodeMask(0x0000_0000_FFFF_FFFF): drops ALL unflushed file data while keeping ALL dir entries!
    w.apply(&WorldAction::SystemCrash(CrashPolicy::PerInodeMask(
        0x0000_0000_FFFF_FFFF,
    )));
    assert_eq!(w.fs.read_live_in_root("t.toml").as_deref(), Some(&b""[..]));
    assert!(
        w.check_invariants(CheckOptions::default())
            .iter()
            .any(|v| v.statement == 5)
    );
}
