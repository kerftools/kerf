#![forbid(unsafe_code)]

//! Complete before-vs-after verification matrix for:
//! - All 9 findings of the model review (PR #33 table),
//! - All 13 statements of `docs/checks/in-place-protocol-facts.md` §6,
//! - All 8 schedules of `docs/checks/in-place-protocol-facts.md` §7 (including honest POSIX limits),
//! - Port identity & 3-way durability seam (#34, #28), `flock` vs `fcntl` (#24),
//!   `no_change` (#29), and two-clone leftovers (#31),
//! - Positive reachability witnesses proving `Repaired` is never vacuously dead.

use kerf_in_place_world::edit_sets::{
    ByteEdit, EditSetPolicy, FilterConfig, MergePlanMode, apply_edits, apply_single_request,
    check_o2_order_independence, check_o3_filter, plan_merge_update_last_and_append, run_filter,
    scan_non_contiguous_blockquote, scan_record_to_splice_req,
};
use kerf_in_place_world::explorer::{
    AdversaryBudget, drive_run_to_terminal, explore_bfs, explore_dfs,
    observe_froe_fact_from_crash_cuts, run_schedule,
};
use kerf_in_place_world::memfs::{ActorId, CrashPolicy, IoFaults, MemFs};
use kerf_in_place_world::protocol::{BatchTarget, KerfRun, Phase, ProtocolConfig};
use kerf_in_place_world::wire::{
    LegacyFs, LegacyFsRead, PortError, RepairedFs, RepairedFsRead, ReplaceOutcome, sha256_hex,
};
use kerf_in_place_world::world::{CheckOptions, WorldAction, WorldState};

fn seed_two_files() -> (MemFs, String, String) {
    let mut fs = MemFs::new();
    let a0 = b"a = 0\n";
    let b0 = b"b = 0\n";
    fs.seed_file_in_root("a.toml", a0, 0o644).unwrap();
    fs.seed_file_in_root("b.toml", b0, 0o644).unwrap();
    (fs, sha256_hex(a0), sha256_hex(b0))
}

fn seed_single_file(rel: &str, bytes: &[u8]) -> (MemFs, String) {
    let mut fs = MemFs::new();
    fs.seed_file_in_root(rel, bytes, 0o644).unwrap();
    (fs, sha256_hex(bytes))
}

// =============================================================================
// FINDINGS 1..9 — BEFORE REPAIR (FAIL / COUNTEREXAMPLE) VS AFTER REPAIR (PASS)
// =============================================================================

#[test]
fn finding_1_dead_replace_and_forever_locking_killed_before_pass_after() {
    // 1a. Dead-replace mutant (Finding 1): gets stuck holding lock in Step7Rename!
    let (fs, ha, hb) = seed_two_files();
    let mut dead_cfg = ProtocolConfig::repaired();
    dead_cfg.mutant_dead_replace = true;
    let batch = vec![
        BatchTarget {
            rel_path: "a.toml".into(),
            expected_sha256: Some(ha.clone()),
            new_bytes: b"a = 1\n".to_vec(),
        },
        BatchTarget {
            rel_path: "b.toml".into(),
            expected_sha256: Some(hb.clone()),
            new_bytes: b"b = 1\n".to_vec(),
        },
    ];
    let mut dead_world = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, dead_cfg, batch.clone())],
    );
    let dead_res = drive_run_to_terminal(&mut dead_world, 0, 50);
    assert!(
        dead_res.is_err(),
        "dead_replace mutant MUST fail termination check!"
    );
    assert_eq!(dead_world.runs[0].phase, Phase::Step7Rename);
    assert!(
        dead_world.fs.locks_held_by(ActorId::Kerf(1)) > 0,
        "dead_replace mutant holds flock forever"
    );

    // 1b. Leaked-lock mutant: finishes or refuses while STILL holding flock!
    let mut leak_cfg = ProtocolConfig::repaired();
    leak_cfg.mutant_leak_lock = true;
    let mut leak_world = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, leak_cfg, batch.clone())],
    );
    drive_run_to_terminal(&mut leak_world, 0, 60).unwrap();
    let leak_violations = leak_world.check_invariants(CheckOptions::default());
    assert!(
        leak_violations.iter().any(|v| v.statement == 11),
        "leaked-lock mutant MUST violate Statement 11, got: {leak_violations:?}"
    );

    // 1c. Repaired protocol: terminates cleanly, writes both files, releases all locks!
    let mut ok_world = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    drive_run_to_terminal(&mut ok_world, 0, 60).unwrap();
    assert_eq!(ok_world.runs[0].phase, Phase::Finished);
    assert_eq!(ok_world.fs.total_flocks_held(), 0);
    assert!(
        ok_world
            .check_invariants(CheckOptions::default())
            .is_empty()
    );
}

#[test]
fn finding_2_two_file_batch_completion_and_prevalidation_before_vs_after() {
    let (fs, ha, hb) = seed_two_files();
    let batch = vec![
        BatchTarget {
            rel_path: "a.toml".into(),
            expected_sha256: Some(ha.clone()),
            new_bytes: b"a = 1\n".to_vec(),
        },
        BatchTarget {
            rel_path: "b.toml".into(),
            expected_sha256: Some(hb.clone()),
            new_bytes: b"b = 1\n".to_vec(),
        },
    ];

    // 2a. Mutant that stops after file 1 (Finding 2): fails Statement 10!
    let mut stop_cfg = ProtocolConfig::repaired();
    stop_cfg.mutant_stop_after_first_file = true;
    let mut stop_world = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, stop_cfg, batch.clone())],
    );
    drive_run_to_terminal(&mut stop_world, 0, 60).unwrap();
    assert_eq!(
        stop_world.runs[0].reports.len(),
        1,
        "mutant only reports file 1"
    );
    assert_eq!(
        stop_world.fs.read_live_in_root("b.toml").as_deref(),
        Some(&b"b = 0\n"[..])
    );

    // 2b. Mutant that writes file 1 before reading/validating file 2: fails Statement 9!
    let mut early_cfg = ProtocolConfig::repaired();
    early_cfg.validate_all_before_write = false;
    let bad_batch = vec![
        BatchTarget {
            rel_path: "a.toml".into(),
            expected_sha256: Some(ha.clone()),
            new_bytes: b"a = 1\n".to_vec(),
        },
        BatchTarget {
            rel_path: "b.toml".into(),
            expected_sha256: Some("0000_stale_digest".into()),
            new_bytes: b"b = 1\n".to_vec(),
        },
    ];
    let mut early_world = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, early_cfg, bad_batch.clone())],
    );
    drive_run_to_terminal(&mut early_world, 0, 60).unwrap();
    let early_violations = early_world.check_invariants(CheckOptions::default());
    assert!(
        early_violations.iter().any(|v| v.statement == 9),
        "early-write mutant MUST violate Statement 9, got: {early_violations:?}"
    );
    assert_eq!(
        early_world.fs.read_live_in_root("a.toml").as_deref(),
        Some(&b"a = 1\n"[..]),
        "mutant corrupted file 1 despite file 2 having a stale digest"
    );

    // 2c. Repaired: refuses bad_batch before writing ANY file, AND finishes valid 2-file batch!
    let mut bad_repaired = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), bad_batch)],
    );
    drive_run_to_terminal(&mut bad_repaired, 0, 60).unwrap();
    assert_eq!(
        bad_repaired.runs[0].phase,
        Phase::Refused(PortError::E0501StaleOrContended)
    );
    assert_eq!(
        bad_repaired.fs.read_live_in_root("a.toml").as_deref(),
        Some(&b"a = 0\n"[..]),
        "file 1 untouched when file 2 fails validation"
    );

    let mut good_repaired = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    drive_run_to_terminal(&mut good_repaired, 0, 80).unwrap();
    assert_eq!(good_repaired.runs[0].phase, Phase::Finished);
    assert_eq!(good_repaired.runs[0].reports.len(), 2);
    assert!(good_repaired.runs[0].reports.iter().all(|r| r.written));
    assert_eq!(
        good_repaired.fs.read_live_in_root("a.toml").as_deref(),
        Some(&b"a = 1\n"[..])
    );
    assert_eq!(
        good_repaired.fs.read_live_in_root("b.toml").as_deref(),
        Some(&b"b = 1\n"[..])
    );
    assert!(
        good_repaired
            .check_invariants(CheckOptions::default())
            .is_empty()
    );
}

#[test]
fn finding_3_hashless_merge_exempted_from_o1_before_refused_after() {
    let (fs, _) = seed_single_file("cfg.toml", b"k = 0\n");
    let hashless_batch = vec![BatchTarget {
        rel_path: "cfg.toml".into(),
        expected_sha256: None, // `--merge` with no hash (inventory X1 / Finding 3)
        new_bytes: b"k = 1\n".to_vec(),
    }];

    // Before repair (BaselineBuggy): writes without a hash, violating Statement 2 (D3(a))
    // AND even under D3(b) fails when an editor mutates the file between step 1 and step 6!
    let buggy_world = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::baseline_buggy(),
            hashless_batch.clone(),
        )],
    );
    let budget = AdversaryBudget {
        outside_actions: vec![WorldAction::OutsideOverwrite {
            rel_path: "cfg.toml".into(),
            bytes: b"k = 99\n".to_vec(),
            flush: true,
        }],
        max_adversary_moves: 1,
        ..AdversaryBudget::default()
    };
    let report_d3a = explore_bfs(
        buggy_world.clone(),
        &budget,
        CheckOptions::default(),
        20,
        2000,
    );
    let ce = report_d3a
        .counterexample
        .expect("BaselineBuggy MUST violate Statement 2 (D3(a)) on hashless --merge");
    assert_eq!(ce.violation.statement, 2);

    // Even under D3(b) check mode, BaselineBuggy skips step 6 hash verification when hash is None!
    let report_d3b = explore_bfs(
        buggy_world,
        &budget,
        CheckOptions {
            enforce_d3a: false,
            allow_posix_final_gap: true,
        },
        20,
        2000,
    );
    let ce_d3b = report_d3b
        .counterexample
        .expect("BaselineBuggy MUST also violate D3(b) when file changes after step 1");
    assert_eq!(ce_d3b.violation.statement, 2);

    // After repair (D3(a)): refuses immediately with E0506 before touching disk!
    let repaired_world = WorldState::new(
        fs,
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::repaired(),
            hashless_batch,
        )],
    );
    let ok_report = explore_bfs(
        repaired_world.clone(),
        &budget,
        CheckOptions::default(),
        20,
        2000,
    );
    assert!(
        ok_report.counterexample.is_none(),
        "Repaired D3(a) must have 0 counterexamples: {:?}",
        ok_report.counterexample.map(|c| c.format_trace())
    );
    let mut driven = repaired_world;
    drive_run_to_terminal(&mut driven, 0, 20).unwrap();
    assert_eq!(
        driven.runs[0].phase,
        Phase::Refused(PortError::E0506MalformedRequest)
    );
}

#[test]
fn finding_4_o2_order_independence_without_restatement() {
    let input = "alpha = 1\n";
    // Two insertions at the exact same offset (offset 10)
    let colliding = vec![
        ByteEdit {
            lo: 10,
            hi: 10,
            replace: "b = 2\n".into(),
            rank: None,
        },
        ByteEdit {
            lo: 10,
            hi: 10,
            replace: "c = 3\n".into(),
            rank: None,
        },
    ];

    // Before repair (mutated validator ignoring same-offset insertions):
    // Independent permutation oracle immediately catches O2 violation (NO shared conflict predicate!)
    let err = check_o2_order_independence(
        input,
        &colliding,
        EditSetPolicy::BuggyIgnoreSameOffsetInserts,
    )
    .expect_err("buggy policy MUST fail independent O2 order-independence oracle");
    assert!(err.contains("O2 violation"));

    // After repair (D4(a) strict refuse): refuses colliding insertions in every order!
    assert_eq!(
        apply_edits(input, &colliding, EditSetPolicy::D4aStrictRefuse),
        Err(PortError::E0502SpliceBatchRefused)
    );
    check_o2_order_independence(input, &colliding, EditSetPolicy::D4aStrictRefuse).unwrap();

    // Disjoint edits succeed identically in both orders:
    let disjoint = vec![
        ByteEdit {
            lo: 0,
            hi: 5,
            replace: "omega".into(),
            rank: None,
        },
        ByteEdit {
            lo: 8,
            hi: 9,
            replace: "9".into(),
            rank: None,
        },
    ];
    check_o2_order_independence(input, &disjoint, EditSetPolicy::D4aStrictRefuse).unwrap();
    assert_eq!(
        apply_edits(input, &disjoint, EditSetPolicy::D4aStrictRefuse).unwrap(),
        "omega = 9\n"
    );
}

#[test]
fn finding_5_rank_seam_and_merge_last_key_coalescing_issue_35() {
    let doc = "[tbl]\nlast = 1\n";
    let val_span = [13, 14]; // "1"

    // Before repair (#35): D4(b) with separate replacement + insertion at val_span[1] + `rank`
    // STILL FAILS Ring-0 compatibility because an insertion touches a replacement!
    let buggy_plan = plan_merge_update_last_and_append(
        val_span,
        "2",
        &["\nadded = 3"],
        MergePlanMode::SeparateWithRank,
    );
    assert!(
        buggy_plan.iter().all(|e| e.rank.is_some()),
        "legacy plan relies on wire-absent `rank`"
    );
    assert_eq!(
        apply_edits(doc, &buggy_plan, EditSetPolicy::D4bStatedOrderRank),
        Err(PortError::E0502SpliceBatchRefused),
        "even WITH D4(b) ranks, updating last key + inserting new key fails (#35)"
    );

    // After repair (#35 proposal — D4(a) + coalesced overlay): NO `rank` needed, succeeds!
    let repaired_plan = plan_merge_update_last_and_append(
        val_span,
        "2",
        &["\nadded = 3"],
        MergePlanMode::CoalescedOverlay,
    );
    assert!(
        repaired_plan.iter().all(|e| e.rank.is_none()),
        "repaired plan carries zero `rank` on SpliceReqV1"
    );
    let rendered = apply_edits(doc, &repaired_plan, EditSetPolicy::D4aStrictRefuse).unwrap();
    assert_eq!(rendered, "[tbl]\nlast = 2\nadded = 3\n");
}

#[test]
fn finding_6_o3_filter_half_before_vs_after() {
    let selection = "hello world";
    let good_hash = sha256_hex(selection.as_bytes());
    let edits = vec![ByteEdit {
        lo: 6,
        hi: 11,
        replace: "kerf".into(),
        rank: None,
    }];

    // Before repair (planted fault from PR #33 comment: emits text to stdout even on refusal!):
    let buggy_cfg = FilterConfig {
        buggy_emit_on_refusal: true,
        buggy_skip_hash_check: false,
    };
    let bad_res = run_filter(selection, Some("stale_hash"), &edits, buggy_cfg);
    assert!(
        check_o3_filter(selection, Some("stale_hash"), &edits, &bad_res).is_err(),
        "buggy filter emitting stdout on refusal MUST fail O3 check"
    );

    // After repair: valid selection returns exact spliced bytes; stale/missing hash refuses cleanly with None stdout!
    let ok_cfg = FilterConfig::repaired();
    let res_ok = run_filter(selection, Some(&good_hash), &edits, ok_cfg);
    check_o3_filter(selection, Some(&good_hash), &edits, &res_ok).unwrap();
    assert_eq!(res_ok.emitted_stdout.as_deref(), Some("hello kerf"));

    let res_stale = run_filter(selection, Some("stale_hash"), &edits, ok_cfg);
    check_o3_filter(selection, Some("stale_hash"), &edits, &res_stale).unwrap();
    assert_eq!(res_stale.emitted_stdout, None);

    let res_none = run_filter(selection, None, &edits, ok_cfg);
    check_o3_filter(selection, None, &edits, &res_none).unwrap();
    assert_eq!(res_none.emitted_stdout, None);
}

#[test]
fn finding_7_non_contiguous_span_runs_strips_blockquote_before_refused_after() {
    let md = "> foo\n> bar\n";
    // Match "foo" ([2, 5]) and "bar" ([8, 11]) across two blockquoted lines
    let buggy_rec = scan_non_contiguous_blockquote("doc.md", md, [2, 5], [8, 11], true);
    let buggy_req = scan_record_to_splice_req(&buggy_rec, "baz");
    let corrupted = apply_single_request(md, &buggy_req).unwrap();
    assert_eq!(
        corrupted, "> baz\n",
        "BEFORE repair (#32 item 3): bounding span silently deleted the second `> ` container prefix!"
    );

    // After repair (#32 item 3 / F-3): `span` is `None` when `!contiguous`, so splice refuses with E0506!
    let repaired_rec = scan_non_contiguous_blockquote("doc.md", md, [2, 5], [8, 11], false);
    assert_eq!(repaired_rec.span, None);
    let repaired_req = scan_record_to_splice_req(&repaired_rec, "baz");
    assert_eq!(
        apply_single_request(md, &repaired_req),
        Err(PortError::E0506MalformedRequest)
    );
}

#[test]
fn finding_8_staged_tampering_and_no_permanent_foreign_waiver() {
    let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
    let batch = vec![BatchTarget {
        rel_path: "t.toml".into(),
        expected_sha256: Some(h0),
        new_bytes: b"v = 1\n".to_vec(),
    }];

    // Before repair (BaselineBuggy): foreign actor swaps `.kerf-tmp-100-0` after step 3,
    // Kerf installs "EVIL" and reports `written: true`! Violates Statement 6!
    let mut buggy = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::baseline_buggy(),
            batch.clone(),
        )],
    );
    // Drive through step 3 (create + write staged)
    while buggy.runs[0].phase != Phase::Step4OpenLeafForVerify {
        assert!(buggy.apply(&WorldAction::KerfStep(0)));
    }
    let staged_name = buggy.runs[0]
        .active
        .as_ref()
        .unwrap()
        .staged_name
        .clone()
        .unwrap();
    assert!(buggy.apply(&WorldAction::OutsideSwapStaged {
        parent_rel: String::new(),
        staged_name,
        foreign_bytes: b"v = EVIL\n".to_vec(),
    }));
    drive_run_to_terminal(&mut buggy, 0, 30).unwrap();
    assert_eq!(
        buggy.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = EVIL\n"[..]),
        "BaselineBuggy installed tampered foreign bytes!"
    );
    let vs = buggy.check_invariants(CheckOptions::default());
    assert!(
        vs.iter().any(|v| v.statement == 6),
        "BaselineBuggy MUST fail Statement 6 on staged tampering: {vs:?}"
    );

    // After repair (step 6d staged recheck): detects swapped staged file BEFORE rename, refuses!
    let mut rep = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    while rep.runs[0].phase != Phase::Step4OpenLeafForVerify {
        assert!(rep.apply(&WorldAction::KerfStep(0)));
    }
    let rep_staged = rep.runs[0]
        .active
        .as_ref()
        .unwrap()
        .staged_name
        .clone()
        .unwrap();
    assert!(rep.apply(&WorldAction::OutsideSwapStaged {
        parent_rel: String::new(),
        staged_name: rep_staged,
        foreign_bytes: b"v = EVIL\n".to_vec(),
    }));
    drive_run_to_terminal(&mut rep, 0, 30).unwrap();
    assert_eq!(
        rep.runs[0].phase,
        Phase::Refused(PortError::StagedFileTampered)
    );
    assert_eq!(
        rep.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 0\n"[..]),
        "Repaired preserved original file when staged temp was tampered"
    );
    assert!(rep.check_invariants(CheckOptions::default()).is_empty());
}

#[test]
fn finding_9_moved_parent_escapes_root_before_refused_after() {
    let (fs, h0) = seed_single_file("sub/t.toml", b"v = 0\n");
    let batch = vec![BatchTarget {
        rel_path: "sub/t.toml".into(),
        expected_sha256: Some(h0),
        new_bytes: b"v = 1\n".to_vec(),
    }];

    // Before repair (even WITH SecondLook 6b enabled, WITHOUT RootRecheck 6c — exact PR #33 Replay 2!):
    let mut buggy_cfg = ProtocolConfig::baseline_buggy();
    buggy_cfg.second_look_6b = true;
    let mut buggy = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, buggy_cfg, batch.clone())],
    );
    // Advance up to Step6bSecondLook (or right after Step6bSecondLook)
    while buggy.runs[0].phase != Phase::Step7Rename {
        assert!(buggy.apply(&WorldAction::KerfStep(0)));
    }
    // Adversary moves root/sub -> outside/sub and recreates root/sub/t.toml = "v = 0\n"
    assert!(buggy.apply(&WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
    }));
    drive_run_to_terminal(&mut buggy, 0, 20).unwrap();
    assert_eq!(buggy.runs[0].phase, Phase::Finished);
    assert_eq!(
        buggy.fs.read_live_in_root("sub/t.toml").as_deref(),
        Some(&b"v = 0\n"[..]),
        "inside --root still has v = 0!"
    );
    assert_eq!(
        buggy.fs.read_live_outside("sub/t.toml").as_deref(),
        Some(&b"v = 1\n"[..]),
        "file OUTSIDE --root was mutated to v = 1!"
    );
    let vs = buggy.check_invariants(CheckOptions::default());
    assert!(
        vs.iter().any(|v| v.statement == 7) && vs.iter().any(|v| v.statement == 8),
        "moved parent MUST violate Statements 7 & 8 before repair: {vs:?}"
    );

    // After repair (step 6c RootRecheck): move BEFORE step 6c is caught and refused with E0104!
    let mut rep = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    while rep.runs[0].phase != Phase::Step6cRootRecheck {
        assert!(rep.apply(&WorldAction::KerfStep(0)));
    }
    assert!(rep.apply(&WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
    }));
    drive_run_to_terminal(&mut rep, 0, 20).unwrap();
    assert_eq!(
        rep.runs[0].phase,
        Phase::Refused(PortError::E0104PathEscapeOrSymlink)
    );
    assert_eq!(
        rep.fs.read_live_in_root("sub/t.toml").as_deref(),
        Some(&b"v = 0\n"[..])
    );
    assert_eq!(
        rep.fs.read_live_outside("sub/t.toml").as_deref(),
        Some(&b"v = 0\n"[..])
    );
    assert!(rep.check_invariants(CheckOptions::default()).is_empty());
}

// =============================================================================
// EXHAUSTIVE BFS CHECKS FOR STATEMENTS 1, 3, 4, 5, 12, 13 & ISSUES #22/#24/#28/#29/#31/#34
// =============================================================================

#[test]
fn bfs_statements_1_and_3_two_kerfs_replay_1_before_vs_after() {
    let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
    let make_runs = |cfg: ProtocolConfig| {
        vec![
            KerfRun::new(
                1,
                101,
                cfg,
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h0.clone()),
                    new_bytes: b"v = 1\n".to_vec(),
                }],
            ),
            KerfRun::new(
                2,
                102,
                cfg,
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h0.clone()),
                    new_bytes: b"v = 2\n".to_vec(),
                }],
            ),
        ]
    };

    // Before repair (BaselineBuggy): BFS discovers minimal Replay 1 trace violating Statement 1 & 3!
    let buggy = WorldState::new(fs.clone(), make_runs(ProtocolConfig::baseline_buggy()));
    let buggy_report = explore_bfs(
        buggy,
        &AdversaryBudget::default(),
        CheckOptions::default(),
        35,
        20_000,
    );
    let ce = buggy_report
        .counterexample
        .expect("BFS MUST find Replay 1 lost-write counterexample on BaselineBuggy!");
    assert!(
        ce.violation.statement == 1 || ce.violation.statement == 3,
        "expected Statement 1 or 3 violation, got:\n{}",
        ce.format_trace()
    );

    // After repair (Repaired with SecondLook 6b): exhaustive BFS MUST exhaust the entire graph!
    let repaired = WorldState::new(fs, make_runs(ProtocolConfig::repaired()));
    let rep_report = explore_bfs(
        repaired,
        &AdversaryBudget::default(),
        CheckOptions::default(),
        100,
        100_000,
    );
    println!(
        "W3 2-Kerf BFS: visited={}, depth={}, frontier={}, exhausted={}, completed={}",
        rep_report.states_visited,
        rep_report.max_depth_reached,
        rep_report.frontier_remaining,
        rep_report.exhausted,
        rep_report.terminal_runs_completed
    );
    rep_report.assert_exhausted_clean("2-Kerf Replay-1 BFS");
    assert!(rep_report.terminal_runs_completed > 0);
}

#[test]
fn bfs_two_file_batch_with_second_kerf_and_outside_move() {
    // Directly satisfies `in-place-protocol-facts.md` §6:
    // "Steps 1 to 9 for two files have to fit into one schedule, with a move of an outsider and a second Kerf."
    let (fs, ha, hb) = seed_two_files();
    let make_world = |cfg: ProtocolConfig| {
        WorldState::new(
            fs.clone(),
            vec![
                KerfRun::new(
                    1,
                    101,
                    cfg,
                    vec![
                        BatchTarget {
                            rel_path: "a.toml".into(),
                            expected_sha256: Some(ha.clone()),
                            new_bytes: b"a = 1\n".to_vec(),
                        },
                        BatchTarget {
                            rel_path: "b.toml".into(),
                            expected_sha256: Some(hb.clone()),
                            new_bytes: b"b = 1\n".to_vec(),
                        },
                    ],
                ),
                KerfRun::new(
                    2,
                    102,
                    cfg,
                    vec![BatchTarget {
                        rel_path: "b.toml".into(),
                        expected_sha256: Some(hb.clone()),
                        new_bytes: b"b = 2\n".to_vec(),
                    }],
                ),
            ],
        )
    };

    let budget = AdversaryBudget {
        outside_actions: vec![WorldAction::OutsideSaveByRename {
            rel_path: "a.toml".into(),
            bytes: b"a = OUT\n".to_vec(),
            flush: true,
        }],
        max_adversary_moves: 1,
        ..AdversaryBudget::default()
    };

    // Before repair (BaselineBuggy): BFS catches lost-write / stale-replace violation in a 2-file batch!
    let buggy_report = explore_bfs(
        make_world(ProtocolConfig::baseline_buggy()),
        &budget,
        CheckOptions::default(),
        45,
        15_000,
    );
    let ce = buggy_report
        .counterexample
        .expect("2-file batch BFS MUST catch BaselineBuggy!");
    assert!(
        ce.violation.statement == 1 || ce.violation.statement == 3,
        "unexpected violation:\n{}",
        ce.format_trace()
    );

    // After repair (Repaired): exhaustive search over the entire reachable 2-file batch + 2nd Kerf + outside move graph!
    let rep_report = explore_dfs(
        make_world(ProtocolConfig::repaired()),
        &budget,
        CheckOptions::default(),
        100,
        100_000,
    );
    println!(
        "W3 2-file batch + 2nd Kerf + outside DFS: visited={}, depth={}, frontier={}, exhausted={}, two_file_batches={}",
        rep_report.states_visited,
        rep_report.max_depth_reached,
        rep_report.frontier_remaining,
        rep_report.exhausted,
        rep_report.multi_file_batches_completed
    );
    rep_report.assert_exhausted_clean("2-file batch + 2nd Kerf + outside DFS");
    assert!(
        rep_report.max_depth_reached >= 28 && rep_report.multi_file_batches_completed > 0,
        "DFS must actually complete 2-file batches inside the search (depth={}, completed={})",
        rep_report.max_depth_reached,
        rep_report.multi_file_batches_completed
    );
}

#[test]
fn statement_4_crash_brings_back_older_file_issue_22_before_vs_after() {
    // Schedule 6 of facts §7 (`Limit_ACrashBringsBackAnOlderFile`):
    // Kerf A replaces v0 -> v1 and is killed BEFORE step 8 dir fsync.
    // Kerf B reads v1, replaces v1 -> v2, and SystemCrash(DropAllUnflushed) hits before B's step 8!
    let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
    let h1 = sha256_hex(b"v = 1\n");

    let run_scenario = |cfg: ProtocolConfig| -> WorldState {
        let mut w = WorldState::new(
            fs.clone(),
            vec![
                KerfRun::new(
                    1,
                    101,
                    cfg,
                    vec![BatchTarget {
                        rel_path: "t.toml".into(),
                        expected_sha256: Some(h0.clone()),
                        new_bytes: b"v = 1\n".to_vec(),
                    }],
                ),
                KerfRun::new(
                    2,
                    102,
                    cfg,
                    vec![BatchTarget {
                        rel_path: "t.toml".into(),
                        expected_sha256: Some(h1.clone()),
                        new_bytes: b"v = 2\n".to_vec(),
                    }],
                ),
            ],
        );
        // Advance A through Step7Rename, then SIGKILL A before Step8FlushDir!
        while w.runs[0].phase != Phase::Step8FlushDir {
            assert!(w.apply(&WorldAction::KerfStep(0)));
        }
        assert!(w.apply(&WorldAction::SigkillKerf(0)));
        assert_eq!(
            w.fs.read_live_in_root("t.toml").as_deref(),
            Some(&b"v = 1\n"[..])
        );

        // Advance B through Step7Rename, then SystemCrash(DropAllUnflushed) before B's Step8FlushDir!
        while w.runs[1].phase != Phase::Step8FlushDir {
            assert!(w.apply(&WorldAction::KerfStep(1)));
        }
        assert!(w.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed)));
        w
    };

    // Before repair (no step 6a FlushLocked): disk resurrects v0 (neither B's old v1 nor B's new v2)!
    let buggy = run_scenario(ProtocolConfig::baseline_buggy());
    assert_eq!(
        buggy.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 0\n"[..]),
        "BaselineBuggy resurrected v0 from before Kerf A!"
    );
    let buggy_vs = buggy.check_invariants(CheckOptions::default());
    assert!(
        buggy_vs.iter().any(|v| v.statement == 4),
        "BaselineBuggy MUST violate Statement 4: {buggy_vs:?}"
    );

    // After repair (with step 6a FlushLocked): B flushed parent dir before step 7, so crash gives v1 (= B's old)!
    let rep = run_scenario(ProtocolConfig::repaired());
    assert_eq!(
        rep.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 1\n"[..]),
        "Repaired crash leaves B's old file (v1), whole!"
    );
    assert!(rep.check_invariants(CheckOptions::default()).is_empty());
}

#[test]
fn statement_5_reported_write_survives_crash_and_step8_eio_issue_28_case_c() {
    let (mut fs, h0) = seed_single_file("t.toml", b"v = 0\n");
    fs.faults = IoFaults {
        fail_dir_fsync_eio: true,
        ..IoFaults::default()
    };
    let batch = vec![BatchTarget {
        rel_path: "t.toml".into(),
        expected_sha256: Some(h0),
        new_bytes: b"v = 1\n".to_vec(),
    }];

    // Before repair (BaselineBuggy): step 8 fsync fails, yet reports `written: true`, then crash loses it!
    let mut buggy = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::baseline_buggy(),
            batch.clone(),
        )],
    );
    drive_run_to_terminal(&mut buggy, 0, 30).unwrap();
    assert!(
        buggy.runs[0].reports[0].written,
        "BaselineBuggy falsely reported written: true"
    );
    buggy.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed));
    let vs = buggy.check_invariants(CheckOptions::default());
    assert!(
        vs.iter().any(|v| v.statement == 5),
        "BaselineBuggy MUST violate Statement 5 when step 8 EIO loses reported write: {vs:?}"
    );

    // After repair (#28 case C & #34): emits ReplacedDurabilityUnknown (written=false, durability_unknown=true)!
    let mut rep = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    drive_run_to_terminal(&mut rep, 0, 30).unwrap();
    assert_eq!(
        rep.runs[0].phase,
        Phase::Refused(PortError::DurabilityFlushFailed)
    );
    assert_eq!(rep.runs[0].reports.len(), 1);
    assert!(!rep.runs[0].reports[0].written);
    assert!(rep.runs[0].reports[0].durability_unknown);
    assert!(matches!(
        rep.runs[0].reports[0].outcome,
        ReplaceOutcome::ReplacedDurabilityUnknown { .. }
    ));
    rep.apply(&WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed));
    assert!(rep.check_invariants(CheckOptions::default()).is_empty());

    // Also test #28 case A (stage fsync EIO) and case B (locked fsync EIO): target untouched, no temp left!
    for faults in [
        IoFaults {
            fail_stage_write_enospc: true,
            ..IoFaults::default()
        },
        IoFaults {
            fail_stage_fsync_eio: true,
            ..IoFaults::default()
        },
        IoFaults {
            fail_locked_fsync_eio: true,
            ..IoFaults::default()
        },
    ] {
        let (mut fs_io, h) = seed_single_file("t.toml", b"v = 0\n");
        fs_io.faults = faults;
        let mut w = WorldState::new(
            fs_io,
            vec![KerfRun::new(
                1,
                100,
                ProtocolConfig::repaired(),
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h),
                    new_bytes: b"v = 1\n".to_vec(),
                }],
            )],
        );
        drive_run_to_terminal(&mut w, 0, 30).unwrap();
        assert!(matches!(w.runs[0].phase, Phase::Refused(_)));
        assert_eq!(
            w.fs.read_live_in_root("t.toml").as_deref(),
            Some(&b"v = 0\n"[..])
        );
        assert!(
            w.fs.list_staged_names("").is_empty(),
            "aborted staged temp cleaned up"
        );
        assert_eq!(w.fs.total_flocks_held(), 0);
    }
}

#[test]
fn statement_12_leftover_from_clone_or_crash_issue_31_before_vs_after() {
    let (mut fs, h0) = seed_single_file("t.toml", b"v = 0\n");
    // Leftover `.kerf-tmp-42-0` carried over from another clone or short-lived container with PID 42!
    fs.seed_leftover_in_root("", ".kerf-tmp-42-0", b"leftover from clone A")
        .unwrap();
    let batch = vec![BatchTarget {
        rel_path: "t.toml".into(),
        expected_sha256: Some(h0),
        new_bytes: b"v = 1\n".to_vec(),
    }];

    // Before repair (BaselineBuggy): deterministic `.kerf-tmp-42-0` hits EEXIST and fails!
    let mut buggy = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(
            1,
            42,
            ProtocolConfig::baseline_buggy(),
            batch.clone(),
        )],
    );
    drive_run_to_terminal(&mut buggy, 0, 30).unwrap();
    assert_eq!(
        buggy.runs[0].phase,
        Phase::Refused(PortError::E0101IoError),
        "BaselineBuggy fails on PID-colliding leftover (#31)"
    );

    // After repair (Repaired): succeeds cleanly and does NOT delete another Kerf's leftover!
    let mut rep = WorldState::new(
        fs,
        vec![KerfRun::new(1, 42, ProtocolConfig::repaired(), batch)],
    );
    drive_run_to_terminal(&mut rep, 0, 30).unwrap();
    assert_eq!(rep.runs[0].phase, Phase::Finished);
    assert_eq!(
        rep.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 1\n"[..])
    );
    assert!(
        rep.fs
            .list_staged_names("")
            .contains(&".kerf-tmp-42-0".to_string()),
        "Repaired must never delete an unrelated leftover (#31)"
    );
}

#[test]
fn statement_13_no_change_zero_writes_issue_29_before_vs_after() {
    let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
    let orig_id = fs.file_id_in_root("t.toml").unwrap();
    let batch = vec![BatchTarget {
        rel_path: "t.toml".into(),
        expected_sha256: Some(h0),
        new_bytes: b"v = 0\n".to_vec(), // identical!
    }];

    // Mutant that ignores no_change: writes a new inode!
    let mut mut_cfg = ProtocolConfig::repaired();
    mut_cfg.skip_on_no_change = false;
    let mut mutant = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(1, 100, mut_cfg, batch.clone())],
    );
    drive_run_to_terminal(&mut mutant, 0, 30).unwrap();
    assert!(mutant.fs.write_ops_count > 0);
    assert_ne!(mutant.fs.file_id_in_root("t.toml").unwrap(), orig_id);

    // Repaired: zero write ops, inode unchanged, report says no_change=true, written=false!
    let mut rep = WorldState::new(
        fs,
        vec![KerfRun::new(1, 100, ProtocolConfig::repaired(), batch)],
    );
    drive_run_to_terminal(&mut rep, 0, 30).unwrap();
    assert_eq!(rep.runs[0].phase, Phase::Finished);
    assert_eq!(
        rep.fs.write_ops_count, 0,
        "no_change MUST perform 0 disk writes"
    );
    assert_eq!(rep.fs.file_id_in_root("t.toml").unwrap(), orig_id);
    assert_eq!(rep.runs[0].reports.len(), 1);
    assert!(rep.runs[0].reports[0].no_change);
    assert!(!rep.runs[0].reports[0].written);
}

#[test]
fn issue_34_port_file_identity_and_three_way_outcome_before_vs_after() {
    // Same bytes, DIFFERENT inode replaced between step 1 and atomic_replace_in_root!
    let (mut fs_legacy, h0) = seed_single_file("t.toml", b"v = 0\n");
    let _read_bytes = LegacyFsRead::read_file(&fs_legacy, "t.toml").unwrap();
    fs_legacy
        .outside_save_by_rename("t.toml", b"v = 0\n", true)
        .unwrap();
    // Legacy port has no FileId, so it silently replaces the new inode!
    assert!(
        LegacyFs::atomic_replace_in_root(&mut fs_legacy, &["t.toml"], &h0, b"v = 1\n").is_ok(),
        "LegacyFs (#34) cannot detect same-bytes inode swap!"
    );

    // Repaired port carries FileId from read_file_with_id -> refuses the swapped inode with E0501!
    let (mut fs_rep, h0) = seed_single_file("t.toml", b"v = 0\n");
    let (_bytes, orig_id, _mode) = RepairedFsRead::read_file_with_id(&fs_rep, "t.toml").unwrap();
    let new_id = fs_rep
        .outside_save_by_rename("t.toml", b"v = 0\n", true)
        .unwrap();
    assert_ne!(orig_id, new_id);
    assert_eq!(
        RepairedFs::atomic_replace_in_root_pinned(
            &mut fs_rep,
            &["t.toml"],
            &h0,
            orig_id,
            b"v = 1\n",
        ),
        Err(PortError::E0501StaleOrContended)
    );

    // Repaired port also reports ReplacedDurabilityUnknown on step 8 dir fsync EIO (#34 & #28 case C)
    let (mut fs_eio, h0) = seed_single_file("t.toml", b"v = 0\n");
    let (_b, id, _m) = RepairedFsRead::read_file_with_id(&fs_eio, "t.toml").unwrap();
    fs_eio.faults.fail_dir_fsync_eio = true;
    let outcome =
        RepairedFs::atomic_replace_in_root_pinned(&mut fs_eio, &["t.toml"], &h0, id, b"v = 1\n")
            .unwrap();
    assert!(matches!(
        outcome,
        ReplaceOutcome::ReplacedDurabilityUnknown { .. }
    ));
}

#[test]
fn issue_24_case_4_memfs_flock_ignores_fcntl_lock() {
    let (mut fs, _) = seed_single_file("t.toml", b"v = 0\n");
    let root_outside = fs.open_root(ActorId::Outside(1));
    let fd_outside = fs
        .openat_file_nofollow(ActorId::Outside(1), root_outside, "t.toml")
        .unwrap();
    fs.fcntl_lock_ex_nb(fd_outside).unwrap();

    let root_kerf = fs.open_root(ActorId::Kerf(1));
    let fd_kerf = fs
        .openat_file_nofollow(ActorId::Kerf(1), root_kerf, "t.toml")
        .unwrap();
    // Faithfully models Linux: flock succeeds while another actor holds an fcntl lock!
    assert!(fs.flock_ex_nb(fd_kerf).is_ok());
}

// =============================================================================
// HONEST POSIX LIMIT WITNESSES (facts §7 rows 2, 3, 4, 5, 7)
// =============================================================================

#[test]
fn honest_posix_limits_facts_section_7() {
    let strict_no_gap = CheckOptions {
        enforce_d3a: true,
        allow_posix_final_gap: false,
    };

    // 1. `Limit_SavedByRenameAfterTheSecondLook` (facts §7 row 3):
    //    Outside saveByRename strictly between Step6dStagedRecheck and Step7Rename.
    {
        let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
        let mut w = WorldState::new(
            fs,
            vec![KerfRun::new(
                1,
                100,
                ProtocolConfig::repaired(),
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h0),
                    new_bytes: b"v = 1\n".to_vec(),
                }],
            )],
        );
        while w.runs[0].phase != Phase::Step7Rename {
            assert!(w.apply(&WorldAction::KerfStep(0)));
        }
        assert!(w.apply(&WorldAction::OutsideSaveByRename {
            rel_path: "t.toml".into(),
            bytes: b"v = OUT\n".to_vec(),
            flush: true,
        }));
        drive_run_to_terminal(&mut w, 0, 10).unwrap();
        // Under D2(b) (`allow_posix_final_gap: true`): excused (documented last gap).
        assert!(w.check_invariants(CheckOptions::default()).is_empty());
        // Under D2(c) (`allow_posix_final_gap: false`): witnesses the irreducible POSIX gap!
        assert!(
            w.check_invariants(strict_no_gap)
                .iter()
                .any(|v| v.statement == 1)
        );
    }

    // 2. `Limit_OverwrittenAfterTheHash` (facts §7 row 4):
    //    Outside in-place overwrite between Step6Verify and Step7Rename.
    {
        let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
        let mut w = WorldState::new(
            fs,
            vec![KerfRun::new(
                1,
                100,
                ProtocolConfig::repaired(),
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h0),
                    new_bytes: b"v = 1\n".to_vec(),
                }],
            )],
        );
        while w.runs[0].phase != Phase::Step6aFlushLocked {
            assert!(w.apply(&WorldAction::KerfStep(0)));
        }
        assert!(w.apply(&WorldAction::OutsideOverwrite {
            rel_path: "t.toml".into(),
            bytes: b"v = EDIT\n".to_vec(),
            flush: true,
        }));
        drive_run_to_terminal(&mut w, 0, 20).unwrap();
        assert!(w.check_invariants(CheckOptions::default()).is_empty());
        assert!(
            w.check_invariants(strict_no_gap)
                .iter()
                .any(|v| v.statement == 1)
        );
    }

    // 3. `Limit_OneRenameSetsOffAChain` (facts §7 row 5):
    //    Outside rename after A's 6b -> B locks the new file -> both A and B rename!
    {
        let (fs, h0) = seed_single_file("t.toml", b"v = 0\n");
        let h_out = sha256_hex(b"v = OUT\n");
        let mut w = WorldState::new(
            fs,
            vec![
                KerfRun::new(
                    1,
                    101,
                    ProtocolConfig::repaired(),
                    vec![BatchTarget {
                        rel_path: "t.toml".into(),
                        expected_sha256: Some(h0),
                        new_bytes: b"v = A\n".to_vec(),
                    }],
                ),
                KerfRun::new(
                    2,
                    102,
                    ProtocolConfig::repaired(),
                    vec![BatchTarget {
                        rel_path: "t.toml".into(),
                        expected_sha256: Some(h_out),
                        new_bytes: b"v = B\n".to_vec(),
                    }],
                ),
            ],
        );
        while w.runs[0].phase != Phase::Step7Rename {
            assert!(w.apply(&WorldAction::KerfStep(0)));
        }
        assert!(w.apply(&WorldAction::OutsideSaveByRename {
            rel_path: "t.toml".into(),
            bytes: b"v = OUT\n".to_vec(),
            flush: true,
        }));
        // Now B reads, locks the NEW inode, and finishes completely!
        drive_run_to_terminal(&mut w, 1, 30).unwrap();
        assert_eq!(w.runs[1].phase, Phase::Finished);
        assert_eq!(
            w.fs.read_live_in_root("t.toml").as_deref(),
            Some(&b"v = B\n"[..])
        );
        // Now A executes its already-checked step 7 rename -> overwrites B!
        drive_run_to_terminal(&mut w, 0, 10).unwrap();
        assert_eq!(w.runs[0].phase, Phase::Finished);
        assert_eq!(
            w.fs.read_live_in_root("t.toml").as_deref(),
            Some(&b"v = A\n"[..]),
            "one outside rename after A's 6b causes A and B to collide (facts §7 row 5)"
        );
    }

    // 4. `Limit_TheHashOfAFileThatNeverWas` (facts §7 row 7):
    //    Target starts as "AB"; outside mutates to "AC" before step 6 part 1 (reads "AC"[0..2]="AC"),
    //    wait: target is "ABCD" -> step 1 reads "ABCD", outside mutates to "ABXX", step 6 part 1
    //    reads "AB", outside mutates to "YYCD", step 6 part 2 reads "CD" -> Kerf hashes "ABCD" == H("ABCD")!
    {
        let (fs, h_abcd) = seed_single_file("t.toml", b"ABCD");
        let mut cfg = ProtocolConfig::repaired();
        cfg.chunked_step6_read = true;
        let mut w = WorldState::new(
            fs,
            vec![KerfRun::new(
                1,
                100,
                cfg,
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h_abcd),
                    new_bytes: b"NEW!".to_vec(),
                }],
            )],
        );
        while w.runs[0].phase != Phase::Step6ReadPart1 {
            assert!(w.apply(&WorldAction::KerfStep(0)));
        }
        // Outside mutates file to "ABXX" before part 1 read
        assert!(w.apply(&WorldAction::OutsideOverwrite {
            rel_path: "t.toml".into(),
            bytes: b"ABXX".to_vec(),
            flush: true,
        }));
        assert!(w.apply(&WorldAction::KerfStep(0))); // reads "AB"
        // Outside mutates file to "YYCD" before part 2 read
        assert!(w.apply(&WorldAction::OutsideOverwrite {
            rel_path: "t.toml".into(),
            bytes: b"YYCD".to_vec(),
            flush: true,
        }));
        drive_run_to_terminal(&mut w, 0, 20).unwrap();
        assert_eq!(
            w.runs[0].phase,
            Phase::Finished,
            "torn read concatenates AB + CD = ABCD matching hash of a file that never existed at step 6!"
        );
        assert!(
            w.check_invariants(strict_no_gap)
                .iter()
                .any(|v| v.statement == 1)
        );
    }

    // 5. `Limit_ParentMovedInFinalGap` (facts §7 row 2 / #26):
    //    Parent moved strictly between Step6cRootRecheck and Step7Rename.
    {
        let (fs, h0) = seed_single_file("sub/t.toml", b"v = 0\n");
        let mut w = WorldState::new(
            fs,
            vec![KerfRun::new(
                1,
                100,
                ProtocolConfig::repaired(),
                vec![BatchTarget {
                    rel_path: "sub/t.toml".into(),
                    expected_sha256: Some(h0),
                    new_bytes: b"v = 1\n".to_vec(),
                }],
            )],
        );
        while w.runs[0].phase != Phase::Step7Rename {
            assert!(w.apply(&WorldAction::KerfStep(0)));
        }
        assert!(w.apply(&WorldAction::OutsideMoveParentOutOfRoot {
            sub_name: "sub".into(),
            recreate_leaf: Some(("t.toml".into(), b"v = 0\n".to_vec())),
        }));
        drive_run_to_terminal(&mut w, 0, 10).unwrap();
        assert!(w.check_invariants(CheckOptions::default()).is_empty());
        assert!(
            w.check_invariants(strict_no_gap)
                .iter()
                .any(|v| v.statement == 8)
        );
    }
}

// =============================================================================
// POSITIVE REACHABILITY WITNESSES (proving Repaired is NOT vacuously dead!)
// =============================================================================

#[test]
fn positive_reachability_2_and_3_file_batches_and_crash_recovery() {
    // 1. Happy path 2-file batch completes
    let (fs, ha, hb) = seed_two_files();
    let mut w = WorldState::new(
        fs,
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::repaired(),
            vec![
                BatchTarget {
                    rel_path: "a.toml".into(),
                    expected_sha256: Some(ha),
                    new_bytes: b"a = 1\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "b.toml".into(),
                    expected_sha256: Some(hb),
                    new_bytes: b"b = 1\n".to_vec(),
                },
            ],
        )],
    );
    drive_run_to_terminal(&mut w, 0, 80).unwrap();
    assert_eq!(w.runs[0].phase, Phase::Finished);
    assert_eq!(w.runs[0].reports.len(), 2);
    assert_eq!(w.fs.total_flocks_held(), 0);
    assert!(w.check_invariants(CheckOptions::default()).is_empty());

    // 2. Progress after SIGKILL crash recovery:
    //    Kerf 1 is killed while holding flock -> kernel drops flock -> Kerf 2 completes cleanly!
    let (fs2, h0) = seed_single_file("t.toml", b"v = 0\n");
    let mut w2 = WorldState::new(
        fs2,
        vec![
            KerfRun::new(
                1,
                101,
                ProtocolConfig::repaired(),
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h0.clone()),
                    new_bytes: b"v = 1\n".to_vec(),
                }],
            ),
            KerfRun::new(
                2,
                102,
                ProtocolConfig::repaired(),
                vec![BatchTarget {
                    rel_path: "t.toml".into(),
                    expected_sha256: Some(h0),
                    new_bytes: b"v = 2\n".to_vec(),
                }],
            ),
        ],
    );
    while w2.runs[0].phase != Phase::Step6VerifyIdentityAndHash {
        assert!(w2.apply(&WorldAction::KerfStep(0)));
    }
    assert_eq!(w2.fs.locks_held_by(ActorId::Kerf(1)), 1);
    assert!(w2.apply(&WorldAction::SigkillKerf(0)));
    assert_eq!(w2.fs.total_flocks_held(), 0);
    drive_run_to_terminal(&mut w2, 1, 40).unwrap();
    assert_eq!(w2.runs[1].phase, Phase::Finished);
    assert_eq!(
        w2.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 2\n"[..])
    );
    assert!(w2.check_invariants(CheckOptions::default()).is_empty());

    // 3. Outside writer edits file -> stale run refuses cleanly -> fresh run with new hash succeeds!
    let (fs3, h0) = seed_single_file("t.toml", b"v = 0\n");
    let mut w3 = WorldState::new(
        fs3,
        vec![KerfRun::new(
            1,
            101,
            ProtocolConfig::repaired(),
            vec![BatchTarget {
                rel_path: "t.toml".into(),
                expected_sha256: Some(h0),
                new_bytes: b"v = 1\n".to_vec(),
            }],
        )],
    );
    let (_, vs) = run_schedule(
        w3.clone(),
        &[
            WorldAction::KerfStep(0),
            WorldAction::OutsideOverwrite {
                rel_path: "t.toml".into(),
                bytes: b"v = 9\n".to_vec(),
                flush: true,
            },
        ],
        CheckOptions::default(),
    );
    assert!(vs.is_empty());
    w3.apply(&WorldAction::OutsideOverwrite {
        rel_path: "t.toml".into(),
        bytes: b"v = 9\n".to_vec(),
        flush: true,
    });
    drive_run_to_terminal(&mut w3, 0, 30).unwrap();
    assert_eq!(
        w3.runs[0].phase,
        Phase::Refused(PortError::E0501StaleOrContended)
    );
    let h9 = sha256_hex(b"v = 9\n");
    w3.runs.push(KerfRun::new(
        2,
        102,
        ProtocolConfig::repaired(),
        vec![BatchTarget {
            rel_path: "t.toml".into(),
            expected_sha256: Some(h9),
            new_bytes: b"v = 10\n".to_vec(),
        }],
    ));
    drive_run_to_terminal(&mut w3, 1, 30).unwrap();
    assert_eq!(w3.runs[1].phase, Phase::Finished);
    assert_eq!(
        w3.fs.read_live_in_root("t.toml").as_deref(),
        Some(&b"v = 10\n"[..])
    );
    assert!(w3.check_invariants(CheckOptions::default()).is_empty());
}

#[test]
fn froe_facts_jsonl_emission_from_crash_cuts() {
    // 1. Two-file batch: crash cuts observe BOTH files written, in SEPARATE per-file atomic groups
    //    (matching RFC 4 §4.2(5): per-file atomic, NOT cross-file transactional!).
    let (fs, ha, hb) = seed_two_files();
    let batch_world = WorldState::new(
        fs.clone(),
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::repaired(),
            vec![
                BatchTarget {
                    rel_path: "a.toml".into(),
                    expected_sha256: Some(ha.clone()),
                    new_bytes: b"a = 1\n".to_vec(),
                },
                BatchTarget {
                    rel_path: "b.toml".into(),
                    expected_sha256: Some(hb),
                    new_bytes: b"b = 1\n".to_vec(),
                },
            ],
        )],
    );
    let fact_batch = observe_froe_fact_from_crash_cuts(
        "splice --in-place",
        &batch_world,
        "models/rust-world crash-cut exploration (2-file batch)",
    );
    assert_eq!(fact_batch.observed_writes, vec!["a.toml", "b.toml"]);
    assert_eq!(
        fact_batch.observed_atomic_groups,
        vec![vec!["a.toml".to_string()], vec!["b.toml".to_string()]]
    );
    let jsonl = fact_batch.to_jsonl_line();
    assert_eq!(
        jsonl,
        r#"{"verb":"splice --in-place","observed_writes":["a.toml","b.toml"],"observed_atomic_groups":[["a.toml"],["b.toml"]],"evidence":"models/rust-world crash-cut exploration (2-file batch)"}"#
    );

    // 2. `no_change` batch: crash cuts observe ZERO writes and ZERO atomic groups!
    let nc_world = WorldState::new(
        fs,
        vec![KerfRun::new(
            1,
            100,
            ProtocolConfig::repaired(),
            vec![BatchTarget {
                rel_path: "a.toml".into(),
                expected_sha256: Some(ha),
                new_bytes: b"a = 0\n".to_vec(),
            }],
        )],
    );
    let fact_nc = observe_froe_fact_from_crash_cuts(
        "splice --in-place (no_change)",
        &nc_world,
        "models/rust-world crash-cut exploration (no_change)",
    );
    assert!(fact_nc.observed_writes.is_empty());
    assert!(fact_nc.observed_atomic_groups.is_empty());
    assert_eq!(
        fact_nc.to_jsonl_line(),
        r#"{"verb":"splice --in-place (no_change)","observed_writes":[],"observed_atomic_groups":[],"evidence":"models/rust-world crash-cut exploration (no_change)"}"#
    );
}
