#![forbid(unsafe_code)]
//! Second attack: the size that W3 asks for, and what the search of the world leaves out.
//! The prefixes of the names are explained in `attack_world.rs`.

use std::collections::{BTreeMap, BTreeSet};

use kerf_in_place_world::explorer::observe_froe_fact_from_crash_cuts;
use kerf_in_place_world::memfs::{CrashPolicy, MemFs};
use kerf_in_place_world::protocol::{BatchTarget, KerfRun, ProtocolConfig};
use kerf_in_place_world::wire::sha256_hex;
use kerf_in_place_world::world::{CheckOptions, WorldAction, WorldState};

fn target(path: &str, old: &[u8], new: &[u8]) -> BatchTarget {
    BatchTarget {
        rel_path: path.into(),
        expected_sha256: Some(sha256_hex(old)),
        new_bytes: new.to_vec(),
    }
}

/// Two files in a directory that can be moved, two runs over both files.
fn full_size(cfg: ProtocolConfig) -> WorldState {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("sub/a", b"a0", 0o644).unwrap();
    fs.seed_file_in_root("sub/b", b"b0", 0o644).unwrap();
    let run = |id, a: &[u8], b: &[u8]| {
        KerfRun::new(
            id,
            100 + id,
            cfg,
            vec![target("sub/a", b"a0", a), target("sub/b", b"b0", b)],
        )
    };
    WorldState::new(fs, vec![run(1, b"a1", b"b1"), run(2, b"a2", b"b2")])
}

fn moves(w: &WorldState) -> Vec<WorldAction> {
    let mut m = Vec::new();
    for (p, old) in [("sub/a", b"a0"), ("sub/b", b"b0")] {
        m.push(WorldAction::OutsideSaveByRename {
            rel_path: p.into(),
            bytes: old.to_vec(), // other file, same bytes: the facts sheet lists this writer
            flush: false,
        });
        m.push(WorldAction::OutsideOverwrite {
            rel_path: p.into(),
            bytes: b"x1".to_vec(),
            flush: false,
        });
        m.push(WorldAction::OutsideSaveByRename {
            rel_path: p.into(),
            bytes: b"x2".to_vec(),
            flush: false,
        });
        m.push(WorldAction::OutsideRemove {
            rel_path: p.into(),
            flush: false,
        });
    }
    m.push(WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("a".into(), b"a0".to_vec())),
    });
    m.push(WorldAction::OutsideReplaceWithSymlink {
        rel_path: "sub".into(),
        target: "x".into(),
    });
    for name in w.fs.list_staged_names("sub") {
        m.push(WorldAction::OutsideSwapStaged {
            parent_rel: "sub".into(),
            staged_name: name.clone(),
            foreign_bytes: b"evil".to_vec(),
        });
        m.push(WorldAction::OutsideOverwriteStaged {
            parent_rel: "sub".into(),
            staged_name: name,
            foreign_bytes: b"evil".to_vec(),
        });
    }
    for i in 0..w.runs.len() {
        m.push(WorldAction::SigkillKerf(i));
    }
    for p in [
        CrashPolicy::DropAllUnflushed,
        CrashPolicy::KeepAllUnflushed,
        CrashPolicy::KeepFilesDropDirs,
        CrashPolicy::KeepDirsDropUnflushedFiles,
    ] {
        m.push(WorldAction::SystemCrash(p));
    }
    m
}

/// The author's searches have no staged-name moves and never this size. Counts to the end or a cap.
/// Time: about 160 s in a debug build, 40 s with `--release`.
#[test]
fn measure_the_search_at_the_size_that_w3_asks_for() {
    for (max_moves, cap) in [(1, usize::MAX), (2, 2_000_000)] {
        let key = |w: &WorldState, used: usize| {
            use std::hash::{DefaultHasher, Hash, Hasher};
            let mut h = DefaultHasher::new();
            // The moves already used are part of the key, unlike in the author's search.
            (w.dedup_key(), used).hash(&mut h);
            h.finish()
        };
        let start = full_size(ProtocolConfig::repaired());
        let mut seen = BTreeSet::from([key(&start, 0)]);
        let mut stack = vec![(start, 0, Vec::<WorldAction>::new())];
        let (mut visited, mut depth) = (0, 0);
        let mut kinds: BTreeMap<u8, (usize, Vec<WorldAction>, String)> = BTreeMap::new();
        while let Some((w, used, trace)) = stack.pop() {
            if visited >= cap {
                stack.push((w, used, trace));
                break;
            }
            visited += 1;
            depth = depth.max(trace.len());
            if let Some(v) = w.check_invariants(CheckOptions::default()).first() {
                let e = kinds
                    .entry(v.statement)
                    .or_insert((0, trace.clone(), v.detail.clone()));
                e.0 += 1;
                if trace.len() < e.1.len() {
                    (e.1, e.2) = (trace, v.detail.clone());
                }
                continue;
            }
            let mut next: Vec<(WorldAction, usize)> =
                (0..2).map(|i| (WorldAction::KerfStep(i), used)).collect();
            if used < max_moves {
                next.extend(moves(&w).into_iter().map(|a| (a, used + 1)));
            }
            for (act, used) in next {
                let mut n = w.clone();
                if n.apply(&act) && seen.insert(key(&n, used)) {
                    let mut t = trace.clone();
                    t.push(act);
                    stack.push((n, used, t));
                }
            }
        }
        println!(
            "full size, {max_moves} move(s): visited={visited} depth={depth} left={} kinds failing={}",
            stack.len(),
            kinds.len()
        );
        for (s, (n, t, d)) in kinds {
            println!(
                "  statement {s}: {n} states, shortest {} steps {t:?}\n    {d}",
                t.len()
            );
        }
    }
}

/// Killed and crashed runs, and changes to a file's mode, are missing from the facts.
#[test]
fn measure_what_the_facts_leave_out() {
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t", b"v0", 0o644).unwrap();
    let w = WorldState::new(
        fs,
        vec![KerfRun::new(
            1,
            1,
            ProtocolConfig::repaired(),
            vec![target("t", b"v0", b"v1")],
        )],
    );
    println!(
        "{}",
        observe_froe_fact_from_crash_cuts("v", &w, "e").to_jsonl_line()
    );
}

fn save(p: &str, bytes: &[u8]) -> WorldAction {
    WorldAction::OutsideSaveByRename {
        rel_path: p.into(),
        bytes: bytes.to_vec(),
        flush: false,
    }
}

/// Plays steps of the runs ("0"/"1") and outside moves ("x", taken in order) and prints each phase.
fn play(steps: &str, outside: &[WorldAction]) -> WorldState {
    let mut w = full_size(ProtocolConfig::repaired());
    let mut outside = outside.iter();
    for c in steps.chars() {
        let act = match c {
            '0' => WorldAction::KerfStep(0),
            '1' => WorldAction::KerfStep(1),
            _ => outside.next().unwrap().clone(),
        };
        let before: Vec<String> = w.runs.iter().map(|r| format!("{:?}", r.phase)).collect();
        assert!(w.apply(&act), "{act:?} changed nothing");
        println!("  {act:?} at {before:?}");
    }
    for r in &w.runs {
        println!("  run {}: {:?} {:?}", r.id, r.phase, r.reports);
    }
    println!(
        "  a={:?} b={:?}",
        w.fs.read_live_in_root("sub/a"),
        w.fs.read_live_in_root("sub/b")
    );
    w
}

fn fails(w: &WorldState, statement: u8) -> bool {
    let v = w.check_invariants(CheckOptions::default());
    println!("  {v:?}");
    v.iter().any(|v| v.statement == statement)
}

/// README limit 3: after one outside save by rename in the last gap of run 2, run 1 gets the lock of
/// the new file, and the two runs overwrite each other. The plain options do not excuse it, so a
/// search of full size stops here. Issue: #22.
#[test]
fn limit_statement_1_fails_after_one_save_with_the_same_bytes() {
    let w = play("1111111111x1100000000001000", &[save("sub/a", b"a0")]);
    assert!(fails(&w, 1));
}

/// False alarm: run 2 writes into the directory that was moved away, and `sub/a` keeps
/// the bytes of run 1. Issue: #38.
#[test]
fn limit_statement_3_false_alarm_after_the_parent_moved_and_came_back() {
    let moved = WorldAction::OutsideMoveParentOutOfRoot {
        sub_name: "sub".into(),
        recreate_leaf: Some(("a".into(), b"a0".to_vec())),
    };
    let w = play(
        "11111111111xx1000000000000000",
        &[moved, save("sub/b", b"b0")],
    );
    let mut w = w;
    while w.runs[0].reports.is_empty() && w.apply(&WorldAction::KerfStep(0)) {}
    w.apply(&WorldAction::KerfStep(1));
    assert!(!w.runs[1].commits[0].landed_under_root);
    assert_eq!(w.fs.read_live_in_root("sub/a").unwrap(), b"a1");
    assert!(fails(&w, 3));
}

/// One outside save without a sync in the last gap of run 2; run 1 then syncs the directory, and after
/// the crash `sub/b` is empty. Not among the limits of the README. Issue: #37.
#[test]
fn limit_statement_4_fails_when_the_other_run_syncs_the_directory() {
    let w = play(
        "1111111111110000001111111111x110001x",
        &[
            save("sub/b", b"x2"),
            WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed),
        ],
    );
    assert_eq!(w.fs.read_live_in_root("sub/b").unwrap(), b"");
    assert!(fails(&w, 4));
}

/// The classic empty file after a crash: the rename reached the disk, the contents did not. No policy
/// used to give it.
#[test]
fn closed_a_crash_can_keep_a_rename_and_lose_the_contents() {
    use kerf_in_place_world::memfs::ActorId;
    let k = ActorId::Kerf(1);
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t", b"old", 0o644).unwrap();
    let d = fs.open_root(k);
    let f = fs.create_excl_nofollow(k, d, "s", 0o600).unwrap();
    fs.write_all_and_chmod(f, b"new", 0o644, true).unwrap();
    fs.renameat(d, "s", d, "t").unwrap();
    fs.system_crash(CrashPolicy::KeepDirsDropUnflushedFiles);
    assert_eq!(fs.read_live_in_root("t").as_deref(), Some(&b""[..]));
}
