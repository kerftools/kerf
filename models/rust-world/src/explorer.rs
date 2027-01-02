//! Bounded exhaustive BFS/DFS interleaving explorer, progress-in-search verification (`W3`/`W7`),
//! deterministic schedule runner, and `froe --facts` observed-write JSONL emitter (`W8`).
//!
//! Rules enforced here:
//! - `W3`: Every search tracks exact `states_visited`, `frontier_remaining`, and `exhausted: bool`.
//!   `assert_exhausted_clean()` FAILS if the search stopped at a state or depth bound without
//!   exhausting the graph!
//! - `W7`: Progress is checked INSIDE the search: `deadlocked_non_terminal_leaves > 0` catches
//!   dead-rename/stuck mutants directly inside BFS/DFS, and `verify_post_leaf_recovery` verifies
//!   that a fresh clean run can complete from every reachable post-crash/post-kill leaf state!
//! - `W8`: `observe_froe_fact_from_crash_cuts` derives `observed_writes` and
//!   `observed_atomic_groups` strictly from observed `MemFs` disk state across crash cuts —
//!   NEVER from `SpliceReportV1`!

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::memfs::CrashPolicy;
use crate::protocol::{BatchTarget, KerfRun, Phase, ProtocolConfig};
use crate::wire::sha256_hex;
use crate::world::{CheckOptions, Violation, WorldAction, WorldDedupKey, WorldState};

/// Result of a bounded exhaustive BFS or DFS exploration.
#[derive(Clone, Debug)]
pub struct ExplorationReport {
    pub states_visited: usize,
    pub max_depth_reached: usize,
    /// Number of queued/pruned states still unexplored when the search stopped (0 iff `exhausted`).
    pub frontier_remaining: usize,
    /// True iff the entire reachable state graph was explored without hitting `max_depth` or `max_states`.
    pub exhausted: bool,
    pub terminal_runs_completed: usize,
    pub multi_file_batches_completed: usize,
    /// States where at least one run was non-terminal yet NO Kerf step was enabled (deadlock/dead-replace!).
    pub deadlocked_non_terminal_leaves: usize,
    /// Terminal leaf states where a subsequent fresh clean Kerf run failed to make progress (`W7`).
    pub post_leaf_recovery_failures: usize,
    pub counterexample: Option<Counterexample>,
}

impl ExplorationReport {
    /// Strict `W3` + `W7` assertion: FAILS if any invariant failed, if any run deadlocked,
    /// if post-leaf recovery failed, OR if the search hit its state/depth bound before exhausting!
    pub fn assert_exhausted_clean(&self, label: &str) {
        if let Some(ref ce) = self.counterexample {
            panic!("{label}: counterexample found:\n{}", ce.format_trace());
        }
        assert!(
            self.exhausted && self.frontier_remaining == 0,
            "{label}: search did NOT exhaust graph (visited={}, depth={}, frontier_remaining={})",
            self.states_visited,
            self.max_depth_reached,
            self.frontier_remaining
        );
        assert_eq!(
            self.deadlocked_non_terminal_leaves, 0,
            "{label}: search found {} deadlocked non-terminal leaf state(s) (W7 progress violation!)",
            self.deadlocked_non_terminal_leaves
        );
        assert_eq!(
            self.post_leaf_recovery_failures, 0,
            "{label}: search found {} post-leaf recovery failure(s) (W7 progress violation!)",
            self.post_leaf_recovery_failures
        );
    }
}

/// Minimal concrete counterexample trace discovered by BFS/DFS.
#[derive(Clone, Debug)]
pub struct Counterexample {
    pub violation: Violation,
    pub trace: Vec<WorldAction>,
}

impl Counterexample {
    #[must_use]
    pub fn format_trace(&self) -> String {
        let mut out = format!(
            "Statement {} ({}): {}\nMinimal trace ({} steps):\n",
            self.violation.statement,
            self.violation.label,
            self.violation.detail,
            self.trace.len()
        );
        for (i, act) in self.trace.iter().enumerate() {
            use std::fmt::Write as _;
            let _ = writeln!(&mut out, "  {:02}. {act:?}", i + 1);
        }
        out
    }
}

/// Adversary capability budget for BFS/DFS exploration.
#[derive(Clone, Debug, Default)]
pub struct AdversaryBudget {
    pub outside_actions: Vec<WorldAction>,
    pub allow_sigkill: bool,
    pub allow_crash_drop_unflushed: bool,
    /// Include ALL 4 crash policies (`DropAllUnflushed`, `KeepAllUnflushed`,
    /// `KeepFilesDropDirs`, `KeepDirsDropUnflushedFiles`) as first-class search moves.
    pub allow_all_crash_policies: bool,
    /// Maximum number of non-Kerf adversary actions per trace.
    pub max_adversary_moves: usize,
    /// `W7`: at every terminal leaf state, verify that a fresh clean Kerf run on any surviving
    /// regular target file completes with `Phase::Finished` and 0 locks held.
    pub check_post_leaf_recovery: bool,
}

fn crash_actions(budget: &AdversaryBudget) -> Vec<WorldAction> {
    if budget.allow_all_crash_policies {
        vec![
            WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed),
            WorldAction::SystemCrash(CrashPolicy::KeepAllUnflushed),
            WorldAction::SystemCrash(CrashPolicy::KeepFilesDropDirs),
            WorldAction::SystemCrash(CrashPolicy::KeepDirsDropUnflushedFiles),
        ]
    } else if budget.allow_crash_drop_unflushed {
        vec![WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed)]
    } else {
        Vec::new()
    }
}

/// Verify `W7` post-leaf recovery: given a terminal leaf `state` (after crashes, kills, or
/// outside writes), pick the first target path that still exists as a regular file inside
/// `--root` and verify that a fresh clean `ProtocolConfig::repaired()` run completes it!
fn verify_leaf_recovery(state: &WorldState) -> bool {
    let mut candidate_paths = BTreeSet::new();
    for run in &state.runs {
        for b in &run.batch {
            candidate_paths.insert(b.rel_path.clone());
        }
    }
    let Some((path, cur_bytes)) = candidate_paths
        .into_iter()
        .find_map(|p| state.fs.read_live_in_root(&p).map(|b| (p, b)))
    else {
        return true; // All targets were removed/symlinked by adversary; nothing to recover.
    };
    let mut fresh = WorldState::new(
        state.fs.clone(),
        vec![KerfRun::new(
            999,
            999,
            ProtocolConfig::repaired(),
            vec![BatchTarget {
                rel_path: path.clone(),
                expected_sha256: Some(sha256_hex(&cur_bytes)),
                new_bytes: b"recovered = 1\n".to_vec(),
            }],
        )],
    );
    if drive_run_to_terminal(&mut fresh, 0, 50).is_err() {
        return false;
    }
    fresh.runs[0].phase == Phase::Finished
        && fresh.fs.total_flocks_held() == 0
        && fresh.fs.read_live_in_root(&path).as_deref() == Some(&b"recovered = 1\n"[..])
}

/// Run a bounded exhaustive BFS exploring ALL interleavings of Kerf steps and configured
/// adversary actions up to `max_depth` steps and `max_states` unique states.
#[must_use]
pub fn explore_bfs(
    initial: WorldState,
    budget: &AdversaryBudget,
    opts: CheckOptions,
    max_depth: usize,
    max_states: usize,
) -> ExplorationReport {
    let mut visited: BTreeSet<WorldDedupKey> = BTreeSet::new();
    let mut queue: VecDeque<(WorldState, Vec<WorldAction>, usize)> = VecDeque::new();
    visited.insert(initial.dedup_key());
    queue.push_back((initial, Vec::new(), 0));

    let mut states_visited = 0usize;
    let mut max_depth_reached = 0usize;
    let mut pruned_by_depth = 0usize;
    let mut hit_state_bound = false;
    let mut terminal_runs_completed = 0usize;
    let mut multi_file_batches_completed = 0usize;
    let mut deadlocked_non_terminal_leaves = 0usize;
    let mut post_leaf_recovery_failures = 0usize;
    let crashes = crash_actions(budget);

    while let Some((state, trace, adv_used)) = queue.pop_front() {
        if states_visited >= max_states {
            hit_state_bound = true;
            queue.push_front((state, trace, adv_used));
            break;
        }
        states_visited += 1;
        max_depth_reached = max_depth_reached.max(trace.len());

        let mut any_non_terminal = false;
        for run in &state.runs {
            if !run.is_terminal() {
                any_non_terminal = true;
            }
            if run.phase == Phase::Finished {
                terminal_runs_completed += 1;
                if run.batch.len() >= 2 && run.reports.len() == run.batch.len() {
                    multi_file_batches_completed += 1;
                }
            }
        }

        let violations = state.check_invariants(opts);
        if let Some(first) = violations.into_iter().next() {
            return ExplorationReport {
                states_visited,
                max_depth_reached,
                frontier_remaining: queue.len() + pruned_by_depth,
                exhausted: false,
                terminal_runs_completed,
                multi_file_batches_completed,
                deadlocked_non_terminal_leaves,
                post_leaf_recovery_failures,
                counterexample: Some(Counterexample {
                    violation: first,
                    trace,
                }),
            };
        }

        if !any_non_terminal && budget.check_post_leaf_recovery && !verify_leaf_recovery(&state) {
            post_leaf_recovery_failures += 1;
        }

        // 1. Expand all enabled Kerf steps and check for deadlocked non-terminal runs (W7!)
        let mut kerf_progressed_any = false;
        for idx in 0..state.runs.len() {
            if state.runs[idx].is_terminal() {
                continue;
            }
            let act = WorldAction::KerfStep(idx);
            let mut next = state.clone();
            if next.apply(&act) {
                kerf_progressed_any = true;
                if trace.len() >= max_depth {
                    pruned_by_depth += 1;
                } else if visited.insert(next.dedup_key()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act);
                    queue.push_back((next, next_trace, adv_used));
                }
            }
        }
        if any_non_terminal && !kerf_progressed_any {
            deadlocked_non_terminal_leaves += 1;
        }

        if trace.len() >= max_depth {
            continue;
        }

        // 2. Expand configured adversary moves if budget remains
        if adv_used < budget.max_adversary_moves {
            for act in &budget.outside_actions {
                let mut next = state.clone();
                if next.apply(act) && visited.insert(next.dedup_key()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act.clone());
                    queue.push_back((next, next_trace, adv_used + 1));
                }
            }
            if budget.allow_sigkill {
                for idx in 0..state.runs.len() {
                    if state.runs[idx].is_terminal() {
                        continue;
                    }
                    let act = WorldAction::SigkillKerf(idx);
                    let mut next = state.clone();
                    if next.apply(&act) && visited.insert(next.dedup_key()) {
                        let mut next_trace = trace.clone();
                        next_trace.push(act);
                        queue.push_back((next, next_trace, adv_used + 1));
                    }
                }
            }
            for act in &crashes {
                let mut next = state.clone();
                if next.apply(act) && visited.insert(next.dedup_key()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act.clone());
                    queue.push_back((next, next_trace, adv_used + 1));
                }
            }
        }
    }

    let frontier_remaining = queue.len() + pruned_by_depth;
    let exhausted = !hit_state_bound && frontier_remaining == 0;
    ExplorationReport {
        states_visited,
        max_depth_reached,
        frontier_remaining,
        exhausted,
        terminal_runs_completed,
        multi_file_batches_completed,
        deadlocked_non_terminal_leaves,
        post_leaf_recovery_failures,
        counterexample: None,
    }
}

/// Run a bounded depth-first interleaving explorer with the exact same `W3`/`W7` guarantees.
#[must_use]
pub fn explore_dfs(
    initial: WorldState,
    budget: &AdversaryBudget,
    opts: CheckOptions,
    max_depth: usize,
    max_states: usize,
) -> ExplorationReport {
    let mut visited: BTreeSet<WorldDedupKey> = BTreeSet::new();
    let mut stack: Vec<(WorldState, Vec<WorldAction>, usize)> = Vec::new();
    visited.insert(initial.dedup_key());
    stack.push((initial, Vec::new(), 0));

    let mut states_visited = 0usize;
    let mut max_depth_reached = 0usize;
    let mut pruned_by_depth = 0usize;
    let mut hit_state_bound = false;
    let mut terminal_runs_completed = 0usize;
    let mut multi_file_batches_completed = 0usize;
    let mut deadlocked_non_terminal_leaves = 0usize;
    let mut post_leaf_recovery_failures = 0usize;
    let crashes = crash_actions(budget);

    while let Some((state, trace, adv_used)) = stack.pop() {
        if states_visited >= max_states {
            hit_state_bound = true;
            stack.push((state, trace, adv_used));
            break;
        }
        states_visited += 1;
        max_depth_reached = max_depth_reached.max(trace.len());

        let mut any_non_terminal = false;
        for run in &state.runs {
            if !run.is_terminal() {
                any_non_terminal = true;
            }
            if run.phase == Phase::Finished {
                terminal_runs_completed += 1;
                if run.batch.len() >= 2 && run.reports.len() == run.batch.len() {
                    multi_file_batches_completed += 1;
                }
            }
        }

        let violations = state.check_invariants(opts);
        if let Some(first) = violations.into_iter().next() {
            return ExplorationReport {
                states_visited,
                max_depth_reached,
                frontier_remaining: stack.len() + pruned_by_depth,
                exhausted: false,
                terminal_runs_completed,
                multi_file_batches_completed,
                deadlocked_non_terminal_leaves,
                post_leaf_recovery_failures,
                counterexample: Some(Counterexample {
                    violation: first,
                    trace,
                }),
            };
        }

        if !any_non_terminal && budget.check_post_leaf_recovery && !verify_leaf_recovery(&state) {
            post_leaf_recovery_failures += 1;
        }

        // Push adversary moves first so Kerf steps are popped first (reaching deep completion fast!)
        if trace.len() < max_depth && adv_used < budget.max_adversary_moves {
            for act in crashes.iter().rev() {
                let mut next = state.clone();
                if next.apply(act) && visited.insert(next.dedup_key()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act.clone());
                    stack.push((next, next_trace, adv_used + 1));
                }
            }
            if budget.allow_sigkill {
                for idx in (0..state.runs.len()).rev() {
                    if state.runs[idx].is_terminal() {
                        continue;
                    }
                    let act = WorldAction::SigkillKerf(idx);
                    let mut next = state.clone();
                    if next.apply(&act) && visited.insert(next.dedup_key()) {
                        let mut next_trace = trace.clone();
                        next_trace.push(act);
                        stack.push((next, next_trace, adv_used + 1));
                    }
                }
            }
            for act in budget.outside_actions.iter().rev() {
                let mut next = state.clone();
                if next.apply(act) && visited.insert(next.dedup_key()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act.clone());
                    stack.push((next, next_trace, adv_used + 1));
                }
            }
        }

        let mut kerf_progressed_any = false;
        for idx in (0..state.runs.len()).rev() {
            if state.runs[idx].is_terminal() {
                continue;
            }
            let act = WorldAction::KerfStep(idx);
            let mut next = state.clone();
            if next.apply(&act) {
                kerf_progressed_any = true;
                if trace.len() >= max_depth {
                    pruned_by_depth += 1;
                } else if visited.insert(next.dedup_key()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act);
                    stack.push((next, next_trace, adv_used));
                }
            }
        }
        if any_non_terminal && !kerf_progressed_any {
            deadlocked_non_terminal_leaves += 1;
        }
    }

    let frontier_remaining = stack.len() + pruned_by_depth;
    let exhausted = !hit_state_bound && frontier_remaining == 0;
    ExplorationReport {
        states_visited,
        max_depth_reached,
        frontier_remaining,
        exhausted,
        terminal_runs_completed,
        multi_file_batches_completed,
        deadlocked_non_terminal_leaves,
        post_leaf_recovery_failures,
        counterexample: None,
    }
}

/// Replay a fixed deterministic schedule and return all invariant violations found at any step.
#[must_use]
pub fn run_schedule(
    mut state: WorldState,
    schedule: &[WorldAction],
    opts: CheckOptions,
) -> (WorldState, Vec<Violation>) {
    let mut all_violations = state.check_invariants(opts);
    for act in schedule {
        let _ = state.apply(act);
        let vs = state.check_invariants(opts);
        for v in vs {
            if !all_violations.contains(&v) {
                all_violations.push(v);
            }
        }
    }
    (state, all_violations)
}

/// Drive a single Kerf run to completion (or up to `max_steps`) with no interference.
pub fn drive_run_to_terminal(
    state: &mut WorldState,
    run_idx: usize,
    max_steps: usize,
) -> Result<usize, String> {
    for step in 0..max_steps {
        if state.runs[run_idx].is_terminal() {
            return Ok(step);
        }
        let progressed = state.apply(&WorldAction::KerfStep(run_idx));
        if !progressed {
            return Err(format!(
                "Kerf run {} deadlocked/stuck in phase {:?} after {} steps",
                state.runs[run_idx].id, state.runs[run_idx].phase, step
            ));
        }
    }
    if state.runs[run_idx].is_terminal() {
        Ok(max_steps)
    } else {
        Err(format!(
            "Kerf run {} did not terminate within {} steps (stuck in {:?})",
            state.runs[run_idx].id, max_steps, state.runs[run_idx].phase
        ))
    }
}

/// Observed fact line matching `froe --facts <facts.jsonl>` schema (`W8`):
/// `{"verb":"...","observed_writes":["..."],"observed_atomic_groups":[["..."]],"evidence":"..."}`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FroeFactRecord {
    pub verb: String,
    pub observed_writes: Vec<String>,
    pub observed_atomic_groups: Vec<Vec<String>>,
    pub evidence: String,
}

impl FroeFactRecord {
    /// Serialize as one deterministic compact JSONL record (RFC 8259 compliant, zero extra deps).
    #[must_use]
    pub fn to_jsonl_line(&self) -> String {
        fn esc(s: &str) -> String {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            for ch in s.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => {
                        use std::fmt::Write as _;
                        let _ = write!(&mut out, "\\u{:04x}", c as u32);
                    }
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        }

        let writes = self
            .observed_writes
            .iter()
            .map(|w| esc(w))
            .collect::<Vec<_>>()
            .join(",");
        let groups = self
            .observed_atomic_groups
            .iter()
            .map(|g| {
                let inner = g.iter().map(|p| esc(p)).collect::<Vec<_>>().join(",");
                format!("[{inner}]")
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"verb\":{},\"observed_writes\":[{writes}],\"observed_atomic_groups\":[{groups}],\"evidence\":{}}}",
            esc(&self.verb),
            esc(&self.evidence),
        )
    }
}

/// Snapshot ALL paths across both `--root` and `outside` (`outside/<path>`) for `W8` observation.
fn snapshot_all_paths(fs: &crate::memfs::MemFs) -> BTreeMap<String, Vec<u8>> {
    let mut all = fs.snapshot_root_tree();
    for (p, b) in fs.snapshot_outside_tree() {
        all.insert(format!("outside/{p}"), b);
    }
    all
}

fn is_ephemeral_temp(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|leaf| leaf.starts_with(".kerf-tmp-"))
}

/// Derive a `FroeFactRecord` strictly from **observed `MemFs` disk mutations** across every
/// step and crash cut (`W8` — NEVER reads `SpliceReportV1`!).
///
/// Inspects ALL `MemFs` paths (both `--root` and `outside/`, creations, modifications,
/// deletions/unlinks, and persistent leftovers after completion). Even if step 8
/// `fsync(parent)` returns `EIO` (so Kerf reports `written: false`), any path whose bytes
/// changed on disk is accurately recorded in `observed_writes`.
#[must_use]
pub fn observe_froe_fact_from_crash_cuts(
    verb: &str,
    initial: &WorldState,
    evidence: &str,
) -> FroeFactRecord {
    let initial_tree = snapshot_all_paths(&initial.fs);
    let mut run_state = initial.clone();
    let mut written_paths = BTreeSet::new();
    let mut observed_trees: Vec<BTreeMap<String, Vec<u8>>> = Vec::new();

    let record_diffs = |cur: &BTreeMap<String, Vec<u8>>,
                        include_temps: bool,
                        out: &mut BTreeSet<String>| {
        for (path, bytes) in cur {
            if (!include_temps && is_ephemeral_temp(path)) || initial_tree.get(path) == Some(bytes)
            {
                continue;
            }
            out.insert(path.clone());
        }
        for path in initial_tree.keys() {
            if (!include_temps && is_ephemeral_temp(path)) || cur.contains_key(path) {
                continue;
            }
            out.insert(path.clone());
        }
    };

    for _ in 0..80 {
        let terminal = run_state.runs.first().is_none_or(|r| r.is_terminal());
        let live_tree = snapshot_all_paths(&run_state.fs);
        // On terminal state, ALSO report any leaked `.kerf-tmp-*` leftover still present on disk!
        record_diffs(&live_tree, terminal, &mut written_paths);
        observed_trees.push(live_tree);

        for policy in [
            CrashPolicy::DropAllUnflushed,
            CrashPolicy::KeepDirsDropUnflushedFiles,
        ] {
            let mut crashed = run_state.clone();
            crashed.apply(&WorldAction::SystemCrash(policy));
            let crash_tree = snapshot_all_paths(&crashed.fs);
            record_diffs(&crash_tree, false, &mut written_paths);
            observed_trees.push(crash_tree);
        }

        if terminal {
            break;
        }
        let _ = run_state.apply(&WorldAction::KerfStep(0));
    }

    // Group observed written paths that ALWAYS flip together across every live step & crash cut;
    // paths that can appear written while another written path is still old are in separate groups!
    let written_vec: Vec<String> = written_paths.into_iter().collect();
    let mut groups: Vec<Vec<String>> = Vec::new();
    for path in &written_vec {
        let init_b = initial_tree.get(path);
        let pattern: Vec<bool> = observed_trees
            .iter()
            .map(|t| t.get(path) != init_b)
            .collect();

        let mut placed = false;
        for group in &mut groups {
            let rep_path = &group[0];
            let rep_init = initial_tree.get(rep_path);
            let rep_pattern: Vec<bool> = observed_trees
                .iter()
                .map(|t| t.get(rep_path) != rep_init)
                .collect();
            if pattern == rep_pattern {
                group.push(path.clone());
                placed = true;
                break;
            }
        }
        if !placed {
            groups.push(vec![path.clone()]);
        }
    }

    FroeFactRecord {
        verb: verb.to_string(),
        observed_writes: written_vec,
        observed_atomic_groups: groups,
        evidence: evidence.to_string(),
    }
}
