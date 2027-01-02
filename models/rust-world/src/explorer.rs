//! Bounded exhaustive BFS interleaving explorer and deterministic schedule runner.
//!
//! BFS guarantees that when an invariant fails (either under `BaselineBuggy` or under
//! a planted mutant), the explorer returns a **minimal-length concrete counterexample trace**
//! ready for inspection or replay.

use std::collections::{BTreeSet, VecDeque};

use crate::memfs::CrashPolicy;
use crate::world::{CheckOptions, Violation, WorldAction, WorldState};

/// Result of a bounded exhaustive BFS or DFS exploration.
#[derive(Clone, Debug)]
pub struct ExplorationReport {
    pub states_visited: usize,
    pub max_depth_reached: usize,
    pub terminal_runs_completed: usize,
    pub multi_file_batches_completed: usize,
    pub counterexample: Option<Counterexample>,
}

/// Minimal concrete counterexample trace discovered by BFS.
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

/// Adversary capability budget for BFS exploration.
#[derive(Clone, Debug, Default)]
pub struct AdversaryBudget {
    pub outside_actions: Vec<WorldAction>,
    pub allow_sigkill: bool,
    pub allow_crash_drop_unflushed: bool,
    /// Maximum number of non-Kerf adversary actions per trace (keeps BFS tight and fast).
    pub max_adversary_moves: usize,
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
    let mut visited: BTreeSet<WorldState> = BTreeSet::new();
    let mut queue: VecDeque<(WorldState, Vec<WorldAction>, usize)> = VecDeque::new();
    visited.insert(initial.clone());
    queue.push_back((initial, Vec::new(), 0));

    let mut states_visited = 0usize;
    let mut max_depth_reached = 0usize;
    let mut terminal_runs_completed = 0usize;
    let mut multi_file_batches_completed = 0usize;

    while let Some((state, trace, adv_used)) = queue.pop_front() {
        states_visited += 1;
        max_depth_reached = max_depth_reached.max(trace.len());
        for run in &state.runs {
            if run.phase == crate::protocol::Phase::Finished {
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
                terminal_runs_completed,
                multi_file_batches_completed,
                counterexample: Some(Counterexample {
                    violation: first,
                    trace,
                }),
            };
        }

        if trace.len() >= max_depth || states_visited >= max_states {
            continue;
        }

        // 1. Expand all enabled Kerf steps
        for idx in 0..state.runs.len() {
            if state.runs[idx].is_terminal() {
                continue;
            }
            let act = WorldAction::KerfStep(idx);
            let mut next = state.clone();
            if next.apply(&act) && visited.insert(next.clone()) {
                let mut next_trace = trace.clone();
                next_trace.push(act);
                queue.push_back((next, next_trace, adv_used));
            }
        }

        // 2. Expand configured adversary moves if budget remains
        if adv_used < budget.max_adversary_moves {
            for act in &budget.outside_actions {
                let mut next = state.clone();
                if next.apply(act) && visited.insert(next.clone()) {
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
                    if next.apply(&act) && visited.insert(next.clone()) {
                        let mut next_trace = trace.clone();
                        next_trace.push(act);
                        queue.push_back((next, next_trace, adv_used + 1));
                    }
                }
            }
            if budget.allow_crash_drop_unflushed {
                let act = WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed);
                let mut next = state.clone();
                if next.apply(&act) && visited.insert(next.clone()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act);
                    queue.push_back((next, next_trace, adv_used + 1));
                }
            }
        }
    }

    ExplorationReport {
        states_visited,
        max_depth_reached,
        terminal_runs_completed,
        multi_file_batches_completed,
        counterexample: None,
    }
}

/// Run a bounded depth-first interleaving explorer that reaches full multi-file batch
/// completion depths (`max_depth` >= 40) immediately and tracks `multi_file_batches_completed`.
#[must_use]
pub fn explore_dfs(
    initial: WorldState,
    budget: &AdversaryBudget,
    opts: CheckOptions,
    max_depth: usize,
    max_states: usize,
) -> ExplorationReport {
    let mut visited: BTreeSet<WorldState> = BTreeSet::new();
    let mut stack: Vec<(WorldState, Vec<WorldAction>, usize)> = Vec::new();
    visited.insert(initial.clone());
    stack.push((initial, Vec::new(), 0));

    let mut states_visited = 0usize;
    let mut max_depth_reached = 0usize;
    let mut terminal_runs_completed = 0usize;
    let mut multi_file_batches_completed = 0usize;

    while let Some((state, trace, adv_used)) = stack.pop() {
        states_visited += 1;
        max_depth_reached = max_depth_reached.max(trace.len());
        for run in &state.runs {
            if run.phase == crate::protocol::Phase::Finished {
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
                terminal_runs_completed,
                multi_file_batches_completed,
                counterexample: Some(Counterexample {
                    violation: first,
                    trace,
                }),
            };
        }

        if trace.len() >= max_depth || states_visited >= max_states {
            continue;
        }

        // Push adversary moves first so Kerf steps are popped first (reaching deep completion fast!)
        if adv_used < budget.max_adversary_moves {
            if budget.allow_crash_drop_unflushed {
                let act = WorldAction::SystemCrash(CrashPolicy::DropAllUnflushed);
                let mut next = state.clone();
                if next.apply(&act) && visited.insert(next.clone()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act);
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
                    if next.apply(&act) && visited.insert(next.clone()) {
                        let mut next_trace = trace.clone();
                        next_trace.push(act);
                        stack.push((next, next_trace, adv_used + 1));
                    }
                }
            }
            for act in budget.outside_actions.iter().rev() {
                let mut next = state.clone();
                if next.apply(act) && visited.insert(next.clone()) {
                    let mut next_trace = trace.clone();
                    next_trace.push(act.clone());
                    stack.push((next, next_trace, adv_used + 1));
                }
            }
        }

        for idx in (0..state.runs.len()).rev() {
            if state.runs[idx].is_terminal() {
                continue;
            }
            let act = WorldAction::KerfStep(idx);
            let mut next = state.clone();
            if next.apply(&act) && visited.insert(next.clone()) {
                let mut next_trace = trace.clone();
                next_trace.push(act);
                stack.push((next, next_trace, adv_used));
            }
        }
    }

    ExplorationReport {
        states_visited,
        max_depth_reached,
        terminal_runs_completed,
        multi_file_batches_completed,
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
/// Returns `Ok(())` if the run reached a terminal state within `max_steps`, or `Err` if stuck!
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
