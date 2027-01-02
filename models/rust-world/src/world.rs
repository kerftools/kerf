//! Multi-actor executable world and checkers for all 13 statements of
//! `docs/checks/in-place-protocol-facts.md` §6.
//!
//! Explicitly tracks per-commit POSIX final-gap events (D2(b)) with ZERO permanent
//! `Foreign` taint waiver (Finding 8).

use std::collections::BTreeMap;

use crate::memfs::{CrashPolicy, MemFs};
use crate::protocol::{CommitRecord, KerfRun, Phase};
use crate::wire::sha256_hex;

/// An atomic transition in the multi-actor world schedule.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorldAction {
    /// Advance Kerf run `idx` by one protocol step.
    KerfStep(usize),
    /// Editor / `git` overwrites bytes inside the existing inode at `rel_path`.
    OutsideOverwrite {
        rel_path: String,
        bytes: Vec<u8>,
        flush: bool,
    },
    /// Program saving by rename (e.g. `haft patch`) replaces `rel_path` with a new inode.
    OutsideSaveByRename {
        rel_path: String,
        bytes: Vec<u8>,
        flush: bool,
    },
    /// Anyone removes `rel_path`.
    OutsideRemove { rel_path: String, flush: bool },
    /// Another program of the same user swaps a staged `.kerf-tmp-*` name with foreign bytes.
    OutsideSwapStaged {
        parent_rel: String,
        staged_name: String,
        foreign_bytes: Vec<u8>,
    },
    /// Another program of the same user overwrites bytes inside an existing `.kerf-tmp-*` file.
    OutsideOverwriteStaged {
        parent_rel: String,
        staged_name: String,
        foreign_bytes: Vec<u8>,
    },
    /// Another program moves `root/<sub_name>` out of `--root` and recreates a fresh copy.
    OutsideMoveParentOutOfRoot {
        sub_name: String,
        recreate_leaf: Option<(String, Vec<u8>)>,
    },
    /// Replace a directory or leaf under `--root` with a symbolic link.
    OutsideReplaceWithSymlink { rel_path: String, target: String },
    /// `SIGKILL` a specific Kerf run: drops its FDs & locks, keeps live bytes & leftovers.
    SigkillKerf(usize),
    /// `SystemCrash`: kills all runs, drops all locks, applies `CrashPolicy`.
    SystemCrash(CrashPolicy),
}

/// Which violation (if any) occurred in the world trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub statement: u8,
    pub label: &'static str,
    pub detail: String,
}

/// Options governing D2(b) / D3(a) check modes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CheckOptions {
    /// Enforce D3(a) (no hashless write ever). If false, checks D3(b) instead.
    pub enforce_d3a: bool,
    /// Under D2(b), allow irreducible POSIX microsecond-gap races occurring strictly
    /// AFTER the last check (step 6/6b/6c/6d) and BEFORE step 7 `renameat`.
    /// Set `false` to witness the honest POSIX `Limit_*` counterexamples!
    pub allow_posix_final_gap: bool,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            enforce_d3a: true,
            allow_posix_final_gap: true,
        }
    }
}

/// In-flight Kerf rename window (from step 7 rename until step 8 dir fsync or next write).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KerfRenameWindow {
    /// Live bytes at `root/<path>` immediately before step 7 rename.
    pub old_live: Vec<u8>,
    /// Bytes Kerf verified/flushed at step 6/6a (in case an outside writer did an unflushed
    /// in-gap overwrite after step 6a).
    pub old_step1_sha: String,
    /// Bytes installed by Kerf's step 7 rename.
    pub new_bytes: Vec<u8>,
    /// True ONLY if an outside writer modified the target strictly in the final gap after 6/6b.
    pub in_gap_outside: bool,
}

/// Per-path history needed to verify crash atomicity (Statement 4) and reported durability (Statement 5).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathCrashTrack {
    /// Active Kerf rename window (set on Kerf step 7, cleared on Kerf step 8/outside write).
    pub kerf_rename_window: Option<KerfRenameWindow>,
    /// Most recently reported `written: true` digest not yet superseded by a later write.
    pub reported_durable_sha256: Option<String>,
    /// Most recently reported `written: true` by a Kerf (for Statement 3 two-Kerf loss check).
    pub last_kerf_reported_sha256: Option<String>,
}

/// Complete deterministic world state.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorldState {
    pub fs: MemFs,
    pub runs: Vec<KerfRun>,
    pub outside_wrote_any_target: bool,
    pub path_tracks: BTreeMap<String, PathCrashTrack>,
    pub crash_violations: Vec<(u8, String)>,
    pub two_kerf_loss_violations: Vec<String>,
}

impl WorldState {
    #[must_use]
    pub fn new(fs: MemFs, runs: Vec<KerfRun>) -> Self {
        Self {
            fs,
            runs,
            outside_wrote_any_target: false,
            path_tracks: BTreeMap::new(),
            crash_violations: Vec::new(),
            two_kerf_loss_violations: Vec::new(),
        }
    }

    /// Apply one `WorldAction` deterministically, updating per-commit final-gap trackers
    /// and checking crash/durability transitions immediately.
    pub fn apply(&mut self, action: &WorldAction) -> bool {
        match action {
            WorldAction::KerfStep(idx) => self.step_kerf(*idx),
            WorldAction::OutsideOverwrite {
                rel_path,
                bytes,
                flush,
            } => {
                let target_ino = self.fs.file_id_in_root(rel_path).map(|fid| fid.ino);
                if self
                    .fs
                    .outside_overwrite_in_root(rel_path, bytes, *flush)
                    .is_err()
                {
                    return false;
                }
                self.outside_wrote_any_target = true;
                // Supersede reported durability because an outside writer intentionally overwrote `rel_path`.
                let track = self.track_mut(rel_path);
                track.reported_durable_sha256 = None;
                track.kerf_rename_window = None;
                // Mark ONLY commits strictly past step 6 on that exact inode (D2(b) gap, no permanent taint!).
                if let Some(ino) = target_ino {
                    for run in &mut self.runs {
                        if let Some(active) = run.active.as_mut()
                            && active.locked_ino == Some(ino)
                            && active.step6_verified
                        {
                            active.in_gap_bytes_mutated = true;
                        }
                    }
                }
                true
            }
            WorldAction::OutsideSaveByRename {
                rel_path,
                bytes,
                flush,
            } => {
                if self
                    .fs
                    .outside_save_by_rename(rel_path, bytes, *flush)
                    .is_err()
                {
                    return false;
                }
                self.outside_wrote_any_target = true;
                let track = self.track_mut(rel_path);
                track.reported_durable_sha256 = None;
                track.kerf_rename_window = None;
                for run in &mut self.runs {
                    if let Some(active) = run.active.as_mut()
                        && let Some(prep) = run.prepared.get(active.file_idx)
                        && prep.rel_path == *rel_path
                        && active.step6b_passed
                    {
                        active.in_gap_name_replaced = true;
                    }
                }
                true
            }
            WorldAction::OutsideRemove { rel_path, flush } => {
                if self.fs.outside_remove(rel_path, *flush).is_err() {
                    return false;
                }
                self.outside_wrote_any_target = true;
                let track = self.track_mut(rel_path);
                track.reported_durable_sha256 = None;
                track.kerf_rename_window = None;
                for run in &mut self.runs {
                    if let Some(active) = run.active.as_mut()
                        && let Some(prep) = run.prepared.get(active.file_idx)
                        && prep.rel_path == *rel_path
                        && active.step6b_passed
                    {
                        active.in_gap_name_replaced = true;
                    }
                }
                true
            }
            WorldAction::OutsideSwapStaged {
                parent_rel,
                staged_name,
                foreign_bytes,
            } => {
                if self
                    .fs
                    .outside_swap_staged(parent_rel, staged_name, foreign_bytes)
                    .is_err()
                {
                    return false;
                }
                self.mark_staged_gap(staged_name);
                true
            }
            WorldAction::OutsideOverwriteStaged {
                parent_rel,
                staged_name,
                foreign_bytes,
            } => {
                if self
                    .fs
                    .outside_overwrite_staged(parent_rel, staged_name, foreign_bytes)
                    .is_err()
                {
                    return false;
                }
                self.mark_staged_gap(staged_name);
                true
            }
            WorldAction::OutsideMoveParentOutOfRoot {
                sub_name,
                recreate_leaf,
            } => {
                let leaf_ref = recreate_leaf
                    .as_ref()
                    .map(|(name, bytes)| (name.as_str(), bytes.as_slice()));
                if self
                    .fs
                    .outside_move_parent_out_of_root(sub_name, leaf_ref)
                    .is_err()
                {
                    return false;
                }
                self.outside_wrote_any_target = true;
                let prefix = format!("{sub_name}/");
                // Any tracked path under moved `sub_name/` now refers to the freshly recreated directory.
                for (path, track) in &mut self.path_tracks {
                    if path.starts_with(&prefix) {
                        track.reported_durable_sha256 = None;
                        track.kerf_rename_window = None;
                    }
                }
                for run in &mut self.runs {
                    if let Some(active) = run.active.as_mut()
                        && let Some(prep) = run.prepared.get(active.file_idx)
                        && prep.rel_path.starts_with(&prefix)
                        && active.step6c_passed
                    {
                        active.in_gap_parent_moved = true;
                    }
                }
                true
            }
            WorldAction::OutsideReplaceWithSymlink { rel_path, target } => {
                if self
                    .fs
                    .outside_replace_with_symlink(rel_path, target)
                    .is_err()
                {
                    return false;
                }
                self.outside_wrote_any_target = true;
                let track = self.track_mut(rel_path);
                track.reported_durable_sha256 = None;
                track.kerf_rename_window = None;
                true
            }
            WorldAction::SigkillKerf(idx) => {
                let Some(run) = self.runs.get_mut(*idx) else {
                    return false;
                };
                if run.is_terminal() {
                    return false;
                }
                self.fs.sigkill(run.actor());
                run.phase = Phase::Killed;
                true
            }
            WorldAction::SystemCrash(policy) => {
                self.apply_system_crash(*policy);
                true
            }
        }
    }

    fn mark_staged_gap(&mut self, staged_name: &str) {
        for run in &mut self.runs {
            if let Some(active) = run.active.as_mut()
                && active.staged_name.as_deref() == Some(staged_name)
                && active.step6d_passed
            {
                active.in_gap_staged_tampered = true;
            }
        }
    }

    fn step_kerf(&mut self, idx: usize) -> bool {
        let Some(run) = self.runs.get(idx) else {
            return false;
        };
        let prev_commits = run.commits.len();
        let prev_reports = run.reports.len();

        let progressed = self.runs[idx].step(&mut self.fs);
        if !progressed {
            return false;
        }

        // Process newly emitted commits
        if self.runs[idx].commits.len() > prev_commits {
            let commit = self.runs[idx].commits[prev_commits].clone();
            let path = commit.rel_path.clone();

            // Statement 3 check (two Kerfs alone never lose a reported result):
            if !self.outside_wrote_any_target
                && let Some(track) = self.path_tracks.get(&path)
                && let Some(ref prev_reported) = track.last_kerf_reported_sha256
                && commit.expected_sha256.as_deref() != Some(prev_reported.as_str())
            {
                self.two_kerf_loss_violations.push(format!(
                    "Kerf {} overwrote previously reported digest {prev_reported} on '{path}' using stale request digest {:?}",
                    commit.kerf_id, commit.expected_sha256
                ));
            }

            let track = self.track_mut(&path);
            if commit.landed_under_root {
                track.kerf_rename_window =
                    commit
                        .pre_rename_root_bytes
                        .clone()
                        .map(|old_live| KerfRenameWindow {
                            old_live,
                            old_step1_sha: commit.step1_sha256.clone(),
                            new_bytes: commit.actual_installed_bytes.clone(),
                            in_gap_outside: commit.in_gap_bytes_mutated
                                || commit.in_gap_name_replaced,
                        });
                // Any previous reported write is now being replaced by a new rename
                track.reported_durable_sha256 = None;
            }
        }

        // Process newly emitted reports
        if self.runs[idx].reports.len() > prev_reports {
            let rep = self.runs[idx].reports[prev_reports].clone();
            if rep.written {
                let matching_commit = self.runs[idx]
                    .commits
                    .iter()
                    .rev()
                    .find(|c| c.rel_path == rep.path)
                    .cloned();
                let live_under_root = self.fs.read_live_in_root(&rep.path);
                let track = self.track_mut(&rep.path);
                if let Some(commit) = matching_commit {
                    // Only assert crash survival of `rep.path` under `--root` if the rename landed
                    // under `--root` AND no outside actor already superseded `rep.path` between step 7 and step 9.
                    // Note: missing step 8 fsync or step 8 EIO still leaves `actual_installed_bytes` live at step 9,
                    // so Statement 5 still catches every durability bug on subsequent crash!
                    if commit.landed_under_root
                        && live_under_root.as_deref()
                            == Some(commit.actual_installed_bytes.as_slice())
                    {
                        track.reported_durable_sha256 =
                            Some(sha256_hex(&commit.actual_installed_bytes));
                        track.last_kerf_reported_sha256 = Some(rep.new_sha256);
                    }
                } else {
                    track.reported_durable_sha256 = Some(rep.new_sha256.clone());
                    track.last_kerf_reported_sha256 = Some(rep.new_sha256);
                }
                track.kerf_rename_window = None;
            }
        }

        true
    }

    fn apply_system_crash(&mut self, policy: CrashPolicy) {
        self.fs.system_crash(policy);
        for run in &mut self.runs {
            if !run.is_terminal() {
                run.phase = Phase::Killed;
            }
        }

        // Verify Statement 4 (crash leaves old or new, whole) & Statement 5 (reported write survives crash)
        for (path, track) in &self.path_tracks {
            let after = self.fs.read_live_in_root(path);

            // Statement 5: any write reported `written: true` (and not overwritten since) MUST survive!
            if let Some(ref reported_sha) = track.reported_durable_sha256 {
                let after_sha = after.as_deref().map(sha256_hex);
                if after_sha.as_deref() != Some(reported_sha.as_str()) {
                    self.crash_violations.push((
                        5,
                        format!(
                            "Statement 5 violated on '{path}': reported written sha256={reported_sha} lost after crash ({policy:?}), disk now {:?}",
                            after.as_deref().map(|b| String::from_utf8_lossy(b).into_owned())
                        ),
                    ));
                }
            }

            // Statement 4: after crash during/after a Kerf rename, path must equal old or new, whole!
            if let Some(ref win) = track.kerf_rename_window {
                let matches_new = after.as_deref() == Some(win.new_bytes.as_slice());
                let matches_old_live = after.as_deref() == Some(win.old_live.as_slice());
                let matches_old_durable_in_gap = win.in_gap_outside
                    && after.as_deref().map(sha256_hex).as_deref()
                        == Some(win.old_step1_sha.as_str());
                if !matches_new && !matches_old_live && !matches_old_durable_in_gap {
                    self.crash_violations.push((
                        4,
                        format!(
                            "Statement 4 violated on '{path}': crash ({policy:?}) resurrected stale/torn bytes {:?}, expected old={:?} or new={:?}",
                            after.as_deref().map(|b| String::from_utf8_lossy(b).into_owned()),
                            String::from_utf8_lossy(&win.old_live),
                            String::from_utf8_lossy(&win.new_bytes)
                        ),
                    ));
                }
            }
        }
        // After a crash, all active rename windows are cleared (the crashed runs are dead).
        for track in self.path_tracks.values_mut() {
            track.kerf_rename_window = None;
        }
    }

    fn track_mut(&mut self, path: &str) -> &mut PathCrashTrack {
        self.path_tracks
            .entry(path.to_string())
            .or_insert(PathCrashTrack {
                kerf_rename_window: None,
                reported_durable_sha256: None,
                last_kerf_reported_sha256: None,
            })
    }

    /// Check all safety & lock-release invariants (Statements 1..9 and Statement 11 lock release)
    /// against the current world state and recorded history.
    #[must_use]
    pub fn check_invariants(&self, opts: CheckOptions) -> Vec<Violation> {
        let mut violations = Vec::new();

        // Statements 4 & 5 recorded during crashes
        for (stmt, detail) in &self.crash_violations {
            violations.push(Violation {
                statement: *stmt,
                label: if *stmt == 4 {
                    "CrashLeavesOldOrNewWhole"
                } else {
                    "ReportedWriteSurvivesCrash"
                },
                detail: detail.clone(),
            });
        }

        // Statement 3: Two Kerfs alone never lose a reported result
        for detail in &self.two_kerf_loss_violations {
            violations.push(Violation {
                statement: 3,
                label: "TwoKerfsNeverLoseReportedWrite",
                detail: detail.clone(),
            });
        }

        for run in &self.runs {
            // Statement 11 (lock release): terminal runs must hold 0 locks!
            if run.is_terminal() {
                let held = self.fs.locks_held_by(run.actor());
                if held > 0 {
                    violations.push(Violation {
                        statement: 11,
                        label: "TerminatesAndReleasesLock",
                        detail: format!(
                            "Kerf {} in terminal phase {:?} still holds {held} flock(s)",
                            run.id, run.phase
                        ),
                    });
                }
            }

            // Check every commit executed by this Kerf
            for c in &run.commits {
                self.check_commit_invariants(c, opts, &mut violations);
            }

            // Statement 7: `written: true` is said ONLY of a file at the path under `--root`
            for rep in &run.reports {
                if rep.written
                    && let Some(commit) = run.commits.iter().rev().find(|c| c.rel_path == rep.path)
                {
                    let gap_excused = opts.allow_posix_final_gap && commit.in_gap_parent_moved;
                    if !commit.landed_under_root && !gap_excused {
                        violations.push(Violation {
                            statement: 7,
                            label: "WrittenTrueOnlyUnderRoot",
                            detail: format!(
                                "Kerf {} reported written=true for '{}' but rename did NOT land under --root",
                                run.id, rep.path
                            ),
                        });
                    }
                }
            }
        }

        violations
    }

    fn check_commit_invariants(
        &self,
        c: &CommitRecord,
        opts: CheckOptions,
        violations: &mut Vec<Violation>,
    ) {
        // Statement 2: hashless request (`--merge`) under D3(a) vs D3(b)
        if c.expected_sha256.is_none() {
            if opts.enforce_d3a {
                violations.push(Violation {
                    statement: 2,
                    label: "NoHashNeverWritesD3a",
                    detail: format!(
                        "Kerf {} wrote '{}' without a request hash (violates D3(a))",
                        c.kerf_id, c.rel_path
                    ),
                });
            } else {
                let gap_excused = opts.allow_posix_final_gap
                    && (c.in_gap_bytes_mutated || c.in_gap_name_replaced);
                let pre_sha = c.pre_rename_root_bytes.as_deref().map(sha256_hex);
                if c.landed_under_root
                    && !gap_excused
                    && pre_sha.as_deref() != Some(c.step1_sha256.as_str())
                {
                    violations.push(Violation {
                        statement: 2,
                        label: "HashlessReplacesStep1D3b",
                        detail: format!(
                            "Kerf {} replaced stale file under D3(b) on '{}': step1={} disk={:?}",
                            c.kerf_id, c.rel_path, c.step1_sha256, pre_sha
                        ),
                    });
                }
            }
        }

        // Statement 1 (O1): replaced file has the contents the request's hash names
        if let Some(ref req_hash) = c.expected_sha256 {
            let gap_excused =
                opts.allow_posix_final_gap && (c.in_gap_bytes_mutated || c.in_gap_name_replaced);
            let pre_sha = c.pre_rename_root_bytes.as_deref().map(sha256_hex);
            if c.landed_under_root && !gap_excused && pre_sha.as_deref() != Some(req_hash.as_str())
            {
                violations.push(Violation {
                    statement: 1,
                    label: "O1NoWriteOnStaleReading",
                    detail: format!(
                        "Kerf {} replaced '{}' whose pre-rename sha256={:?} != expected {}",
                        c.kerf_id, c.rel_path, pre_sha, req_hash
                    ),
                });
            }
        }

        // Statement 6: what Kerf installs equals the request's result (no permanent Foreign waiver!)
        let staged_gap_excused = opts.allow_posix_final_gap && c.in_gap_staged_tampered;
        if c.actual_installed_bytes != c.expected_new_bytes && !staged_gap_excused {
            violations.push(Violation {
                statement: 6,
                label: "InstalledBytesMatchRequestResult",
                detail: format!(
                    "Kerf {} installed tampered/wrong bytes on '{}': installed={:?}, expected={:?}",
                    c.kerf_id,
                    c.rel_path,
                    String::from_utf8_lossy(&c.actual_installed_bytes),
                    String::from_utf8_lossy(&c.expected_new_bytes)
                ),
            });
        }

        // Statement 8: nothing outside `--root` changes, also if a parent directory moves
        let parent_gap_excused = opts.allow_posix_final_gap && c.in_gap_parent_moved;
        if c.mutated_outside_root && !parent_gap_excused {
            violations.push(Violation {
                statement: 8,
                label: "NothingOutsideRootChanges",
                detail: format!(
                    "Kerf {} mutated a file OUTSIDE --root while committing '{}'",
                    c.kerf_id, c.rel_path
                ),
            });
        }

        // Statement 9: no file of a batch is written before every file was read and validated
        if !c.all_batch_validated_before_write {
            violations.push(Violation {
                statement: 9,
                label: "BatchValidatedBeforeAnyWrite",
                detail: format!(
                    "Kerf {} wrote '{}' before reading/validating all files in batch",
                    c.kerf_id, c.rel_path
                ),
            });
        }
    }
}
