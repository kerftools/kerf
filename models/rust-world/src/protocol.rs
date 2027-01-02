//! Step-by-step `kerf splice --in-place` state machine (RFC 4 §4.2 + repairs).
//!
//! Models every step in `docs/checks/in-place-protocol-facts.md` §1:
//! - Step 0: Open `--root`, walk to parent directory of each path without following symlinks
//! - Step 1: Read & validate ALL files in the batch in memory (unless mutant disables batch pre-check)
//! - Step 2: Create staged `.kerf-tmp-*` file with `O_CREAT | O_EXCL | O_NOFOLLOW`
//! - Step 3: Write new bytes, preserve mode, `fsync` staged file
//! - Step 4: Re-open leaf in `parent_fd` (`O_NOFOLLOW`)
//! - Step 5: Acquire non-blocking advisory `flock(LOCK_EX | LOCK_NB)`
//! - Step 6: Verify `(st_dev, st_ino)` (if port carries `FileId`) and `sha256` of opened file
//! - Step 6a (`FlushLocked`, #22): `fsync(verify_fd)` and `fsync(parent_fd)` before rename
//! - Step 6b (`SecondLook`, #22): `statat(parent_fd, leaf, O_NOFOLLOW) == fstat(verify_fd)`
//! - Step 6c (`RootRecheck`, #26): Re-walk from `root_fd` (`O_NOFOLLOW | O_DIRECTORY`) to verify
//!   `parent_fd` is still inside `--root` at the requested path
//! - Step 6d (`StagedRecheck`, #26 case 4): Verify staged name still points to staged inode
//!   with expected `sha256` before rename
//! - Step 7: `renameat(parent_fd, staged_name, parent_fd, leaf)`
//! - Step 8: `fsync(parent_fd)`
//! - Step 9: Emit `SpliceReportV1` and close `verify_fd` (releasing `flock`)

use std::collections::BTreeSet;

use crate::memfs::{ActorId, Fd, InodeId, MemFs, split_rel_segments};
use crate::wire::{FileId, PortError, ReplaceOutcome, SpliceReportV1, sha256_hex};

/// One file target inside a Kerf batch request.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BatchTarget {
    pub rel_path: String,
    /// `None` models a hashless request (e.g. `--merge` before D3(a)).
    pub expected_sha256: Option<String>,
    /// Deterministic candidate bytes computed for this target.
    pub new_bytes: Vec<u8>,
}

/// Configuration toggling between `BaselineBuggy` (RFC 4 §4.2 as written), `Repaired`,
/// and individual planted mutants to prove every check is killable.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolConfig {
    /// Step 6a (#22): flush locked file & parent dir before rename so crashes never
    /// resurrect an older ancestor file.
    pub flush_locked_6a: bool,
    /// Step 6b (#22, Replay 1): `statat(parent_fd, leaf) == fstat(verify_fd)` under lock.
    pub second_look_6b: bool,
    /// Step 6c (#26, Replay 2): re-walk from `root_fd` right before rename to confirm
    /// `parent_fd` is still reachable at `rel_path` inside `--root`.
    pub root_recheck_6c: bool,
    /// Step 6d (#26 case 4, Finding 8): verify staged name still holds staged inode & hash.
    pub staged_recheck_6d: bool,
    /// Charter D3(a) (Finding 3): refuse requests with `expected_sha256 == None` (`E0506`).
    /// When false, falls back to D3(b) (or raw unguarded overwrite if `d3b_check_step1_hash` is false).
    pub d3a_require_hash: bool,
    /// When `d3a_require_hash == false`, whether D3(b) pins step 6 against the hash read in step 1.
    pub d3b_pin_step1_hash: bool,
    /// Issue #34: port carries `(st_dev, st_ino)` from step 1 into step 6.
    pub carry_file_id: bool,
    /// Issue #31: generate unique temp names with `EEXIST` retry instead of deterministic PID-seq.
    pub unique_temp_with_retry: bool,
    /// Issue #28 case C / #34: emit `ReplacedDurabilityUnknown` on step 8 `fsync(parent)` EIO
    /// instead of misreporting `written: true` or failing silently.
    pub three_way_durability_outcome: bool,
    /// RFC 4 §4.2(3) (Statement 9): read & validate ALL files in batch before writing any file.
    pub validate_all_before_write: bool,
    /// RFC 4 §4.2(3) (#29, Statement 13): skip staging/lock/rename on `no_change`.
    pub skip_on_no_change: bool,
    /// Step 8 durability flush (`fsync(parent_fd)`). Mutant sets `false` to kill Statement 5.
    pub flush_dir_step8: bool,
    /// Optional chunked step 6 read (for witnessing `Limit_TheHashOfAFileThatNeverWas`).
    pub chunked_step6_read: bool,
    // --- Explicit planted mutants (Findings 1 & 2) ---
    /// Finding 1 mutant: step 7 rename is dead/disabled so Kerf gets stuck forever holding lock!
    pub mutant_dead_replace: bool,
    /// Finding 1 mutant: step 9 / refusal forgets to close `verify_fd`, leaking `flock`!
    pub mutant_leak_lock: bool,
    /// Finding 2 mutant: batch stops after committing file 0, silently skipping remaining files!
    pub mutant_stop_after_first_file: bool,
    /// Issue #28 case C mutant: reports `written: true` even when step 8 `fsync(parent)` returns EIO!
    pub mutant_report_written_on_dir_fsync_eio: bool,
}

impl ProtocolConfig {
    /// RFC 4 §4.2 as originally written (before repairs).
    #[must_use]
    pub const fn baseline_buggy() -> Self {
        Self {
            flush_locked_6a: false,
            second_look_6b: false,
            root_recheck_6c: false,
            staged_recheck_6d: false,
            d3a_require_hash: false,
            d3b_pin_step1_hash: false,
            carry_file_id: false,
            unique_temp_with_retry: false,
            three_way_durability_outcome: false,
            validate_all_before_write: true,
            skip_on_no_change: true,
            flush_dir_step8: true,
            chunked_step6_read: false,
            mutant_dead_replace: false,
            mutant_leak_lock: false,
            mutant_stop_after_first_file: false,
            mutant_report_written_on_dir_fsync_eio: true,
        }
    }

    /// Repaired atomic protocol addressing all findings and issues (#22, #26, #28, #29, #31, #34).
    #[must_use]
    pub const fn repaired() -> Self {
        Self {
            flush_locked_6a: true,
            second_look_6b: true,
            root_recheck_6c: true,
            staged_recheck_6d: true,
            d3a_require_hash: true,
            d3b_pin_step1_hash: true,
            carry_file_id: true,
            unique_temp_with_retry: true,
            three_way_durability_outcome: true,
            validate_all_before_write: true,
            skip_on_no_change: true,
            flush_dir_step8: true,
            chunked_step6_read: false,
            mutant_dead_replace: false,
            mutant_leak_lock: false,
            mutant_stop_after_first_file: false,
            mutant_report_written_on_dir_fsync_eio: false,
        }
    }
}

/// Prepared state for one file in a Kerf batch after step 0 + step 1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreparedFile {
    pub rel_path: String,
    pub parent_segments: Vec<String>,
    pub leaf: String,
    pub parent_fd: Fd,
    pub parent_ino: InodeId,
    pub expected_sha256: Option<String>,
    pub step1_sha256: String,
    pub step1_id: FileId,
    pub step1_mode: u32,
    pub new_bytes: Vec<u8>,
    pub no_change: bool,
}

/// Active per-file commit state during steps 2..9.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveCommit {
    pub file_idx: usize,
    pub staged_name: Option<String>,
    pub staged_fd: Option<Fd>,
    pub staged_id: Option<FileId>,
    pub verify_fd: Option<Fd>,
    pub locked_ino: Option<InodeId>,
    pub step6_part1_bytes: Option<Vec<u8>>,
    pub step6_verified: bool,
    pub step6b_passed: bool,
    pub step6c_passed: bool,
    pub step6d_passed: bool,
    // Exact per-commit final-gap flags (NEVER a permanent Foreign taint — Finding 8!):
    pub in_gap_bytes_mutated: bool,
    pub in_gap_name_replaced: bool,
    pub in_gap_parent_moved: bool,
    pub in_gap_staged_tampered: bool,
    pub renamed_durability_failed: bool,
}

impl ActiveCommit {
    fn new(file_idx: usize) -> Self {
        Self {
            file_idx,
            staged_name: None,
            staged_fd: None,
            staged_id: None,
            verify_fd: None,
            locked_ino: None,
            step6_part1_bytes: None,
            step6_verified: false,
            step6b_passed: false,
            step6c_passed: false,
            step6d_passed: false,
            in_gap_bytes_mutated: false,
            in_gap_name_replaced: false,
            in_gap_parent_moved: false,
            in_gap_staged_tampered: false,
            renamed_durability_failed: false,
        }
    }
}

/// Fine-grained phase of a Kerf run.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    Step0OpenRootAndParents,
    Step1ValidateNextFile { idx: usize },
    Step2CreateStaged,
    Step3WriteAndFlushStaged,
    Step4OpenLeafForVerify,
    Step5Flock,
    Step6ReadPart1,
    Step6VerifyIdentityAndHash,
    Step6aFlushLocked,
    Step6bSecondLook,
    Step6cRootRecheck,
    Step6dStagedRecheck,
    Step7Rename,
    Step8FlushDir,
    Step9ReportAndClose,
    Finished,
    Refused(PortError),
    Killed,
}

/// Ground-truth observation emitted whenever step 7 (`renameat`) executes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitRecord {
    pub kerf_id: u32,
    pub rel_path: String,
    pub expected_sha256: Option<String>,
    pub step1_sha256: String,
    pub expected_new_bytes: Vec<u8>,
    /// Bytes at `root/<rel_path>` immediately BEFORE rename (if path existed under root).
    pub pre_rename_root_bytes: Option<Vec<u8>>,
    /// Bytes of the staged file actually renamed into place.
    pub actual_installed_bytes: Vec<u8>,
    /// Whether `parent_fd` was still reachable at `rel_path` under `--root` at step 7.
    pub landed_under_root: bool,
    /// Whether any file under `outside` changed during step 7.
    pub mutated_outside_root: bool,
    /// Whether all batch files had completed step 1 before this step 7 ran.
    pub all_batch_validated_before_write: bool,
    pub in_gap_bytes_mutated: bool,
    pub in_gap_name_replaced: bool,
    pub in_gap_parent_moved: bool,
    pub in_gap_staged_tampered: bool,
}

/// State of one Kerf process in the executable world.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KerfRun {
    pub id: u32,
    /// Simulated OS PID (intentionally small/reusable across containers for #31!).
    pub pid: u32,
    pub cfg: ProtocolConfig,
    pub batch: Vec<BatchTarget>,
    pub root_fd: Option<Fd>,
    pub prepared: Vec<PreparedFile>,
    pub active: Option<ActiveCommit>,
    pub next_commit_idx: usize,
    pub seq_counter: u32,
    pub phase: Phase,
    pub reports: Vec<SpliceReportV1>,
    pub commits: Vec<CommitRecord>,
    pub steps_taken: u32,
}

impl KerfRun {
    #[must_use]
    pub fn new(id: u32, pid: u32, cfg: ProtocolConfig, batch: Vec<BatchTarget>) -> Self {
        Self {
            id,
            pid,
            cfg,
            batch,
            root_fd: None,
            prepared: Vec::new(),
            active: None,
            next_commit_idx: 0,
            seq_counter: 0,
            phase: Phase::Step0OpenRootAndParents,
            reports: Vec::new(),
            commits: Vec::new(),
            steps_taken: 0,
        }
    }

    #[must_use]
    pub fn actor(&self) -> ActorId {
        ActorId::Kerf(self.id)
    }

    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.phase,
            Phase::Finished | Phase::Refused(_) | Phase::Killed
        )
    }

    /// Cleanly abort this run with `err`, unlinking any staged temp file and releasing FDs/locks
    /// (unless `mutant_leak_lock` is intentionally active).
    fn refuse(&mut self, fs: &mut MemFs, err: PortError) {
        if let Some(active) = self.active.take() {
            if let Some(staged_fd) = active.staged_fd {
                fs.close(staged_fd);
            }
            if let (Some(staged_name), Some(prep)) =
                (active.staged_name, self.prepared.get(active.file_idx))
            {
                let _ = fs.unlinkat(prep.parent_fd, &staged_name);
            }
            if !self.cfg.mutant_leak_lock
                && let Some(vfd) = active.verify_fd
            {
                fs.close(vfd);
            }
        }
        if !self.cfg.mutant_leak_lock {
            self.close_all_run_fds(fs);
        }
        self.phase = Phase::Refused(err);
    }

    fn close_all_run_fds(&mut self, fs: &mut MemFs) {
        for prep in &self.prepared {
            fs.close(prep.parent_fd);
        }
        if let Some(rfd) = self.root_fd.take() {
            fs.close(rfd);
        }
    }

    /// Execute exactly ONE atomic protocol step of this Kerf run.
    /// Returns `true` if a transition happened, `false` if already terminal or deadlocked.
    pub fn step(&mut self, fs: &mut MemFs) -> bool {
        if self.is_terminal() {
            return false;
        }
        self.steps_taken += 1;

        match self.phase {
            Phase::Step0OpenRootAndParents => self.do_step0(fs),
            Phase::Step1ValidateNextFile { idx } => self.do_step1(fs, idx),
            Phase::Step2CreateStaged => self.do_step2(fs),
            Phase::Step3WriteAndFlushStaged => self.do_step3(fs),
            Phase::Step4OpenLeafForVerify => self.do_step4(fs),
            Phase::Step5Flock => self.do_step5(fs),
            Phase::Step6ReadPart1 => self.do_step6_part1(fs),
            Phase::Step6VerifyIdentityAndHash => self.do_step6_verify(fs),
            Phase::Step6aFlushLocked => self.do_step6a(fs),
            Phase::Step6bSecondLook => self.do_step6b(fs),
            Phase::Step6cRootRecheck => self.do_step6c(fs),
            Phase::Step6dStagedRecheck => self.do_step6d(fs),
            Phase::Step7Rename => self.do_step7(fs),
            Phase::Step8FlushDir => self.do_step8(fs),
            Phase::Step9ReportAndClose => self.do_step9(fs),
            Phase::Finished | Phase::Refused(_) | Phase::Killed => false,
        }
    }

    fn do_step0(&mut self, fs: &mut MemFs) -> bool {
        // Check duplicate paths in batch (RFC 4:109 / facts §1)
        let mut seen = BTreeSet::new();
        for target in &self.batch {
            if !seen.insert(target.rel_path.clone()) {
                self.refuse(fs, PortError::E0506MalformedRequest);
                return true;
            }
            if split_rel_segments(&target.rel_path).is_err() {
                self.refuse(fs, PortError::E0104PathEscapeOrSymlink);
                return true;
            }
            // D3(a): refuse any request missing a hash up front!
            if self.cfg.d3a_require_hash && target.expected_sha256.is_none() {
                self.refuse(fs, PortError::E0506MalformedRequest);
                return true;
            }
        }
        if self.batch.is_empty() {
            self.phase = Phase::Finished;
            return true;
        }
        self.root_fd = Some(fs.open_root(self.actor()));
        self.phase = Phase::Step1ValidateNextFile { idx: 0 };
        true
    }

    fn do_step1(&mut self, fs: &mut MemFs, idx: usize) -> bool {
        let Some(target) = self.batch.get(idx).cloned() else {
            self.begin_commit_or_finish(fs);
            return true;
        };
        let Some(root_fd) = self.root_fd else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Ok(segs) = split_rel_segments(&target.rel_path) else {
            self.refuse(fs, PortError::E0104PathEscapeOrSymlink);
            return true;
        };
        let Some((leaf, parent_segs)) = segs.split_last() else {
            self.refuse(fs, PortError::E0104PathEscapeOrSymlink);
            return true;
        };

        // Walk component-by-component with O_NOFOLLOW | O_DIRECTORY
        let mut cur_fd = root_fd;
        let mut opened_intermediates = Vec::new();
        for seg in parent_segs {
            match fs.openat_dir_nofollow(self.actor(), cur_fd, seg) {
                Ok(next_fd) => {
                    opened_intermediates.push(next_fd);
                    cur_fd = next_fd;
                }
                Err(err) => {
                    for fd in opened_intermediates {
                        fs.close(fd);
                    }
                    self.refuse(fs, err);
                    return true;
                }
            }
        }
        // Keep only the parent_fd (if parent_segs was empty, duplicate root_fd via open_root)
        let parent_fd = if let Some(last) = opened_intermediates.pop() {
            for fd in opened_intermediates {
                fs.close(fd);
            }
            last
        } else {
            fs.open_root(self.actor())
        };
        let parent_ino = match fs.fstat(parent_fd) {
            Ok((fid, _)) => fid.ino,
            Err(err) => {
                fs.close(parent_fd);
                self.refuse(fs, err);
                return true;
            }
        };

        let leaf_fd = match fs.openat_file_nofollow(self.actor(), parent_fd, leaf) {
            Ok(fd) => fd,
            Err(err) => {
                fs.close(parent_fd);
                self.refuse(fs, err);
                return true;
            }
        };
        let stat_res = fs.fstat(leaf_fd);
        let read_res = fs.read_all(leaf_fd);
        fs.close(leaf_fd);

        let ((step1_id, step1_mode), bytes) = match (stat_res, read_res) {
            (Ok(st), Ok(b)) => (st, b),
            (Err(e), _) | (_, Err(e)) => {
                fs.close(parent_fd);
                self.refuse(fs, e);
                return true;
            }
        };

        let step1_sha256 = sha256_hex(&bytes);
        if let Some(ref req_hash) = target.expected_sha256
            && *req_hash != step1_sha256
        {
            fs.close(parent_fd);
            self.refuse(fs, PortError::E0501StaleOrContended);
            return true;
        }

        let no_change = bytes == target.new_bytes;
        self.prepared.push(PreparedFile {
            rel_path: target.rel_path.clone(),
            parent_segments: parent_segs.iter().map(|s| (*s).to_string()).collect(),
            leaf: (*leaf).to_string(),
            parent_fd,
            parent_ino,
            expected_sha256: target.expected_sha256,
            step1_sha256,
            step1_id,
            step1_mode,
            new_bytes: target.new_bytes,
            no_change,
        });

        if !self.cfg.validate_all_before_write {
            // Mutant (Statement 9 violation): immediately commit this file before reading file idx+1!
            self.next_commit_idx = idx;
            self.begin_commit_for_current(fs);
        } else if idx + 1 < self.batch.len() {
            self.phase = Phase::Step1ValidateNextFile { idx: idx + 1 };
        } else {
            self.next_commit_idx = 0;
            self.begin_commit_or_finish(fs);
        }
        true
    }

    fn begin_commit_or_finish(&mut self, fs: &mut MemFs) {
        if self.cfg.mutant_stop_after_first_file && self.next_commit_idx >= 1 {
            // Finding 2 mutant: silently finish after file 0!
            if !self.cfg.mutant_leak_lock {
                self.close_all_run_fds(fs);
            }
            self.phase = Phase::Finished;
            return;
        }
        if self.next_commit_idx >= self.prepared.len() {
            if !self.cfg.validate_all_before_write && self.prepared.len() < self.batch.len() {
                self.phase = Phase::Step1ValidateNextFile {
                    idx: self.prepared.len(),
                };
                return;
            }
            if !self.cfg.mutant_leak_lock {
                self.close_all_run_fds(fs);
            }
            self.phase = Phase::Finished;
            return;
        }
        self.begin_commit_for_current(fs);
    }

    fn begin_commit_for_current(&mut self, fs: &mut MemFs) {
        let idx = self.next_commit_idx;
        let prep = self.prepared[idx].clone();
        if prep.no_change && self.cfg.skip_on_no_change {
            // Statement 13 (#29): zero disk writes, report speaks of step 1!
            self.reports.push(SpliceReportV1 {
                path: prep.rel_path,
                old_sha256: prep.step1_sha256.clone(),
                new_sha256: prep.step1_sha256.clone(),
                edits_applied: 0,
                no_change: true,
                written: false,
                durability_unknown: false,
                outcome: ReplaceOutcome::NoChange {
                    sha256: prep.step1_sha256,
                },
            });
            self.next_commit_idx += 1;
            self.begin_commit_or_finish(fs);
            return;
        }
        self.active = Some(ActiveCommit::new(idx));
        self.phase = Phase::Step2CreateStaged;
    }

    fn do_step2(&mut self, fs: &mut MemFs) -> bool {
        let actor = self.actor();
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];

        let max_attempts = if self.cfg.unique_temp_with_retry {
            8
        } else {
            1
        };
        let mut created = None;
        for attempt in 0..max_attempts {
            let candidate_name = if self.cfg.unique_temp_with_retry {
                // Deterministic pseudo-unique name per (run_id, pid, seq, attempt) with fixed prefix (#31)
                let tag = self
                    .id
                    .wrapping_mul(0x9e37_79b9)
                    .wrapping_add(self.seq_counter.wrapping_mul(31))
                    .wrapping_add(attempt);
                format!(".kerf-tmp-{}-{}-{tag:08x}", self.pid, self.seq_counter)
            } else {
                // Baseline RFC 4 §4.2(4): predictable `.kerf-tmp-<pid>-<seq>` collides with leftovers!
                format!(".kerf-tmp-{}-{}", self.pid, self.seq_counter)
            };
            match fs.create_excl_nofollow(actor, prep.parent_fd, &candidate_name, 0o600) {
                Ok(fd) => {
                    created = Some((candidate_name, fd));
                    break;
                }
                Err(_) if attempt + 1 < max_attempts => continue,
                Err(err) => {
                    self.refuse(fs, err);
                    return true;
                }
            }
        }
        self.seq_counter += 1;

        let Some((name, fd)) = created else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Ok((staged_id, _)) = fs.fstat(fd) else {
            fs.close(fd);
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        active.staged_name = Some(name);
        active.staged_fd = Some(fd);
        active.staged_id = Some(staged_id);
        self.phase = Phase::Step3WriteAndFlushStaged;
        true
    }

    fn do_step3(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(sfd) = active.staged_fd.take() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];
        if let Err(err) = fs.write_all_and_chmod(sfd, &prep.new_bytes, prep.step1_mode, true) {
            fs.close(sfd);
            self.refuse(fs, err);
            return true;
        }
        if let Err(err) = fs.fsync_file(sfd, true) {
            fs.close(sfd);
            self.refuse(fs, err);
            return true;
        }
        fs.close(sfd);
        self.phase = Phase::Step4OpenLeafForVerify;
        true
    }

    fn do_step4(&mut self, fs: &mut MemFs) -> bool {
        let actor = self.actor();
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];
        match fs.openat_file_nofollow(actor, prep.parent_fd, &prep.leaf) {
            Ok(vfd) => {
                let locked_ino = fs.fstat(vfd).ok().map(|(fid, _)| fid.ino);
                active.verify_fd = Some(vfd);
                active.locked_ino = locked_ino;
                self.phase = Phase::Step5Flock;
                true
            }
            Err(err) => {
                self.refuse(fs, err);
                true
            }
        }
    }

    fn do_step5(&mut self, fs: &mut MemFs) -> bool {
        let Some(vfd) = self.active.as_ref().and_then(|a| a.verify_fd) else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        if let Err(err) = fs.flock_ex_nb(vfd) {
            self.refuse(fs, err);
            return true;
        }
        self.phase = if self.cfg.chunked_step6_read {
            Phase::Step6ReadPart1
        } else {
            Phase::Step6VerifyIdentityAndHash
        };
        true
    }

    fn do_step6_part1(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(vfd) = active.verify_fd else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        match fs.read_chunk(vfd, 0, 2) {
            Ok(part1) => {
                active.step6_part1_bytes = Some(part1);
                self.phase = Phase::Step6VerifyIdentityAndHash;
                true
            }
            Err(err) => {
                self.refuse(fs, err);
                true
            }
        }
    }

    fn do_step6_verify(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(vfd) = active.verify_fd else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];

        let Ok((cur_id, _)) = fs.fstat(vfd) else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };

        // Issue #34: only compare `(st_dev, st_ino)` if the port carried `FileId` from step 1!
        if self.cfg.carry_file_id && cur_id != prep.step1_id {
            self.refuse(fs, PortError::E0501StaleOrContended);
            return true;
        }

        let bytes = if let Some(mut part1) = active.step6_part1_bytes.take() {
            match fs.read_chunk(vfd, part1.len(), usize::MAX) {
                Ok(part2) => {
                    part1.extend_from_slice(&part2);
                    part1
                }
                Err(err) => {
                    self.refuse(fs, err);
                    return true;
                }
            }
        } else {
            match fs.read_all(vfd) {
                Ok(b) => b,
                Err(err) => {
                    self.refuse(fs, err);
                    return true;
                }
            }
        };

        let cur_hash = sha256_hex(&bytes);
        let hash_to_check = match (&prep.expected_sha256, self.cfg.d3b_pin_step1_hash) {
            (Some(h), _) => Some(h.as_str()),
            (None, true) => Some(prep.step1_sha256.as_str()),
            (None, false) => None, // BaselineBuggy Finding 3: hashless --merge skips hash check!
        };
        if let Some(expected) = hash_to_check
            && cur_hash != expected
        {
            self.refuse(fs, PortError::E0501StaleOrContended);
            return true;
        }

        active.step6_verified = true;
        self.phase = self.next_phase_after_step6();
        true
    }

    fn next_phase_after_step6(&self) -> Phase {
        if self.cfg.flush_locked_6a {
            Phase::Step6aFlushLocked
        } else if self.cfg.second_look_6b {
            Phase::Step6bSecondLook
        } else if self.cfg.root_recheck_6c {
            Phase::Step6cRootRecheck
        } else if self.cfg.staged_recheck_6d {
            Phase::Step6dStagedRecheck
        } else {
            Phase::Step7Rename
        }
    }

    fn do_step6a(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.as_ref() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(vfd) = active.verify_fd else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let parent_fd = self.prepared[active.file_idx].parent_fd;
        if let Err(err) = fs.fsync_file(vfd, false) {
            self.refuse(fs, err);
            return true;
        }
        if let Err(err) = fs.fsync_dir(parent_fd, false) {
            self.refuse(fs, err);
            return true;
        }
        self.phase = if self.cfg.second_look_6b {
            Phase::Step6bSecondLook
        } else if self.cfg.root_recheck_6c {
            Phase::Step6cRootRecheck
        } else if self.cfg.staged_recheck_6d {
            Phase::Step6dStagedRecheck
        } else {
            Phase::Step7Rename
        };
        true
    }

    fn do_step6b(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(vfd) = active.verify_fd else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];
        let Ok((locked_id, _)) = fs.fstat(vfd) else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        match fs.statat_nofollow(prep.parent_fd, &prep.leaf) {
            Ok(name_id) if name_id == locked_id => {
                active.step6b_passed = true;
                self.phase = if self.cfg.root_recheck_6c {
                    Phase::Step6cRootRecheck
                } else if self.cfg.staged_recheck_6d {
                    Phase::Step6dStagedRecheck
                } else {
                    Phase::Step7Rename
                };
                true
            }
            Ok(_) => {
                self.refuse(fs, PortError::E0501StaleOrContended);
                true
            }
            Err(err) => {
                self.refuse(fs, err);
                true
            }
        }
    }

    /// Step 6c (#26, Replay 2): re-walk from `root_fd` component-by-component with
    /// `O_NOFOLLOW | O_DIRECTORY` to verify `parent_fd` is STILL the live directory
    /// reachable at `rel_path` inside `--root`!
    fn do_step6c(&mut self, fs: &mut MemFs) -> bool {
        let actor = self.actor();
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(root_fd) = self.root_fd else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];
        let mut cur_fd = root_fd;
        let mut opened = Vec::new();
        for seg in &prep.parent_segments {
            match fs.openat_dir_nofollow(actor, cur_fd, seg) {
                Ok(next_fd) => {
                    opened.push(next_fd);
                    cur_fd = next_fd;
                }
                Err(err) => {
                    for fd in opened {
                        fs.close(fd);
                    }
                    self.refuse(fs, err);
                    return true;
                }
            }
        }
        let cur_dir_ino = fs.fstat(cur_fd).ok().map(|(fid, _)| fid.ino);
        for fd in opened {
            fs.close(fd);
        }
        if cur_dir_ino != Some(prep.parent_ino) {
            self.refuse(fs, PortError::E0104PathEscapeOrSymlink);
            return true;
        }
        active.step6c_passed = true;
        self.phase = if self.cfg.staged_recheck_6d {
            Phase::Step6dStagedRecheck
        } else {
            Phase::Step7Rename
        };
        true
    }

    /// Step 6d (#26 case 4, Finding 8): verify the staged name still points to the staged
    /// inode AND still contains the exact intended bytes before `renameat`.
    fn do_step6d(&mut self, fs: &mut MemFs) -> bool {
        let actor = self.actor();
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let (Some(staged_name), Some(staged_id)) = (active.staged_name.clone(), active.staged_id)
        else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = &self.prepared[active.file_idx];
        let Ok(cur_staged_id) = fs.statat_nofollow(prep.parent_fd, &staged_name) else {
            self.refuse(fs, PortError::StagedFileTampered);
            return true;
        };
        if cur_staged_id != staged_id {
            self.refuse(fs, PortError::StagedFileTampered);
            return true;
        }
        let Ok(sfd) = fs.openat_file_nofollow(actor, prep.parent_fd, &staged_name) else {
            self.refuse(fs, PortError::StagedFileTampered);
            return true;
        };
        let bytes = fs.read_all(sfd);
        fs.close(sfd);
        match bytes {
            Ok(b) if b == prep.new_bytes => {
                active.step6d_passed = true;
                self.phase = Phase::Step7Rename;
                true
            }
            _ => {
                self.refuse(fs, PortError::StagedFileTampered);
                true
            }
        }
    }

    fn do_step7(&mut self, fs: &mut MemFs) -> bool {
        if self.cfg.mutant_dead_replace {
            // Finding 1 mutant: rename is unsatisfiable / permanently dead while holding lock!
            return false;
        }
        let Some(active) = self.active.as_ref() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let Some(staged_name) = active.staged_name.clone() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = self.prepared[active.file_idx].clone();

        // Capture ground-truth pre-rename observations
        let pre_outside = fs.snapshot_outside_tree();
        let pre_root_bytes = fs.read_live_in_root(&prep.rel_path);
        let staged_bytes_now = fs
            .openat_file_nofollow(self.actor(), prep.parent_fd, &staged_name)
            .ok()
            .and_then(|fd| {
                let b = fs.read_all(fd).ok();
                fs.close(fd);
                b
            })
            .unwrap_or_default();

        // Check whether parent_fd is currently reachable at `prep.parent_segments` under `--root`
        let landed_under_root = self.is_parent_currently_under_root(fs, &prep);

        if let Err(err) = fs.renameat(prep.parent_fd, &staged_name, prep.parent_fd, &prep.leaf) {
            self.refuse(fs, err);
            return true;
        }

        let post_outside = fs.snapshot_outside_tree();
        let mutated_outside_root = pre_outside != post_outside;

        self.commits.push(CommitRecord {
            kerf_id: self.id,
            rel_path: prep.rel_path.clone(),
            expected_sha256: prep.expected_sha256.clone(),
            step1_sha256: prep.step1_sha256.clone(),
            expected_new_bytes: prep.new_bytes.clone(),
            pre_rename_root_bytes: pre_root_bytes,
            actual_installed_bytes: staged_bytes_now,
            landed_under_root,
            mutated_outside_root,
            all_batch_validated_before_write: self.prepared.len() == self.batch.len(),
            in_gap_bytes_mutated: active.in_gap_bytes_mutated,
            in_gap_name_replaced: active.in_gap_name_replaced,
            in_gap_parent_moved: active.in_gap_parent_moved,
            in_gap_staged_tampered: active.in_gap_staged_tampered,
        });

        self.phase = Phase::Step8FlushDir;
        true
    }

    fn is_parent_currently_under_root(&self, fs: &MemFs, prep: &PreparedFile) -> bool {
        let mut cur = fs.root_ino;
        for seg in &prep.parent_segments {
            let Some(crate::memfs::Inode::Dir(d)) = fs.inodes.get(&cur) else {
                return false;
            };
            let Some(&next) = d.live_entries.get(seg) else {
                return false;
            };
            cur = next;
        }
        cur == prep.parent_ino
    }

    fn do_step8(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.as_mut() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let parent_fd = self.prepared[active.file_idx].parent_fd;
        if self.cfg.flush_dir_step8 {
            match fs.fsync_dir(parent_fd, true) {
                Ok(()) => {}
                Err(PortError::DurabilityFlushFailed) => {
                    active.renamed_durability_failed = true;
                }
                Err(err) => {
                    self.refuse(fs, err);
                    return true;
                }
            }
        }
        self.phase = Phase::Step9ReportAndClose;
        true
    }

    fn do_step9(&mut self, fs: &mut MemFs) -> bool {
        let Some(active) = self.active.take() else {
            self.refuse(fs, PortError::E0101IoError);
            return true;
        };
        let prep = self.prepared[active.file_idx].clone();
        let new_sha256 = sha256_hex(&prep.new_bytes);

        if !self.cfg.mutant_leak_lock
            && let Some(vfd) = active.verify_fd
        {
            fs.close(vfd);
        }

        if active.renamed_durability_failed
            && self.cfg.three_way_durability_outcome
            && !self.cfg.mutant_report_written_on_dir_fsync_eio
        {
            // Repaired (#28 case C & #34): emit 3rd outcome, NOT `written: true`!
            self.reports.push(SpliceReportV1 {
                path: prep.rel_path,
                old_sha256: prep.step1_sha256,
                new_sha256: new_sha256.clone(),
                edits_applied: 1,
                no_change: false,
                written: false,
                durability_unknown: true,
                outcome: ReplaceOutcome::ReplacedDurabilityUnknown { new_sha256 },
            });
            if !self.cfg.mutant_leak_lock {
                self.close_all_run_fds(fs);
            }
            self.phase = Phase::Refused(PortError::DurabilityFlushFailed);
            return true;
        }

        self.reports.push(SpliceReportV1 {
            path: prep.rel_path,
            old_sha256: prep.step1_sha256,
            new_sha256: new_sha256.clone(),
            edits_applied: 1,
            no_change: false,
            written: true,
            durability_unknown: false,
            outcome: ReplaceOutcome::Written { new_sha256 },
        });

        self.next_commit_idx += 1;
        self.begin_commit_or_finish(fs);
        true
    }
}
