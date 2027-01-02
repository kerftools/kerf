//! Safe Linux syscall step-driver (`#![forbid(unsafe_code)]` via `rustix::fs`)
//! for executing real OS filesystem sandbox replays of RFC 4 §4.2 vs Repaired steps.
//!
//! Operates strictly on caller-provided temporary directories (e.g. `tempfile::TempDir`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, flock, fstat, fsync, openat, renameat, statat, unlinkat,
};

use crate::wire::{FileId, PortError, sha256_hex};

/// Toggle between RFC 4 §4.2 as written (`BaselineBuggy`) and the repaired steps on real Linux.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RealOsConfig {
    pub second_look_6b: bool,
    pub root_recheck_6c: bool,
    pub staged_recheck_6d: bool,
    pub unique_temp_with_retry: bool,
}

impl RealOsConfig {
    #[must_use]
    pub const fn baseline_buggy() -> Self {
        Self {
            second_look_6b: false,
            root_recheck_6c: false,
            staged_recheck_6d: false,
            unique_temp_with_retry: false,
        }
    }

    #[must_use]
    pub const fn repaired() -> Self {
        Self {
            second_look_6b: true,
            root_recheck_6c: true,
            staged_recheck_6d: true,
            unique_temp_with_retry: true,
        }
    }
}

/// Real Linux step-by-step handle for one Kerf file commit inside a throwaway `root` directory.
pub struct RealOsKerf {
    pub cfg: RealOsConfig,
    pub root_fd: OwnedFd,
    pub parent_segments: Vec<String>,
    pub leaf: String,
    pub parent_fd: OwnedFd,
    pub parent_id: FileId,
    pub new_bytes: Vec<u8>,
    pub tag: String,
    pub step1_id: Option<FileId>,
    pub step1_sha256: Option<String>,
    pub staged_name: Option<String>,
    pub staged_id: Option<FileId>,
    pub verify_fd: Option<OwnedFd>,
}

fn stat_to_id(st: &rustix::fs::Stat) -> FileId {
    FileId {
        dev: st.st_dev,
        ino: st.st_ino,
    }
}

fn map_errno(err: rustix::io::Errno) -> PortError {
    if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::NOTDIR {
        PortError::E0104PathEscapeOrSymlink
    } else if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN {
        PortError::E0501StaleOrContended
    } else {
        PortError::E0101IoError
    }
}

impl RealOsKerf {
    /// Step 0: Open `root`, walk component-by-component with `O_NOFOLLOW | O_DIRECTORY`.
    pub fn open_target(
        root: &Path,
        rel_path: &str,
        new_bytes: Vec<u8>,
        tag: &str,
        cfg: RealOsConfig,
    ) -> Result<Self, PortError> {
        let segs: Vec<&str> = rel_path.split('/').collect();
        let (leaf, parents) = segs
            .split_last()
            .ok_or(PortError::E0104PathEscapeOrSymlink)?;
        if leaf.is_empty() || *leaf == "." || *leaf == ".." {
            return Err(PortError::E0104PathEscapeOrSymlink);
        }
        let root_fd = openat(
            rustix::fs::CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;

        let mut cur_fd = openat(
            &root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;

        let mut parent_segments = Vec::with_capacity(parents.len());
        for seg in parents {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(PortError::E0104PathEscapeOrSymlink);
            }
            let next = openat(
                &cur_fd,
                *seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(map_errno)?;
            cur_fd = next;
            parent_segments.push((*seg).to_string());
        }

        let parent_st = fstat(&cur_fd).map_err(map_errno)?;
        Ok(Self {
            cfg,
            root_fd,
            parent_segments,
            leaf: (*leaf).to_string(),
            parent_fd: cur_fd,
            parent_id: stat_to_id(&parent_st),
            new_bytes,
            tag: tag.to_string(),
            step1_id: None,
            step1_sha256: None,
            staged_name: None,
            staged_id: None,
            verify_fd: None,
        })
    }

    /// Step 1: Open leaf (`O_NOFOLLOW`), verify regular file (`E0105`), read bytes, record `(dev, ino)` and SHA-256.
    /// Returns `Ok(true)` if `no_change` (new bytes equal current bytes).
    pub fn step1_read(&mut self) -> Result<bool, PortError> {
        let fd = openat(
            &self.parent_fd,
            self.leaf.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        let st = fstat(&fd).map_err(map_errno)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(PortError::E0105NonRegularFile);
        }
        let mut file = File::from(fd);
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .map_err(|_| PortError::E0101IoError)?;
        self.step1_id = Some(stat_to_id(&st));
        self.step1_sha256 = Some(sha256_hex(&buf));
        Ok(buf == self.new_bytes)
    }

    /// Steps 2–4: Create staged `.kerf-tmp-*` (`O_CREAT | O_EXCL | O_NOFOLLOW`), write & fsync,
    /// and re-open leaf as `verify_fd`.
    pub fn step2_to_4_stage_and_open_verify(&mut self) -> Result<String, PortError> {
        let pid = std::process::id();
        let max_attempts = if self.cfg.unique_temp_with_retry {
            8
        } else {
            1
        };
        let mut created = None;
        for attempt in 0..max_attempts {
            let name = if self.cfg.unique_temp_with_retry {
                format!(".kerf-tmp-{pid}-{}-{attempt}", self.tag)
            } else {
                format!(".kerf-tmp-{pid}-{}", self.tag)
            };
            match openat(
                &self.parent_fd,
                name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    created = Some((name, fd));
                    break;
                }
                Err(rustix::io::Errno::EXIST) if attempt + 1 < max_attempts => continue,
                Err(e) => return Err(map_errno(e)),
            }
        }
        let (tmp_name, tmp_fd) = created.ok_or(PortError::E0101IoError)?;
        let staged_st = fstat(&tmp_fd).map_err(map_errno)?;
        {
            let mut file = File::from(tmp_fd);
            file.write_all(&self.new_bytes)
                .map_err(|_| PortError::E0101IoError)?;
            file.sync_all().map_err(|_| PortError::E0101IoError)?;
        }
        let vfd = openat(
            &self.parent_fd,
            self.leaf.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        self.staged_name = Some(tmp_name.clone());
        self.staged_id = Some(stat_to_id(&staged_st));
        self.verify_fd = Some(vfd);
        Ok(tmp_name)
    }

    /// Steps 5–6: `flock(LOCK_EX | LOCK_NB)`, check `(dev, ino)` and `sha256` on `verify_fd`.
    pub fn step5_to_6_lock_and_verify(&mut self) -> Result<bool, PortError> {
        let vfd = self.verify_fd.as_ref().ok_or(PortError::E0101IoError)?;
        flock(vfd, FlockOperation::NonBlockingLockExclusive).map_err(map_errno)?;
        let st = fstat(vfd).map_err(map_errno)?;
        let cur_id = stat_to_id(&st);
        let mut buf = Vec::new();
        // Borrow fd via dup-less temporary File clone? Better: use rustix::io::pread loop (zero unsafe!).
        let mut offset = 0u64;
        let mut chunk = [0u8; 4096];
        loop {
            let n = rustix::io::pread(vfd, &mut chunk, offset).map_err(map_errno)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            offset += n as u64;
        }
        let ok = Some(cur_id) == self.step1_id && Some(sha256_hex(&buf)) == self.step1_sha256;
        Ok(ok)
    }

    /// Step 6b (`SecondLook`): compare `statat(parent_fd, leaf, AT_SYMLINK_NOFOLLOW)` vs `fstat(verify_fd)`.
    pub fn step6b_second_look(&self) -> Result<bool, PortError> {
        let vfd = self.verify_fd.as_ref().ok_or(PortError::E0101IoError)?;
        let vst = fstat(vfd).map_err(map_errno)?;
        let nst = statat(
            &self.parent_fd,
            self.leaf.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(map_errno)?;
        Ok(stat_to_id(&vst) == stat_to_id(&nst))
    }

    /// Step 6c (`RootRecheck`, #26): re-walk from `root_fd` (`O_NOFOLLOW | O_DIRECTORY`) to verify
    /// `parent_fd` is STILL the live directory at `parent_segments` under `--root`.
    pub fn step6c_root_recheck(&self) -> Result<bool, PortError> {
        let mut cur = openat(
            &self.root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        for seg in &self.parent_segments {
            cur = openat(
                &cur,
                seg.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(map_errno)?;
        }
        let st = fstat(&cur).map_err(map_errno)?;
        Ok(stat_to_id(&st) == self.parent_id)
    }

    /// Step 6d (`StagedRecheck`, #26 case 4): verify staged name still resolves to `staged_id`
    /// and holds `self.new_bytes`.
    pub fn step6d_staged_recheck(&self) -> Result<bool, PortError> {
        let Some(ref tmp_name) = self.staged_name else {
            return Ok(false);
        };
        let nst = statat(
            &self.parent_fd,
            tmp_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(map_errno)?;
        if Some(stat_to_id(&nst)) != self.staged_id {
            return Ok(false);
        }
        let fd = openat(
            &self.parent_fd,
            tmp_name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        let mut file = File::from(fd);
        let _ = file.seek(SeekFrom::Start(0));
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .map_err(|_| PortError::E0101IoError)?;
        Ok(buf == self.new_bytes)
    }

    /// Steps 6b–9: Run configured post-lock checks, then `renameat`, `fsync(parent)`, and drop lock.
    pub fn step6b_to_9_commit(&mut self) -> Result<(), PortError> {
        if self.cfg.second_look_6b && !self.step6b_second_look()? {
            self.abort_cleanup();
            return Err(PortError::E0501StaleOrContended);
        }
        if self.cfg.root_recheck_6c && !self.step6c_root_recheck()? {
            self.abort_cleanup();
            return Err(PortError::E0104PathEscapeOrSymlink);
        }
        if self.cfg.staged_recheck_6d && !self.step6d_staged_recheck()? {
            self.abort_cleanup();
            return Err(PortError::StagedFileTampered);
        }
        let tmp_name = self.staged_name.take().ok_or(PortError::E0101IoError)?;
        renameat(
            &self.parent_fd,
            tmp_name.as_str(),
            &self.parent_fd,
            self.leaf.as_str(),
        )
        .map_err(map_errno)?;
        fsync(&self.parent_fd).map_err(map_errno)?;
        // Step 9: explicitly unlock & drop verify_fd (ensures immediate flock release
        // even if another thread in the test harness is mid-fork before exec closes CLOEXEC fds).
        if let Some(vfd) = self.verify_fd.take() {
            let _ = flock(&vfd, FlockOperation::Unlock);
        }
        Ok(())
    }

    pub fn abort_cleanup(&mut self) {
        if let Some(tmp_name) = self.staged_name.take() {
            let _ = unlinkat(&self.parent_fd, tmp_name.as_str(), AtFlags::empty());
        }
        if let Some(vfd) = self.verify_fd.take() {
            let _ = flock(&vfd, FlockOperation::Unlock);
        }
    }

    /// Expose raw borrowed fd check helper (used for verifying flock vs fcntl on real Linux).
    pub fn verify_fd_as_borrowed(&self) -> Option<rustix::fd::BorrowedFd<'_>> {
        self.verify_fd.as_ref().map(AsFd::as_fd)
    }
}
