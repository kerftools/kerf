//! Hostile POSIX-faithful in-memory filesystem (`MemFs`) for modeling `kerf`'s
//! `splice --in-place` protocol under crashes, `SIGKILL`, concurrent writers,
//! movable parent directories (#26), separate `flock`/`fcntl` locks (#24),
//! I/O faults (#28), and two-clone leftovers (#31).
//!
//! Uses `BTreeMap`/`BTreeSet` everywhere for 100% deterministic state representation
//! and hashing during bounded exhaustive exploration.

use std::collections::{BTreeMap, BTreeSet};

use crate::wire::{
    FileId, LegacyFs, LegacyFsRead, PortError, RepairedFs, RepairedFsRead, ReplaceOutcome,
    sha256_hex,
};

pub const DEV_ID: u64 = 1;

pub type InodeId = u64;
pub type Fd = u64;

/// Identity of a process/actor holding descriptors or locks in `MemFs`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActorId {
    Kerf(u32),
    Outside(u32),
}

/// What happens to unflushed page-cache state during a `SystemCrash`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CrashPolicy {
    /// Every directory reverts to `durable_entries` and every file to `durable_bytes`.
    DropAllUnflushed,
    /// Everything in page cache happened to hit disk before power cut.
    KeepAllUnflushed,
    /// File data hit disk, but unflushed directory renames/creates were lost.
    KeepFilesDropDirs,
}

/// Deterministic I/O fault injection flags (modeling issue #28 cases A, B, C, D).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IoFaults {
    pub fail_stage_write_enospc: bool,
    pub fail_stage_fsync_eio: bool,
    pub fail_locked_fsync_eio: bool,
    pub fail_rename_eio: bool,
    pub fail_dir_fsync_eio: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DirNode {
    pub live_entries: BTreeMap<String, InodeId>,
    pub durable_entries: BTreeMap<String, InodeId>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileNode {
    pub id: FileId,
    pub live_bytes: Vec<u8>,
    pub durable_bytes: Vec<u8>,
    pub mode: u32,
    /// Advisory `flock` belongs to the inode, NOT the directory entry name!
    pub flock_holder: Option<ActorId>,
    /// Separate POSIX `fcntl` / OFD lock table — does NOT conflict with `flock` (#24).
    pub fcntl_holders: BTreeSet<ActorId>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Inode {
    Dir(DirNode),
    File(FileNode),
    Symlink(String),
    NonRegular,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpenFd {
    pub owner: ActorId,
    pub ino: InodeId,
    pub is_dir: bool,
    pub holds_flock: bool,
    pub holds_fcntl: bool,
}

/// Hostile POSIX-faithful in-memory filesystem.
///
/// The super-root contains two directories:
/// - `root` (the `--root` tree that Kerf is supposed to stay inside), and
/// - `outside` (an external sibling tree outside `--root`, used to model #26 moved parents).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemFs {
    next_ino: InodeId,
    next_fd: Fd,
    pub root_ino: InodeId,
    pub outside_ino: InodeId,
    pub inodes: BTreeMap<InodeId, Inode>,
    pub fds: BTreeMap<Fd, OpenFd>,
    pub faults: IoFaults,
    pub write_ops_count: u64,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    #[must_use]
    pub fn new() -> Self {
        let mut inodes = BTreeMap::new();
        let root_ino = 1;
        let outside_ino = 2;
        inodes.insert(
            root_ino,
            Inode::Dir(DirNode {
                live_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
            }),
        );
        inodes.insert(
            outside_ino,
            Inode::Dir(DirNode {
                live_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
            }),
        );
        Self {
            next_ino: 3,
            next_fd: 1,
            root_ino,
            outside_ino,
            inodes,
            fds: BTreeMap::new(),
            faults: IoFaults::default(),
            write_ops_count: 0,
        }
    }

    fn alloc_ino(&mut self) -> InodeId {
        let id = self.next_ino;
        self.next_ino += 1;
        id
    }

    fn alloc_fd(&mut self, open: OpenFd) -> Fd {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.fds.insert(fd, open);
        fd
    }

    /// Create a durable subdirectory under `--root` (test setup helper).
    pub fn mkdir_in_root(&mut self, rel_dir: &str) -> Result<InodeId, PortError> {
        let mut cur = self.root_ino;
        for seg in split_rel_segments(rel_dir)? {
            let existing = self.dir_live_lookup(cur, seg)?;
            if let Some(child_ino) = existing {
                if !matches!(self.inodes.get(&child_ino), Some(Inode::Dir(_))) {
                    return Err(PortError::E0101IoError);
                }
                cur = child_ino;
            } else {
                let new_dir = self.alloc_ino();
                self.inodes.insert(
                    new_dir,
                    Inode::Dir(DirNode {
                        live_entries: BTreeMap::new(),
                        durable_entries: BTreeMap::new(),
                    }),
                );
                if let Some(Inode::Dir(d)) = self.inodes.get_mut(&cur) {
                    d.live_entries.insert(seg.to_string(), new_dir);
                    d.durable_entries.insert(seg.to_string(), new_dir);
                }
                cur = new_dir;
            }
        }
        Ok(cur)
    }

    /// Seed a durable regular file inside `--root` (creates parent dirs as needed).
    pub fn seed_file_in_root(
        &mut self,
        rel_path: &str,
        bytes: &[u8],
        mode: u32,
    ) -> Result<FileId, PortError> {
        let segs = split_rel_segments(rel_path)?;
        let (leaf, parents) = segs
            .split_last()
            .ok_or(PortError::E0104PathEscapeOrSymlink)?;
        let mut cur = self.root_ino;
        for seg in parents {
            let next = if let Some(child) = self.dir_live_lookup(cur, seg)? {
                child
            } else {
                let d = self.alloc_ino();
                self.inodes.insert(
                    d,
                    Inode::Dir(DirNode {
                        live_entries: BTreeMap::new(),
                        durable_entries: BTreeMap::new(),
                    }),
                );
                if let Some(Inode::Dir(parent)) = self.inodes.get_mut(&cur) {
                    parent.live_entries.insert((*seg).to_string(), d);
                    parent.durable_entries.insert((*seg).to_string(), d);
                }
                d
            };
            cur = next;
        }
        let ino = self.alloc_ino();
        let fid = FileId { dev: DEV_ID, ino };
        self.inodes.insert(
            ino,
            Inode::File(FileNode {
                id: fid,
                live_bytes: bytes.to_vec(),
                durable_bytes: bytes.to_vec(),
                mode,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(parent)) = self.inodes.get_mut(&cur) {
            parent.live_entries.insert((*leaf).to_string(), ino);
            parent.durable_entries.insert((*leaf).to_string(), ino);
        }
        Ok(fid)
    }

    fn dir_live_lookup(&self, dir_ino: InodeId, name: &str) -> Result<Option<InodeId>, PortError> {
        match self.inodes.get(&dir_ino) {
            Some(Inode::Dir(d)) => Ok(d.live_entries.get(name).copied()),
            _ => Err(PortError::E0101IoError),
        }
    }

    // =========================================================================
    // POSIX-like syscall primitives used by the Kerf protocol state machine
    // =========================================================================

    pub fn open_root(&mut self, actor: ActorId) -> Fd {
        self.alloc_fd(OpenFd {
            owner: actor,
            ino: self.root_ino,
            is_dir: true,
            holds_flock: false,
            holds_fcntl: false,
        })
    }

    pub fn openat_dir_nofollow(
        &mut self,
        actor: ActorId,
        dir_fd: Fd,
        name: &str,
    ) -> Result<Fd, PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        let Some(child_ino) = self.dir_live_lookup(dir_ino, name)? else {
            return Err(PortError::E0101IoError);
        };
        match self.inodes.get(&child_ino) {
            Some(Inode::Dir(_)) => Ok(self.alloc_fd(OpenFd {
                owner: actor,
                ino: child_ino,
                is_dir: true,
                holds_flock: false,
                holds_fcntl: false,
            })),
            Some(Inode::Symlink(_)) => Err(PortError::E0104PathEscapeOrSymlink),
            _ => Err(PortError::E0101IoError),
        }
    }

    pub fn openat_file_nofollow(
        &mut self,
        actor: ActorId,
        dir_fd: Fd,
        name: &str,
    ) -> Result<Fd, PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        let Some(child_ino) = self.dir_live_lookup(dir_ino, name)? else {
            return Err(PortError::E0101IoError);
        };
        match self.inodes.get(&child_ino) {
            Some(Inode::File(_)) => Ok(self.alloc_fd(OpenFd {
                owner: actor,
                ino: child_ino,
                is_dir: false,
                holds_flock: false,
                holds_fcntl: false,
            })),
            Some(Inode::Symlink(_)) => Err(PortError::E0104PathEscapeOrSymlink),
            Some(Inode::Dir(_) | Inode::NonRegular) => Err(PortError::E0105NonRegularFile),
            None => Err(PortError::E0101IoError),
        }
    }

    pub fn fstat(&self, fd: Fd) -> Result<(FileId, u32), PortError> {
        let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
        match self.inodes.get(&open.ino) {
            Some(Inode::File(f)) => Ok((f.id, f.mode)),
            Some(Inode::Dir(_)) => Ok((
                FileId {
                    dev: DEV_ID,
                    ino: open.ino,
                },
                0o755,
            )),
            _ => Err(PortError::E0101IoError),
        }
    }

    pub fn statat_nofollow(&self, dir_fd: Fd, name: &str) -> Result<FileId, PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        let Some(child_ino) = self.dir_live_lookup(dir_ino, name)? else {
            return Err(PortError::E0101IoError);
        };
        match self.inodes.get(&child_ino) {
            Some(Inode::File(f)) => Ok(f.id),
            Some(Inode::Dir(_)) => Ok(FileId {
                dev: DEV_ID,
                ino: child_ino,
            }),
            Some(Inode::Symlink(_)) => Err(PortError::E0104PathEscapeOrSymlink),
            _ => Err(PortError::E0105NonRegularFile),
        }
    }

    pub fn read_all(&self, fd: Fd) -> Result<Vec<u8>, PortError> {
        let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
        match self.inodes.get(&open.ino) {
            Some(Inode::File(f)) => Ok(f.live_bytes.clone()),
            _ => Err(PortError::E0101IoError),
        }
    }

    /// Chunked read used by step 6 to allow modeling torn reads (`Limit_TheHashOfAFileThatNeverWas`).
    pub fn read_chunk(&self, fd: Fd, offset: usize, max_len: usize) -> Result<Vec<u8>, PortError> {
        let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
        match self.inodes.get(&open.ino) {
            Some(Inode::File(f)) => {
                if offset >= f.live_bytes.len() {
                    return Ok(Vec::new());
                }
                let end = offset.saturating_add(max_len).min(f.live_bytes.len());
                Ok(f.live_bytes[offset..end].to_vec())
            }
            _ => Err(PortError::E0101IoError),
        }
    }

    /// Create a new file with `O_CREAT | O_EXCL | O_NOFOLLOW` in `dir_fd`.
    pub fn create_excl_nofollow(
        &mut self,
        actor: ActorId,
        dir_fd: Fd,
        name: &str,
        mode: u32,
    ) -> Result<Fd, PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        if self.dir_live_lookup(dir_ino, name)?.is_some() {
            return Err(PortError::E0101IoError); // EEXIST
        }
        let ino = self.alloc_ino();
        let fid = FileId { dev: DEV_ID, ino };
        self.inodes.insert(
            ino,
            Inode::File(FileNode {
                id: fid,
                live_bytes: Vec::new(),
                durable_bytes: Vec::new(),
                mode,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&dir_ino) {
            d.live_entries.insert(name.to_string(), ino);
        }
        self.write_ops_count += 1;
        Ok(self.alloc_fd(OpenFd {
            owner: actor,
            ino,
            is_dir: false,
            holds_flock: false,
            holds_fcntl: false,
        }))
    }

    pub fn write_all_and_chmod(
        &mut self,
        fd: Fd,
        bytes: &[u8],
        mode: u32,
        is_stage: bool,
    ) -> Result<(), PortError> {
        if is_stage && self.faults.fail_stage_write_enospc {
            return Err(PortError::E0101IoError);
        }
        let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
        let ino = open.ino;
        match self.inodes.get_mut(&ino) {
            Some(Inode::File(f)) => {
                f.live_bytes = bytes.to_vec();
                f.mode = mode;
                self.write_ops_count += 1;
                Ok(())
            }
            _ => Err(PortError::E0101IoError),
        }
    }

    pub fn fsync_file(&mut self, fd: Fd, is_stage: bool) -> Result<(), PortError> {
        if is_stage && self.faults.fail_stage_fsync_eio {
            return Err(PortError::E0101IoError);
        }
        if !is_stage && self.faults.fail_locked_fsync_eio {
            return Err(PortError::E0101IoError);
        }
        let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
        let ino = open.ino;
        match self.inodes.get_mut(&ino) {
            Some(Inode::File(f)) => {
                f.durable_bytes = f.live_bytes.clone();
                Ok(())
            }
            _ => Err(PortError::E0101IoError),
        }
    }

    pub fn fsync_dir(&mut self, dir_fd: Fd, is_post_rename: bool) -> Result<(), PortError> {
        if is_post_rename && self.faults.fail_dir_fsync_eio {
            return Err(PortError::DurabilityFlushFailed);
        }
        if !is_post_rename && self.faults.fail_locked_fsync_eio {
            return Err(PortError::E0101IoError);
        }
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&dir_ino) {
            d.durable_entries = d.live_entries.clone();
            Ok(())
        } else {
            Err(PortError::E0101IoError)
        }
    }

    /// Non-blocking exclusive `flock`. Ignores `fcntl_holders` (#24 case 4).
    pub fn flock_ex_nb(&mut self, fd: Fd) -> Result<(), PortError> {
        let (owner, ino) = {
            let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
            (open.owner, open.ino)
        };
        let Some(Inode::File(f)) = self.inodes.get_mut(&ino) else {
            return Err(PortError::E0101IoError);
        };
        match f.flock_holder {
            Some(holder) if holder != owner => Err(PortError::E0501StaleOrContended),
            _ => {
                f.flock_holder = Some(owner);
                if let Some(open) = self.fds.get_mut(&fd) {
                    open.holds_flock = true;
                }
                Ok(())
            }
        }
    }

    /// Non-blocking exclusive `fcntl` lock. Does NOT conflict with `flock` (#24 case 4).
    pub fn fcntl_lock_ex_nb(&mut self, fd: Fd) -> Result<(), PortError> {
        let (owner, ino) = {
            let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
            (open.owner, open.ino)
        };
        let Some(Inode::File(f)) = self.inodes.get_mut(&ino) else {
            return Err(PortError::E0101IoError);
        };
        if f.fcntl_holders.iter().any(|h| *h != owner) {
            return Err(PortError::E0501StaleOrContended);
        }
        f.fcntl_holders.insert(owner);
        if let Some(open) = self.fds.get_mut(&fd) {
            open.holds_fcntl = true;
        }
        Ok(())
    }

    pub fn renameat(
        &mut self,
        src_dir_fd: Fd,
        src_name: &str,
        dst_dir_fd: Fd,
        dst_name: &str,
    ) -> Result<(), PortError> {
        if self.faults.fail_rename_eio {
            return Err(PortError::E0101IoError);
        }
        let src_dir = self.expect_dir_fd(src_dir_fd)?;
        let dst_dir = self.expect_dir_fd(dst_dir_fd)?;
        let moved_ino = match self.inodes.get_mut(&src_dir) {
            Some(Inode::Dir(d)) => d
                .live_entries
                .remove(src_name)
                .ok_or(PortError::E0101IoError)?,
            _ => return Err(PortError::E0101IoError),
        };
        match self.inodes.get_mut(&dst_dir) {
            Some(Inode::Dir(d)) => {
                d.live_entries.insert(dst_name.to_string(), moved_ino);
            }
            _ => return Err(PortError::E0101IoError),
        }
        self.write_ops_count += 1;
        Ok(())
    }

    pub fn unlinkat(&mut self, dir_fd: Fd, name: &str) -> Result<(), PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        match self.inodes.get_mut(&dir_ino) {
            Some(Inode::Dir(d)) => {
                let _ = d.live_entries.remove(name);
                Ok(())
            }
            _ => Err(PortError::E0101IoError),
        }
    }

    pub fn close(&mut self, fd: Fd) {
        let Some(closed) = self.fds.remove(&fd) else {
            return;
        };
        if closed.holds_flock {
            let still_held = self
                .fds
                .values()
                .any(|f| f.owner == closed.owner && f.ino == closed.ino && f.holds_flock);
            if !still_held
                && let Some(Inode::File(file)) = self.inodes.get_mut(&closed.ino)
                && file.flock_holder == Some(closed.owner)
            {
                file.flock_holder = None;
            }
        }
        if closed.holds_fcntl {
            let still_held = self
                .fds
                .values()
                .any(|f| f.owner == closed.owner && f.ino == closed.ino && f.holds_fcntl);
            if !still_held && let Some(Inode::File(file)) = self.inodes.get_mut(&closed.ino) {
                file.fcntl_holders.remove(&closed.owner);
            }
        }
    }

    /// `SIGKILL(actor)`: kernel stays up, all live writes/leftovers stay visible,
    /// all FDs and locks owned by `actor` are dropped immediately (#28).
    pub fn sigkill(&mut self, actor: ActorId) {
        let owned_fds: Vec<Fd> = self
            .fds
            .iter()
            .filter_map(|(&fd, open)| (open.owner == actor).then_some(fd))
            .collect();
        for fd in owned_fds {
            self.close(fd);
        }
    }

    /// `SystemCrash(policy)`: all processes die, all FDs and locks vanish,
    /// and unflushed data/directory entries revert according to `policy` (#22, #28).
    pub fn system_crash(&mut self, policy: CrashPolicy) {
        self.fds.clear();
        for inode in self.inodes.values_mut() {
            match inode {
                Inode::File(f) => {
                    f.flock_holder = None;
                    f.fcntl_holders.clear();
                    if matches!(policy, CrashPolicy::DropAllUnflushed) {
                        f.live_bytes = f.durable_bytes.clone();
                    }
                }
                Inode::Dir(d) => {
                    if matches!(
                        policy,
                        CrashPolicy::DropAllUnflushed | CrashPolicy::KeepFilesDropDirs
                    ) {
                        d.live_entries = d.durable_entries.clone();
                    }
                }
                Inode::Symlink(_) | Inode::NonRegular => {}
            }
        }
    }

    // =========================================================================
    // Hostile outside-actor operations
    // =========================================================================

    /// Editor / `git`: overwrite bytes directly in the existing leaf inode without taking `flock`.
    pub fn outside_overwrite_in_root(
        &mut self,
        rel_path: &str,
        new_bytes: &[u8],
        flush: bool,
    ) -> Result<FileId, PortError> {
        let ino = self.resolve_live_ino_under(self.root_ino, rel_path)?;
        let Some(Inode::File(f)) = self.inodes.get_mut(&ino) else {
            return Err(PortError::E0101IoError);
        };
        f.live_bytes = new_bytes.to_vec();
        if flush {
            f.durable_bytes = f.live_bytes.clone();
        }
        Ok(f.id)
    }

    /// Overwrite bytes directly inside a specific inode (even if moved/unlinked).
    pub fn outside_overwrite_inode(&mut self, ino: InodeId, new_bytes: &[u8], flush: bool) {
        if let Some(Inode::File(f)) = self.inodes.get_mut(&ino) {
            f.live_bytes = new_bytes.to_vec();
            if flush {
                f.durable_bytes = f.live_bytes.clone();
            }
        }
    }

    /// Program that saves by rename (e.g., `haft patch`): creates a new inode and replaces the leaf name.
    pub fn outside_save_by_rename(
        &mut self,
        rel_path: &str,
        new_bytes: &[u8],
        flush: bool,
    ) -> Result<FileId, PortError> {
        let (parent_ino, leaf) = self.resolve_parent_under(self.root_ino, rel_path)?;
        let new_ino = self.alloc_ino();
        let fid = FileId {
            dev: DEV_ID,
            ino: new_ino,
        };
        self.inodes.insert(
            new_ino,
            Inode::File(FileNode {
                id: fid,
                live_bytes: new_bytes.to_vec(),
                durable_bytes: if flush {
                    new_bytes.to_vec()
                } else {
                    Vec::new()
                },
                mode: 0o644,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            d.live_entries.insert(leaf.to_string(), new_ino);
            if flush {
                d.durable_entries.insert(leaf.to_string(), new_ino);
            }
        }
        Ok(fid)
    }

    /// Remove a path inside `--root`.
    pub fn outside_remove(&mut self, rel_path: &str, flush: bool) -> Result<(), PortError> {
        let (parent_ino, leaf) = self.resolve_parent_under(self.root_ino, rel_path)?;
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            d.live_entries.remove(leaf);
            if flush {
                d.durable_entries.remove(leaf);
            }
        }
        Ok(())
    }

    /// Replace a staged `.kerf-tmp-*` name with a brand-new foreign file (`swapStaged`, #26 case 4).
    pub fn outside_swap_staged(
        &mut self,
        parent_rel: &str,
        staged_name: &str,
        foreign_bytes: &[u8],
    ) -> Result<FileId, PortError> {
        let parent_ino = if parent_rel.is_empty() {
            self.root_ino
        } else {
            self.resolve_live_ino_under(self.root_ino, parent_rel)?
        };
        let foreign_ino = self.alloc_ino();
        let fid = FileId {
            dev: DEV_ID,
            ino: foreign_ino,
        };
        self.inodes.insert(
            foreign_ino,
            Inode::File(FileNode {
                id: fid,
                live_bytes: foreign_bytes.to_vec(),
                durable_bytes: foreign_bytes.to_vec(),
                mode: 0o600,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            if !d.live_entries.contains_key(staged_name) {
                return Err(PortError::E0101IoError);
            }
            d.live_entries.insert(staged_name.to_string(), foreign_ino);
        }
        Ok(fid)
    }

    /// Overwrite bytes directly inside an existing `.kerf-tmp-*` inode (#26 case 4).
    pub fn outside_overwrite_staged(
        &mut self,
        parent_rel: &str,
        staged_name: &str,
        foreign_bytes: &[u8],
    ) -> Result<(), PortError> {
        let parent_ino = if parent_rel.is_empty() {
            self.root_ino
        } else {
            self.resolve_live_ino_under(self.root_ino, parent_rel)?
        };
        let Some(staged_ino) = self.dir_live_lookup(parent_ino, staged_name)? else {
            return Err(PortError::E0101IoError);
        };
        if let Some(Inode::File(f)) = self.inodes.get_mut(&staged_ino) {
            f.live_bytes = foreign_bytes.to_vec();
            f.durable_bytes = foreign_bytes.to_vec();
            Ok(())
        } else {
            Err(PortError::E0101IoError)
        }
    }

    /// Move `root/<sub_name>` -> `outside/<sub_name>`, then create a fresh `root/<sub_name>`
    /// containing `recreate_leaf` with `recreate_bytes` (PR #33 Replay 2 / #26 case 5).
    pub fn outside_move_parent_out_of_root(
        &mut self,
        sub_name: &str,
        recreate_leaf: Option<(&str, &[u8])>,
    ) -> Result<(), PortError> {
        let moved_dir_ino = match self.inodes.get_mut(&self.root_ino) {
            Some(Inode::Dir(d)) => {
                let ino = d
                    .live_entries
                    .remove(sub_name)
                    .ok_or(PortError::E0101IoError)?;
                d.durable_entries.remove(sub_name);
                ino
            }
            _ => return Err(PortError::E0101IoError),
        };
        if let Some(Inode::Dir(outside)) = self.inodes.get_mut(&self.outside_ino) {
            outside
                .live_entries
                .insert(sub_name.to_string(), moved_dir_ino);
            outside
                .durable_entries
                .insert(sub_name.to_string(), moved_dir_ino);
        }
        // Recreate fresh `root/<sub_name>`
        let fresh_dir = self.alloc_ino();
        let mut fresh_entries = BTreeMap::new();
        if let Some((leaf, bytes)) = recreate_leaf {
            let fresh_file = self.alloc_ino();
            self.inodes.insert(
                fresh_file,
                Inode::File(FileNode {
                    id: FileId {
                        dev: DEV_ID,
                        ino: fresh_file,
                    },
                    live_bytes: bytes.to_vec(),
                    durable_bytes: bytes.to_vec(),
                    mode: 0o644,
                    flock_holder: None,
                    fcntl_holders: BTreeSet::new(),
                }),
            );
            fresh_entries.insert(leaf.to_string(), fresh_file);
        }
        self.inodes.insert(
            fresh_dir,
            Inode::Dir(DirNode {
                live_entries: fresh_entries.clone(),
                durable_entries: fresh_entries,
            }),
        );
        if let Some(Inode::Dir(root)) = self.inodes.get_mut(&self.root_ino) {
            root.live_entries.insert(sub_name.to_string(), fresh_dir);
            root.durable_entries.insert(sub_name.to_string(), fresh_dir);
        }
        Ok(())
    }

    /// Replace a directory or leaf under `--root` with a symlink (#26 case 2).
    pub fn outside_replace_with_symlink(
        &mut self,
        rel_path: &str,
        target: &str,
    ) -> Result<(), PortError> {
        let (parent_ino, leaf) = self.resolve_parent_under(self.root_ino, rel_path)?;
        let sym_ino = self.alloc_ino();
        self.inodes
            .insert(sym_ino, Inode::Symlink(target.to_string()));
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            d.live_entries.insert(leaf.to_string(), sym_ino);
            d.durable_entries.insert(leaf.to_string(), sym_ino);
        }
        Ok(())
    }

    /// Place a leftover `.kerf-tmp-*` file copied from another clone/container (#31).
    pub fn seed_leftover_in_root(
        &mut self,
        parent_rel: &str,
        leftover_name: &str,
        bytes: &[u8],
    ) -> Result<FileId, PortError> {
        let parent_ino = if parent_rel.is_empty() {
            self.root_ino
        } else {
            self.resolve_live_ino_under(self.root_ino, parent_rel)?
        };
        let ino = self.alloc_ino();
        let fid = FileId { dev: DEV_ID, ino };
        self.inodes.insert(
            ino,
            Inode::File(FileNode {
                id: fid,
                live_bytes: bytes.to_vec(),
                durable_bytes: bytes.to_vec(),
                mode: 0o600,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            d.live_entries.insert(leftover_name.to_string(), ino);
            d.durable_entries.insert(leftover_name.to_string(), ino);
        }
        Ok(fid)
    }

    // =========================================================================
    // Observers for invariants and tests
    // =========================================================================

    pub fn read_live_in_root(&self, rel_path: &str) -> Option<Vec<u8>> {
        let ino = self.resolve_live_ino_under(self.root_ino, rel_path).ok()?;
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Some(f.live_bytes.clone()),
            _ => None,
        }
    }

    pub fn file_id_in_root(&self, rel_path: &str) -> Option<FileId> {
        let ino = self.resolve_live_ino_under(self.root_ino, rel_path).ok()?;
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Some(f.id),
            _ => None,
        }
    }

    pub fn read_live_outside(&self, rel_path: &str) -> Option<Vec<u8>> {
        let ino = self
            .resolve_live_ino_under(self.outside_ino, rel_path)
            .ok()?;
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Some(f.live_bytes.clone()),
            _ => None,
        }
    }

    /// Snapshot of all live file bytes reachable under `outside_ino` (for Statement 8).
    #[must_use]
    pub fn snapshot_outside_tree(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        self.collect_tree(self.outside_ino, "", &mut out);
        out
    }

    fn collect_tree(&self, dir_ino: InodeId, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
        let Some(Inode::Dir(d)) = self.inodes.get(&dir_ino) else {
            return;
        };
        for (name, &child_ino) in &d.live_entries {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match self.inodes.get(&child_ino) {
                Some(Inode::File(f)) => {
                    out.insert(path, f.live_bytes.clone());
                }
                Some(Inode::Dir(_)) => self.collect_tree(child_ino, &path, out),
                _ => {}
            }
        }
    }

    /// List all `.kerf-tmp-*` names currently visible under a directory inside `--root`.
    #[must_use]
    pub fn list_staged_names(&self, parent_rel: &str) -> Vec<String> {
        let Ok(dir_ino) = (if parent_rel.is_empty() {
            Ok(self.root_ino)
        } else {
            self.resolve_live_ino_under(self.root_ino, parent_rel)
        }) else {
            return Vec::new();
        };
        let Some(Inode::Dir(d)) = self.inodes.get(&dir_ino) else {
            return Vec::new();
        };
        d.live_entries
            .keys()
            .filter(|k| k.starts_with(".kerf-tmp-"))
            .cloned()
            .collect()
    }

    /// Count active `flock` holders held by `actor`.
    #[must_use]
    pub fn locks_held_by(&self, actor: ActorId) -> usize {
        self.inodes
            .values()
            .filter(|inode| {
                matches!(
                    inode,
                    Inode::File(f) if f.flock_holder == Some(actor)
                )
            })
            .count()
    }

    /// Count all active `flock` locks across the entire filesystem.
    #[must_use]
    pub fn total_flocks_held(&self) -> usize {
        self.inodes
            .values()
            .filter(|inode| matches!(inode, Inode::File(f) if f.flock_holder.is_some()))
            .count()
    }

    fn expect_dir_fd(&self, fd: Fd) -> Result<InodeId, PortError> {
        let open = self.fds.get(&fd).ok_or(PortError::E0101IoError)?;
        if open.is_dir {
            Ok(open.ino)
        } else {
            Err(PortError::E0101IoError)
        }
    }

    fn resolve_live_ino_under(
        &self,
        start_dir: InodeId,
        rel_path: &str,
    ) -> Result<InodeId, PortError> {
        let segs = split_rel_segments(rel_path)?;
        let mut cur = start_dir;
        for seg in segs {
            let Some(child) = self.dir_live_lookup(cur, seg)? else {
                return Err(PortError::E0101IoError);
            };
            if matches!(self.inodes.get(&child), Some(Inode::Symlink(_))) {
                return Err(PortError::E0104PathEscapeOrSymlink);
            }
            cur = child;
        }
        Ok(cur)
    }

    fn resolve_parent_under<'a>(
        &self,
        start_dir: InodeId,
        rel_path: &'a str,
    ) -> Result<(InodeId, &'a str), PortError> {
        let segs = split_rel_segments(rel_path)?;
        let (leaf, parents) = segs
            .split_last()
            .ok_or(PortError::E0104PathEscapeOrSymlink)?;
        let mut cur = start_dir;
        for seg in parents {
            let Some(child) = self.dir_live_lookup(cur, seg)? else {
                return Err(PortError::E0101IoError);
            };
            if !matches!(self.inodes.get(&child), Some(Inode::Dir(_))) {
                return Err(PortError::E0104PathEscapeOrSymlink);
            }
            cur = child;
        }
        Ok((cur, *leaf))
    }
}

/// Normalize & validate relative path segments inside `--root` (RFC 4 §4.2 item 1).
pub fn split_rel_segments(rel_path: &str) -> Result<Vec<&str>, PortError> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.contains('\0') {
        return Err(PortError::E0104PathEscapeOrSymlink);
    }
    let mut out = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PortError::E0104PathEscapeOrSymlink);
        }
        out.push(seg);
    }
    if out.is_empty() {
        return Err(PortError::E0104PathEscapeOrSymlink);
    }
    Ok(out)
}

// =============================================================================
// Direct LegacyFs vs RepairedFs port implementations on MemFs (Issue #34)
// =============================================================================

impl LegacyFsRead for MemFs {
    fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, PortError> {
        let ino = self.resolve_live_ino_under(self.root_ino, rel_path)?;
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Ok(f.live_bytes.clone()),
            _ => Err(PortError::E0105NonRegularFile),
        }
    }
}

impl LegacyFs for MemFs {
    /// RFC 4 §4.1 legacy port: receives ONLY `expected_sha256` (no `FileId` from step 1!)
    /// and returns binary `Result<(), PortError>` (cannot express step 8 durability-unknown!).
    fn atomic_replace_in_root(
        &mut self,
        rel_segments: &[&str],
        expected_sha256: &str,
        new_bytes: &[u8],
    ) -> Result<(), PortError> {
        let rel_path = rel_segments.join("/");
        let (parent_ino, leaf) = self.resolve_parent_under(self.root_ino, &rel_path)?;
        let Some(cur_ino) = self.dir_live_lookup(parent_ino, leaf)? else {
            return Err(PortError::E0101IoError);
        };
        let Some(Inode::File(f)) = self.inodes.get(&cur_ino) else {
            return Err(PortError::E0105NonRegularFile);
        };
        // Because LegacyFs has no `expected_id`, it can ONLY compare SHA-256!
        // A different inode with identical bytes is silently treated as the same file (#34).
        if sha256_hex(&f.live_bytes) != expected_sha256 {
            return Err(PortError::E0501StaleOrContended);
        }
        let mode = f.mode;
        let new_ino = self.alloc_ino();
        self.inodes.insert(
            new_ino,
            Inode::File(FileNode {
                id: FileId {
                    dev: DEV_ID,
                    ino: new_ino,
                },
                live_bytes: new_bytes.to_vec(),
                durable_bytes: new_bytes.to_vec(),
                mode,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            d.live_entries.insert(leaf.to_string(), new_ino);
            if !self.faults.fail_dir_fsync_eio {
                d.durable_entries.insert(leaf.to_string(), new_ino);
            }
        }
        // Legacy binary result: even if step 8 failed, LegacyFs cannot report the 3rd outcome.
        if self.faults.fail_dir_fsync_eio {
            return Err(PortError::E0101IoError);
        }
        Ok(())
    }
}

impl RepairedFsRead for MemFs {
    fn read_file_with_id(&self, rel_path: &str) -> Result<(Vec<u8>, FileId, u32), PortError> {
        let ino = self.resolve_live_ino_under(self.root_ino, rel_path)?;
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Ok((f.live_bytes.clone(), f.id, f.mode)),
            _ => Err(PortError::E0105NonRegularFile),
        }
    }
}

impl RepairedFs for MemFs {
    /// Repaired port (#34 & #28 case C): verifies BOTH `expected_id` and `expected_sha256`,
    /// skips writes on `no_change`, and returns 3-way `ReplaceOutcome`.
    fn atomic_replace_in_root_pinned(
        &mut self,
        rel_segments: &[&str],
        expected_sha256: &str,
        expected_id: FileId,
        new_bytes: &[u8],
    ) -> Result<ReplaceOutcome, PortError> {
        let rel_path = rel_segments.join("/");
        let (parent_ino, leaf) = self.resolve_parent_under(self.root_ino, &rel_path)?;
        let Some(cur_ino) = self.dir_live_lookup(parent_ino, leaf)? else {
            return Err(PortError::E0101IoError);
        };
        let Some(Inode::File(f)) = self.inodes.get(&cur_ino) else {
            return Err(PortError::E0105NonRegularFile);
        };
        if f.id != expected_id || sha256_hex(&f.live_bytes) != expected_sha256 {
            return Err(PortError::E0501StaleOrContended);
        }
        if f.live_bytes == new_bytes {
            return Ok(ReplaceOutcome::NoChange {
                sha256: expected_sha256.to_string(),
            });
        }
        let mode = f.mode;
        let new_ino = self.alloc_ino();
        self.inodes.insert(
            new_ino,
            Inode::File(FileNode {
                id: FileId {
                    dev: DEV_ID,
                    ino: new_ino,
                },
                live_bytes: new_bytes.to_vec(),
                durable_bytes: new_bytes.to_vec(),
                mode,
                flock_holder: None,
                fcntl_holders: BTreeSet::new(),
            }),
        );
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_ino) {
            d.live_entries.insert(leaf.to_string(), new_ino);
            if !self.faults.fail_dir_fsync_eio {
                d.durable_entries.insert(leaf.to_string(), new_ino);
            }
        }
        let new_sha256 = sha256_hex(new_bytes);
        if self.faults.fail_dir_fsync_eio {
            Ok(ReplaceOutcome::ReplacedDurabilityUnknown { new_sha256 })
        } else {
            Ok(ReplaceOutcome::Written { new_sha256 })
        }
    }
}
