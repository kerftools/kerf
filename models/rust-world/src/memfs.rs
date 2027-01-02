//! Hostile POSIX-faithful in-memory filesystem (`MemFs`) for modeling `kerf`'s
//! `splice --in-place` protocol under crashes, `SIGKILL`, concurrent writers,
//! movable parent directories (#26), separate `flock`/`fcntl` locks (#24),
//! I/O faults (#28), and two-clone leftovers (#31).
//!
//! Uses `BTreeMap`/`BTreeSet` everywhere for 100% deterministic state representation.
//! Equivalence against real Linux (`rustix::fs`) is enforced by the standing
//! differential suite `tests/memfs_linux_diff.rs` (6,000 random sequences, 0 diffs).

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

impl ActorId {
    fn fd_slot(self) -> u64 {
        match self {
            Self::Kerf(k) => u64::from(k) + 1,
            Self::Outside(o) => 0x1000 + u64::from(o),
        }
    }
}

/// Coarse inode kind returned by `statat_kind_nofollow`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryType {
    File,
    Dir,
    Symlink,
    NonRegular,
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
    /// Directory renames/creates hit disk, but unflushed file data was lost
    /// (models ext4 `data=writeback` / forgotten `fsync(staged)` leaving 0-byte files).
    KeepDirsDropUnflushedFiles,
    /// Independent per-inode / per-directory writeback ("each part by itself", facts §2):
    /// bit `(ino % 32)` drops unflushed file data for `ino`; bit `32 + (ino % 32)` drops
    /// unflushed directory entries for `ino`.
    PerInodeMask(u64),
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
    /// True once removed from parent (e.g. replaced as an empty dir by `renameat`).
    pub unlinked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileNode {
    pub id: FileId,
    pub live_bytes: Vec<u8>,
    pub durable_bytes: Vec<u8>,
    pub mode: u32,
    /// Advisory `flock` belongs to the open file description (`Fd`) on this inode,
    /// NOT to the process (`ActorId`) and NOT to the directory entry name!
    pub flock_holder: Option<Fd>,
    /// Separate POSIX `fcntl(F_SETLK)` lock table (process-scoped; ignores `flock`, #24).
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
    /// Per-actor FD sequence counter (mirrors per-process FD tables on Linux).
    next_fd_by_actor: BTreeMap<u64, u32>,
    /// Monotonic deterministic entropy counter simulating OS CSPRNG for unique temp names (#31).
    next_entropy: u64,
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
                unlinked: false,
            }),
        );
        inodes.insert(
            outside_ino,
            Inode::Dir(DirNode {
                live_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
                unlinked: false,
            }),
        );
        Self {
            next_ino: 3,
            next_fd_by_actor: BTreeMap::new(),
            next_entropy: 1,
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
        let slot = open.owner.fd_slot();
        let seq = self.next_fd_by_actor.entry(slot).or_insert(1);
        let fd = (slot << 32) | u64::from(*seq);
        *seq += 1;
        self.fds.insert(fd, open);
        fd
    }

    /// Draw a fresh deterministic nonce (simulating OS CSPRNG `getrandom` for #31 temp names).
    pub fn next_random_nonce(&mut self) -> u64 {
        let v = self.next_entropy;
        self.next_entropy += 1;
        // SplitMix64 mixing step for realistic unpredictable hex tags while 100% deterministic.
        let mut z = v.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Canonical filesystem snapshot for BFS/DFS state deduplication (ignores purely
    /// observational counters like `write_ops_count` and `next_entropy` while preserving
    /// every inode, directory entry, lock, descriptor, and fault flag!).
    #[must_use]
    pub fn state_key(&self) -> (BTreeMap<InodeId, Inode>, BTreeMap<Fd, OpenFd>, IoFaults) {
        (self.inodes.clone(), self.fds.clone(), self.faults)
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
                        unlinked: false,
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
                        unlinked: false,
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

    fn is_dir_unlinked(&self, dir_ino: InodeId) -> bool {
        matches!(self.inodes.get(&dir_ino), Some(Inode::Dir(d)) if d.unlinked)
    }

    /// True if `candidate_descendant` equals `ancestor` or lies beneath `ancestor` in live dirs.
    fn is_descendant_dir(&self, ancestor: InodeId, candidate_descendant: InodeId) -> bool {
        if ancestor == candidate_descendant {
            return true;
        }
        let mut stack = vec![ancestor];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur) {
                continue;
            }
            if let Some(Inode::Dir(d)) = self.inodes.get(&cur) {
                for &child in d.live_entries.values() {
                    if child == candidate_descendant {
                        return true;
                    }
                    if matches!(self.inodes.get(&child), Some(Inode::Dir(_))) {
                        stack.push(child);
                    }
                }
            }
        }
        false
    }

    // =========================================================================
    // POSIX-faithful syscall primitives (differentially tested against Linux)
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

    /// Linux `openat(dir_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`:
    /// - Missing -> `ENOENT` (`E0101`)
    /// - Symlink -> `ELOOP` (`E0104`)
    /// - Regular file / non-directory -> `ENOTDIR` (`E0104`, matching `real_os::map_errno`)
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
            Some(Inode::Symlink(_) | Inode::File(_) | Inode::NonRegular) => {
                Err(PortError::E0104PathEscapeOrSymlink)
            }
            None => Err(PortError::E0101IoError),
        }
    }

    /// Linux `openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` + `S_ISREG` check:
    /// - Missing -> `ENOENT` (`E0101`)
    /// - Symlink -> `ELOOP` (`E0104`)
    /// - Directory / non-regular -> `E0105NonRegularFile`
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

    /// Linux `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)`:
    /// Succeeds on files, directories, AND symlinks (returning the symlink's own inode),
    /// returning `ENOENT` (`E0101`) only when missing.
    pub fn statat_nofollow(&self, dir_fd: Fd, name: &str) -> Result<FileId, PortError> {
        self.statat_kind_nofollow(dir_fd, name).map(|(id, _)| id)
    }

    /// `statat_nofollow` returning both `(dev, ino)` and `EntryType`.
    pub fn statat_kind_nofollow(
        &self,
        dir_fd: Fd,
        name: &str,
    ) -> Result<(FileId, EntryType), PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        let Some(child_ino) = self.dir_live_lookup(dir_ino, name)? else {
            return Err(PortError::E0101IoError);
        };
        let fid = FileId {
            dev: DEV_ID,
            ino: child_ino,
        };
        match self.inodes.get(&child_ino) {
            Some(Inode::File(_)) => Ok((fid, EntryType::File)),
            Some(Inode::Dir(_)) => Ok((fid, EntryType::Dir)),
            Some(Inode::Symlink(_)) => Ok((fid, EntryType::Symlink)),
            Some(Inode::NonRegular) => Ok((fid, EntryType::NonRegular)),
            None => Err(PortError::E0101IoError),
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
        if self.is_dir_unlinked(dir_ino) {
            return Err(PortError::E0101IoError); // ENOENT in removed dir
        }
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

    /// Non-blocking exclusive `flock` scoped to the open file description (`fd`), matching Linux!
    /// Two separate opens of the same file (even by the same `ActorId`) contend; re-locking the
    /// same `fd` is idempotent. Ignores `fcntl_holders` (#24 case 4).
    pub fn flock_ex_nb(&mut self, fd: Fd) -> Result<(), PortError> {
        let ino = self.fds.get(&fd).ok_or(PortError::E0101IoError)?.ino;
        let Some(Inode::File(f)) = self.inodes.get_mut(&ino) else {
            return Err(PortError::E0101IoError);
        };
        match f.flock_holder {
            Some(holder_fd) if holder_fd != fd => Err(PortError::E0501StaleOrContended),
            _ => {
                f.flock_holder = Some(fd);
                if let Some(open) = self.fds.get_mut(&fd) {
                    open.holds_flock = true;
                }
                Ok(())
            }
        }
    }

    /// Non-blocking exclusive POSIX `fcntl(F_SETLK)` lock (process-scoped).
    /// Does NOT conflict with `flock` (#24 case 4).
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

    /// Linux-faithful `renameat(src_dir_fd, src_name, dst_dir_fd, dst_name)`:
    /// - Missing source -> `ENOENT` (`E0101`)
    /// - Non-dir over dir -> `EISDIR` (`E0101`)
    /// - Dir over non-dir -> `ENOTDIR` (`E0104`, matching `real_os::map_errno`)
    /// - Dir over non-empty dir -> `ENOTEMPTY` (`E0101`)
    /// - Dir into itself or descendant -> `EINVAL` (`E0101`)
    /// - Same entry -> no-op `Ok(())`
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
        if self.is_dir_unlinked(src_dir) || self.is_dir_unlinked(dst_dir) {
            return Err(PortError::E0101IoError);
        }
        let Some(src_ino) = self.dir_live_lookup(src_dir, src_name)? else {
            return Err(PortError::E0101IoError); // ENOENT
        };
        let dst_opt = self.dir_live_lookup(dst_dir, dst_name)?;

        // Same directory & same name (or same inode) is a POSIX no-op.
        if src_dir == dst_dir && src_name == dst_name {
            return Ok(());
        }
        if dst_opt == Some(src_ino) {
            return Ok(());
        }

        let src_is_dir = matches!(self.inodes.get(&src_ino), Some(Inode::Dir(_)));
        if src_is_dir {
            if self.is_descendant_dir(src_ino, dst_dir) {
                return Err(PortError::E0101IoError); // EINVAL: moving dir into its own subtree
            }
            if let Some(dst_ino) = dst_opt {
                match self.inodes.get(&dst_ino) {
                    Some(Inode::Dir(d)) => {
                        if !d.live_entries.is_empty() {
                            return Err(PortError::E0101IoError); // ENOTEMPTY
                        }
                    }
                    _ => return Err(PortError::E0104PathEscapeOrSymlink), // ENOTDIR
                }
            }
        } else if let Some(dst_ino) = dst_opt
            && matches!(self.inodes.get(&dst_ino), Some(Inode::Dir(_)))
        {
            return Err(PortError::E0101IoError); // EISDIR
        }

        // Commit atomic live rename
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&src_dir) {
            d.live_entries.remove(src_name);
        }
        if let Some(dst_ino) = dst_opt
            && let Some(Inode::Dir(old_dst)) = self.inodes.get_mut(&dst_ino)
        {
            old_dst.unlinked = true;
        }
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&dst_dir) {
            d.live_entries.insert(dst_name.to_string(), src_ino);
        }
        self.write_ops_count += 1;
        Ok(())
    }

    /// Linux-faithful `unlinkat(dir_fd, name, 0)`:
    /// - Missing -> `ENOENT` (`E0101`)
    /// - Directory -> `EISDIR` (`E0101`)
    pub fn unlinkat(&mut self, dir_fd: Fd, name: &str) -> Result<(), PortError> {
        let dir_ino = self.expect_dir_fd(dir_fd)?;
        let Some(target_ino) = self.dir_live_lookup(dir_ino, name)? else {
            return Err(PortError::E0101IoError); // ENOENT
        };
        if matches!(self.inodes.get(&target_ino), Some(Inode::Dir(_))) {
            return Err(PortError::E0101IoError); // EISDIR
        }
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&dir_ino) {
            d.live_entries.remove(name);
            Ok(())
        } else {
            Err(PortError::E0101IoError)
        }
    }

    pub fn close(&mut self, fd: Fd) {
        let Some(closed) = self.fds.remove(&fd) else {
            return;
        };
        if closed.holds_flock
            && let Some(Inode::File(file)) = self.inodes.get_mut(&closed.ino)
            && file.flock_holder == Some(fd)
        {
            file.flock_holder = None;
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
        for (&ino, inode) in &mut self.inodes {
            let bit_file = ino % 32;
            let bit_dir = 32 + (ino % 32);
            match inode {
                Inode::File(f) => {
                    f.flock_holder = None;
                    f.fcntl_holders.clear();
                    let drop_file = match policy {
                        CrashPolicy::DropAllUnflushed | CrashPolicy::KeepDirsDropUnflushedFiles => {
                            true
                        }
                        CrashPolicy::KeepAllUnflushed | CrashPolicy::KeepFilesDropDirs => false,
                        CrashPolicy::PerInodeMask(mask) => ((mask >> bit_file) & 1) == 1,
                    };
                    if drop_file {
                        f.live_bytes = f.durable_bytes.clone();
                    }
                }
                Inode::Dir(d) => {
                    let drop_dir = match policy {
                        CrashPolicy::DropAllUnflushed | CrashPolicy::KeepFilesDropDirs => true,
                        CrashPolicy::KeepAllUnflushed | CrashPolicy::KeepDirsDropUnflushedFiles => {
                            false
                        }
                        CrashPolicy::PerInodeMask(mask) => ((mask >> bit_dir) & 1) == 1,
                    };
                    if drop_dir {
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
            if d.live_entries.remove(leaf).is_none() {
                return Err(PortError::E0101IoError);
            }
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
                unlinked: false,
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

    pub fn mode_in_root(&self, rel_path: &str) -> Option<u32> {
        let ino = self.resolve_live_ino_under(self.root_ino, rel_path).ok()?;
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Some(f.mode),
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

    /// Snapshot of all live file bytes reachable under `root_ino` (for `froe` observed writes).
    #[must_use]
    pub fn snapshot_root_tree(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        self.collect_tree(self.root_ino, "", &mut out);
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
        self.fds
            .values()
            .filter(|open| open.owner == actor && open.holds_flock)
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
