//! Real wire/protocol types and port traits matching RFC 4 §2.2, §3, and §4.1,
//! plus the repaired port contract proposed in issue #34 and issue #28 case C.

use sha2::{Digest, Sha256};

/// Compute lowercase 64-character SHA-256 hex digest of raw bytes (charter S-1).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Opaque physical file identity `(st_dev, st_ino)` (RFC 4 §4.2(3)-(4), issue #34).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

/// Splice operation kind from RFC 4 §2.2 (`kerf.splice.req.v1`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpliceOp {
    ReplaceBytes,
    ReplaceNode,
    InsertChild,
    DeleteNode,
}

/// Typed splice request (`kerf.splice.req.v1`, RFC 4 §2.2).
///
/// - `sha256: None` represents a hashless request (e.g., `--merge` before D3(a)).
/// - `span: None` represents a non-contiguous scan record under the #32 item 3 repair.
/// - `rank` is intentionally modeled as an optional legacy field for D4(b) / #35 testing;
///   the repaired D4(a) wire contract carries no `rank`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpliceReqV1 {
    pub path: String,
    pub sha256: Option<String>,
    pub op: SpliceOp,
    pub span: Option<[usize; 2]>,
    pub replace: String,
    pub rank: Option<u32>,
}

/// Three-way outcome of an atomic replace (resolving #28 case C and #34).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplaceOutcome {
    /// File was renamed into place AND parent directory `fsync` succeeded.
    Written { new_sha256: String },
    /// Candidate bytes equaled current bytes; zero disk writes performed (RFC 4 §4.2(3), #29).
    NoChange { sha256: String },
    /// Step 7 `renameat` succeeded, making the new file live, but step 8 `fsync(parent)`
    /// returned an I/O error. Neither `written: true` nor `written: false` is accurate.
    ReplacedDurabilityUnknown { new_sha256: String },
}

/// Per-file splice report (`kerf.splice.rep.v1`, RFC 4 §2.2, extended with #28/#34 3rd outcome).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpliceReportV1 {
    pub path: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub edits_applied: usize,
    pub no_change: bool,
    pub written: bool,
    pub durability_unknown: bool,
    pub outcome: ReplaceOutcome,
}

/// Scan match record (`kerf.scan.v1`, RFC 4 §2.1 & #32 item 3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScanRecordV1 {
    pub path: String,
    pub sha256: String,
    /// Under the #32 item 3 repair, `span` is `None` whenever `contiguous == false`.
    pub span: Option<[usize; 2]>,
    /// Surrounding `[lo, hi)` byte bounds even when `contiguous == false`.
    pub bounds: [usize; 2],
    pub span_runs: Vec<[usize; 2]>,
    pub contiguous: bool,
}

/// Canonical diagnostic error codes (RFC 4 §3).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortError {
    /// `E0101`: File not found, permission denied, `EEXIST`, `ENOSPC`, or I/O error.
    E0101IoError,
    /// `E0104`: Path escapes `--root`, parent moved out of `--root`, or symlink encountered.
    E0104PathEscapeOrSymlink,
    /// `E0105`: Target is not a regular file.
    E0105NonRegularFile,
    /// `E0501`: Stale SHA-256 digest, inode mismatch, lock contention, or second-look failure.
    E0501StaleOrContended,
    /// `E0502`: Splice edit set invalid (out of bounds, UTF-8 boundary, overlap, same-offset insert).
    E0502SpliceBatchRefused,
    /// `E0506`: Malformed request (missing hash under D3(a), missing span on non-contiguous match,
    /// or conflicting hashes for the same path).
    E0506MalformedRequest,
    /// `E0507`: Merge overlay error.
    E0507MergeOverlayError,
    /// Unstaged / tampered temporary file detected before rename.
    StagedFileTampered,
    /// Step 8 `fsync(parent)` failed after step 7 `renameat` succeeded (#28 case C, #34).
    DurabilityFlushFailed,
}

/// RFC 4 §4.1 legacy read port (BEFORE #34 repair: returns bytes only, no `FileId`!).
pub trait LegacyFsRead {
    fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, PortError>;
}

/// RFC 4 §4.1 legacy write port (BEFORE #34 repair: no `FileId`, binary `Result<(), PortError>`).
pub trait LegacyFs: LegacyFsRead {
    fn atomic_replace_in_root(
        &mut self,
        rel_segments: &[&str],
        expected_sha256: &str,
        new_bytes: &[u8],
    ) -> Result<(), PortError>;
}

/// Repaired read port (AFTER #34 repair: returns bytes, opaque `FileId`, and mode).
pub trait RepairedFsRead {
    fn read_file_with_id(&self, rel_path: &str) -> Result<(Vec<u8>, FileId, u32), PortError>;
}

/// Repaired write port (AFTER #34 & #28 case C repair: carries `FileId` and 3-way `ReplaceOutcome`).
pub trait RepairedFs: RepairedFsRead {
    fn atomic_replace_in_root_pinned(
        &mut self,
        rel_segments: &[&str],
        expected_sha256: &str,
        expected_id: FileId,
        new_bytes: &[u8],
    ) -> Result<ReplaceOutcome, PortError>;
}
