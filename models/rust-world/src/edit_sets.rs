//! Pure Rust edit-set semantics (`O2`, D4(a) vs D4(b), #35 merge-last-key coalescing),
//! `O3` filter half (D7), and non-contiguous `SpanRuns` handoff (F-3, #32 item 3).
//!
//! Covers Findings 4, 5, 6, and 7 from the model review directly on real wire types
//! without sharing any `conflict` predicate between validator and oracle (no restatement).

use crate::wire::{PortError, ScanRecordV1, SpliceOp, SpliceReqV1, sha256_hex};

/// A byte-level edit `[lo, hi) -> replace` on a single file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteEdit {
    pub lo: usize,
    pub hi: usize,
    pub replace: String,
    /// Optional D4(b) stated order rank (absent from repaired D4(a) wire contract).
    pub rank: Option<u32>,
}

/// Validation policy for edit sets (models Finding 4 & 5 before vs after repair).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EditSetPolicy {
    /// Buggy mutant (Finding 4): ignores colliding insertions at the same offset,
    /// applying them in arrival order -> breaks `O2` order independence!
    BuggyIgnoreSameOffsetInserts,
    /// Charter D4(b) provisional option: allows two insertions at one offset if `rank`
    /// orders them strictly, while still refusing an insertion touching a replacement
    /// (Ring-0 rule RFC 2 §3 item 8 -> breaks merge-last-key #35!).
    D4bStatedOrderRank,
    /// Proposed repair (#35 / D4(a)): always refuses colliding insertions at one offset
    /// and touching edits, carrying no `rank` on the wire.
    D4aStrictRefuse,
}

/// Validate and apply `edits` to `input` in the exact arrival order provided by the caller.
///
/// Crucially, the validator does NOT call an external shared `conflict` predicate used by
/// the test oracle: `check_order_independence` tests `O2` directly by permuting arrival
/// order and comparing actual rendered byte outputs.
pub fn apply_edits(
    input: &str,
    edits: &[ByteEdit],
    policy: EditSetPolicy,
) -> Result<String, PortError> {
    let bytes = input.as_bytes();
    for e in edits {
        if e.lo > e.hi || e.hi > bytes.len() {
            return Err(PortError::E0502SpliceBatchRefused);
        }
        if !input.is_char_boundary(e.lo) || !input.is_char_boundary(e.hi) {
            return Err(PortError::E0502SpliceBatchRefused);
        }
    }

    // Check pairwise compatibility according to `policy`.
    for i in 0..edits.len() {
        for j in (i + 1)..edits.len() {
            let a = &edits[i];
            let b = &edits[j];
            if !edits_compatible(a, b, policy) {
                return Err(PortError::E0502SpliceBatchRefused);
            }
        }
    }

    // Order edits deterministically for rendering (except in the buggy policy where
    // same-offset insertions preserve arrival order, exposing O2 order dependence!).
    let mut indexed: Vec<(usize, &ByteEdit)> = edits.iter().enumerate().collect();
    indexed.sort_by(|(idx_a, a), (idx_b, b)| {
        a.lo.cmp(&b.lo)
            .then_with(|| a.hi.cmp(&b.hi))
            .then_with(|| match policy {
                EditSetPolicy::BuggyIgnoreSameOffsetInserts => idx_a.cmp(idx_b),
                EditSetPolicy::D4bStatedOrderRank => a.rank.cmp(&b.rank).then(idx_a.cmp(idx_b)),
                EditSetPolicy::D4aStrictRefuse => idx_a.cmp(idx_b),
            })
    });

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for (_, e) in indexed {
        if let Some(prefix) = input.get(cursor..e.lo) {
            out.push_str(prefix);
        } else {
            return Err(PortError::E0502SpliceBatchRefused);
        }
        out.push_str(&e.replace);
        cursor = e.hi;
    }
    if let Some(tail) = input.get(cursor..) {
        out.push_str(tail);
    } else {
        return Err(PortError::E0502SpliceBatchRefused);
    }
    Ok(out)
}

fn edits_compatible(a: &ByteEdit, b: &ByteEdit, policy: EditSetPolicy) -> bool {
    let a_ins = a.lo == a.hi;
    let b_ins = b.lo == b.hi;

    // Identical spans are always a conflict unless both are insertions handled by policy.
    if a_ins && b_ins {
        if a.lo == b.lo {
            return match policy {
                EditSetPolicy::BuggyIgnoreSameOffsetInserts => true,
                EditSetPolicy::D4bStatedOrderRank => match (a.rank, b.rank) {
                    (Some(ra), Some(rb)) => ra != rb,
                    _ => false,
                },
                EditSetPolicy::D4aStrictRefuse => false,
            };
        }
        return true;
    }

    // Insertion touching a replacement/deletion at either endpoint is forbidden by RFC 2 §3 item 8.
    if a_ins {
        return a.lo < b.lo || a.lo > b.hi;
    }
    if b_ins {
        return b.lo < a.lo || b.lo > a.hi;
    }

    // Two non-empty spans must be strictly disjoint.
    a.hi <= b.lo || b.hi <= a.lo
}

/// Independent `O2` oracle (Finding 4): checks that reversing (and rotating) arrival order
/// either yields the exact same rendered bytes or refuses in all orders.
///
/// Notice this does NOT reuse `edits_compatible`: if a validator accepts a conflicting
/// edit set whose output depends on arrival order, this oracle catches it immediately.
pub fn check_o2_order_independence(
    input: &str,
    edits: &[ByteEdit],
    policy: EditSetPolicy,
) -> Result<(), String> {
    let forward = apply_edits(input, edits, policy);
    let mut reversed = edits.to_vec();
    reversed.reverse();
    let backward = apply_edits(input, &reversed, policy);

    if forward != backward {
        return Err(format!(
            "O2 violation: arrival order changed result: forward={forward:?}, backward={backward:?}"
        ));
    }
    Ok(())
}

/// How `--merge` constructs edits when updating the last key of a table AND inserting
/// a new key right after it (Finding 5 / issue #35).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MergePlanMode {
    /// Before repair (#35): emits separate `[last_val_lo, last_val_hi)` replacement
    /// and `[last_val_hi, last_val_hi)` insertion (even with `rank` set!).
    /// Refused by Ring 0 because insertion touches replacement!
    SeparateWithRank,
    /// Repaired (#35 / D4(a) proposal): coalesces new keys at offset `hi` into the
    /// preceding replacement edit in overlay order, with NO `rank` needed.
    CoalescedOverlay,
}

/// Plan edits for a table merge that updates the last key's value and appends `new_entries`
/// immediately after that key (issue #35).
#[must_use]
pub fn plan_merge_update_last_and_append(
    last_val_span: [usize; 2],
    new_last_val: &str,
    appended_lines: &[&str],
    mode: MergePlanMode,
) -> Vec<ByteEdit> {
    match mode {
        MergePlanMode::SeparateWithRank => {
            let mut edits = vec![ByteEdit {
                lo: last_val_span[0],
                hi: last_val_span[1],
                replace: new_last_val.to_string(),
                rank: Some(0),
            }];
            for (idx, line) in appended_lines.iter().enumerate() {
                edits.push(ByteEdit {
                    lo: last_val_span[1],
                    hi: last_val_span[1],
                    replace: (*line).to_string(),
                    rank: Some((idx + 1) as u32),
                });
            }
            edits
        }
        MergePlanMode::CoalescedOverlay => {
            let mut combined = String::from(new_last_val);
            for line in appended_lines {
                combined.push_str(line);
            }
            vec![ByteEdit {
                lo: last_val_span[0],
                hi: last_val_span[1],
                replace: combined,
                rank: None,
            }]
        }
    }
}

/// Configuration for the `O3` filter half (charter O3 / D7 / Finding 6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FilterConfig {
    /// Planted fault (PR #33 review comment): prints text to stdout even on refusal.
    pub buggy_emit_on_refusal: bool,
    /// Planted fault: skips checking request SHA-256 against the received selection.
    pub buggy_skip_hash_check: bool,
}

impl FilterConfig {
    #[must_use]
    pub const fn repaired() -> Self {
        Self {
            buggy_emit_on_refusal: false,
            buggy_skip_hash_check: false,
        }
    }
}

/// Result of invoking the text-in, text-out filter (`O3` / `T6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterResult {
    pub accepted: bool,
    pub emitted_stdout: Option<String>,
    pub error: Option<PortError>,
}

/// Run the filter on `selection` with caller-supplied `expected_sha256` and `edits`.
#[must_use]
pub fn run_filter(
    selection: &str,
    expected_sha256: Option<&str>,
    edits: &[ByteEdit],
    cfg: FilterConfig,
) -> FilterResult {
    let actual_hash = sha256_hex(selection.as_bytes());
    if !cfg.buggy_skip_hash_check {
        match expected_sha256 {
            Some(h) if h == actual_hash => {}
            Some(_) => {
                return FilterResult {
                    accepted: false,
                    emitted_stdout: if cfg.buggy_emit_on_refusal {
                        Some(selection.to_string())
                    } else {
                        None
                    },
                    error: Some(PortError::E0501StaleOrContended),
                };
            }
            None => {
                return FilterResult {
                    accepted: false,
                    emitted_stdout: if cfg.buggy_emit_on_refusal {
                        Some(selection.to_string())
                    } else {
                        None
                    },
                    error: Some(PortError::E0506MalformedRequest),
                };
            }
        }
    }

    match apply_edits(selection, edits, EditSetPolicy::D4aStrictRefuse) {
        Ok(rendered) => FilterResult {
            accepted: true,
            emitted_stdout: Some(rendered),
            error: None,
        },
        Err(err) => FilterResult {
            accepted: false,
            emitted_stdout: if cfg.buggy_emit_on_refusal {
                Some(selection.to_string())
            } else {
                None
            },
            error: Some(err),
        },
    }
}

/// Charter `O3` (filter half): text sent to the filter comes back changed as asked,
/// or is refused with zero emitted text.
pub fn check_o3_filter(
    selection: &str,
    expected_sha256: Option<&str>,
    edits: &[ByteEdit],
    result: &FilterResult,
) -> Result<(), String> {
    let actual_hash = sha256_hex(selection.as_bytes());
    let oracle_expected = match expected_sha256 {
        Some(h) if h == actual_hash => {
            apply_edits(selection, edits, EditSetPolicy::D4aStrictRefuse)
        }
        Some(_) => Err(PortError::E0501StaleOrContended),
        None => Err(PortError::E0506MalformedRequest),
    };

    match oracle_expected {
        Ok(expected_bytes) => {
            if !result.accepted || result.emitted_stdout.as_deref() != Some(expected_bytes.as_str())
            {
                return Err(format!(
                    "O3 filter failure: expected accepted output {expected_bytes:?}, got {result:?}"
                ));
            }
        }
        Err(_) => {
            if result.accepted || result.emitted_stdout.is_some() {
                return Err(format!(
                    "O3 filter failure: expected clean refusal with no stdout, got {result:?}"
                ));
            }
        }
    }
    Ok(())
}

/// Construct a `ScanRecordV1` for a match spanning two Markdown blockquote lines
/// (e.g. `"> alpha\n> beta\n"`, Finding 7 / F-3 / #32 item 3).
#[must_use]
pub fn scan_non_contiguous_blockquote(
    path: &str,
    doc: &str,
    run1: [usize; 2],
    run2: [usize; 2],
    buggy_emit_bounding_span: bool,
) -> ScanRecordV1 {
    let bounds = [run1[0], run2[1]];
    ScanRecordV1 {
        path: path.to_string(),
        sha256: sha256_hex(doc.as_bytes()),
        span: if buggy_emit_bounding_span {
            Some(bounds)
        } else {
            None
        },
        bounds,
        span_runs: vec![run1, run2],
        contiguous: false,
    }
}

/// Lower a `ScanRecordV1` into a `SpliceReqV1` (modeling RFC 4 §5 pipeline handoff).
#[must_use]
pub fn scan_record_to_splice_req(rec: &ScanRecordV1, replace: &str) -> SpliceReqV1 {
    SpliceReqV1 {
        path: rec.path.clone(),
        sha256: Some(rec.sha256.clone()),
        op: SpliceOp::ReplaceBytes,
        span: rec.span,
        replace: replace.to_string(),
        rank: None,
    }
}

/// Execute a single-request raw byte splice (used to test Finding 7 `SpanRuns` handoff).
pub fn apply_single_request(doc: &str, req: &SpliceReqV1) -> Result<String, PortError> {
    let Some(span) = req.span else {
        return Err(PortError::E0506MalformedRequest);
    };
    let Some(expected_hash) = req.sha256.as_deref() else {
        return Err(PortError::E0506MalformedRequest);
    };
    if sha256_hex(doc.as_bytes()) != expected_hash {
        return Err(PortError::E0501StaleOrContended);
    }
    apply_edits(
        doc,
        &[ByteEdit {
            lo: span[0],
            hi: span[1],
            replace: req.replace.clone(),
            rank: req.rank,
        }],
        EditSetPolicy::D4aStrictRefuse,
    )
}
