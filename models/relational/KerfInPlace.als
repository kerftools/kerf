/*
 * `kerf splice --in-place`: what is true of a file that Kerf replaces while others write to it.
 *
 * Normative text: docs/rfcs/2026-12-31-cli-collet-interop-and-splice-port.md (RFC 4) sections 4.1
 *                 and 4.2; docs/rfcs/2026-12-31-model-and-completeness-basis.md (RFC 1), H1, H2.
 * Objectives:     docs/world-charter.md, accepted as proposed on 1 January 2027. Each assert names
 *                 the row it serves. D2 and D3 are contested, so they stay open and every link is
 *                 `provisional`: the proposed D2(b) and D3(a) are in force until the owner answers.
 *                 The asserts also show what the other options of D2 would give.
 *                 They are not the signed objective checks of the project flow (the charter plans
 *                 O1's for TLA+).
 * Run with:       models/relational/calibrate.py
 *
 * Evidence class: bounded-model, of a design. There is no Kerf code, so nothing here is a statement
 * about a program. "No counterexample" is meant within the scopes written on the commands, and the
 * larger ones of `calibrate.py --deep`: at most three runs, three requests, two paths, five files and 12 states.
 *
 * TWO DESIGNS ARE MODELLED
 *   As written: RFC 4 section 4.2. The lock is taken on the file that was opened, and no step looks
 *     at the path again afterwards (inventory X20).
 *   With a second look: `SecondLook` exists. After the lock and the hash, Kerf compares the file the
 *     path names with the file it locked, and refuses if they differ. NO DOCUMENT HAS THIS STEP.
 *     The option proposed for decision D2 needs it, and it is here to show what it would buy. It
 *     does not buy all of that option: an outside rename in the last gap of one Kerf can also make
 *     another Kerf, in no gap of its own, write over contents it never read
 *     (`Limit_OutsideRenameMakesTwoKerfsCollide`).
 *   Objective O1 is false for the design as written, even if a second Kerf is the only other writer:
 *   `Limit_AsWritten_SecondKerfDiscardsTheFirstResult`.
 *
 * NAMES
 *   `Contents`  the charter's File (the bytes) and its Hash at once, by assumption A-2.
 *   `File`      an inode: what an open descriptor and a lock stay attached to.
 *   `Path`      one name in the directory that Kerf opened (`parent_fd`), not the text of a path.
 *   `Request`   the charter's Edit set for one path. Ledger rows E7 (file edit), E9 (hash).
 *   Haft's `patch` is an outside writer that saves by rename and takes no lock (ledger row O5 and
 *   section 3, inventory A14): `saveByRename`. So is any editor that saves this way.
 *
 * OUTSIDE ACTORS, each at any time, in any order, any number of times
 *   overwrite      a person in an editor, `git`, an agent: new bytes in any existing file, also in
 *                  one that Kerf has staged, and also bytes that were there before
 *   saveByRename   the path names another file: a new one, or one that existed before
 *   remove         the path names nothing
 *   crash          stops every run; loses or keeps anything not flushed
 *   second Kerf    another `Run`; a third one too. It may carry the same batch (replay)
 *   callers        a request may carry a stale hash, a hash of something else, or none (a merge)
 *
 * ASSUMPTIONS
 *   A-1  charter: a rename is atomic, and survives a crash once its directory is flushed. Native
 *        Linux file systems only (RFC 4 section 4.2(6)).
 *   A-2  charter: equal hashes mean equal bytes.
 *   R-1  Hashing a file sees its contents at one instant. A real read of a large file can mix the
 *        bytes of two moments; then the hash can match bytes that the file never held at once.
 *   No assumption limits an outside actor. `LockTakers...` has a premise about them, in the assert, and
 *   the asserts about hashes have one about the caller (`carriesItsHash`).
 *
 * NARROW READINGS of a silent text
 *   - A merge carries no hash (X1), and works from what Kerf reads at the start.
 *   - After a part-way stop nothing is undone, and the files already written stay (X19, F-1).
 *   - The lock is released when the file is settled; the text says only that it is held at the rename.
 *
 * NOT MODELLED
 *   - Symbolic links, `--root`, parent directories moved during a run, other file types (E0104, E0105).
 *   - How a result is computed (KerfEditSets.als) and syntax checks: `result` is any function.
 *   - Owner, mode, hard links, attributes (S-5); leftover temporary files; I/O errors.
 *   - `no_change`: here Kerf also replaces a file by an identical one. The RFC skips that write.
 *   - Progress: nothing says that a run ever finishes. So a Kerf that is killed is a run that stops
 *     moving, but it keeps its lock here.
 *   - Whether `written: true` is ever reported for a file that Kerf did not replace: no objective of the
 *     charter asks for it, and no assert here would notice.
 */
module KerfInPlace

// ============================================================================
// 1. The disk, the requests and the runs
// ============================================================================

sig Contents {}
sig Path {}
sig File { var bytes: lone Contents }   // no bytes: this inode is not in use yet

one sig Disk {
  var names: Path -> lone File,         // what a program sees
  var mayName: Path -> File,            // what the path may name after a crash
  var mayBeGone: set Path,              // the path may name nothing after a crash
  var unflushed: set File,              // the bytes may be anything after a crash
  var lock: File -> lone Run            // flock: attached to the file, not to the path
}

// History, read only by the asserts: files that an outside writer has written.
var sig Foreign in File {}

sig Request {
  path: one Path,
  madeFor: one Contents,                // what the caller had read when it computed the edits
  hash: lone Contents,                  // what the request says; empty for a merge
  result: Contents -> one Contents
}

enum Phase { Idle, Checked, Opened, Verified, Looked, Renamed, Stopped }

sig Run {
  batch: some Request,
  var phase: one Phase,
  var base: Request -> lone Contents,   // B_disk of the first read
  var recorded: Request -> lone File,   // (st_dev, st_ino) of the first read
  var target: lone Request,             // the file being committed
  var fd: lone File,                    // verify_fd
  var temp: lone File,
  var reported: set Request             // `written: true`
}

lone sig SecondLook {}

fact OneRequestPerPath {                // E0506
  all r: Run, disj q1, q2: r.batch | q1.path != q2.path
}

// What the step from this state to the next one is.
enum Op { Begin, Open, Check, Look, Replace, Settle, Refuse, Overwrite, SaveByRename, Remove, Crash, Nothing }
enum Why { StaleAtStart, Gone, LockHeld, Drifted, PathMoved }
one sig Now { var op: one Op, var who: lone Run, var why: lone Why }

fun fileAt[p: Path]: set File { p.(Disk.names) }
fun seenAt[p: Path]: set Contents { fileAt[p].bytes }

// ============================================================================
// 2. Kerf, step by step (RFC 4 section 4.2)
// ============================================================================

pred fits[q: Request] {
  some fileAt[q.path]
  q.hash in seenAt[q.path]              // an absent hash fits anything
}

// (3) Every file of the batch is read and compared before the first write.
pred begin[r: Run] {
  r.phase = Idle
  all q: r.batch | fits[q]
  r.base' = { q: r.batch, c: seenAt[q.path] }
  r.recorded' = { q: r.batch, f: fileAt[q.path] }
  r.phase' = Checked
  r.reported' = r.reported
  diskSame
}

// (4) Stage a flushed temporary file, then open the leaf again.
pred open_[r: Run] {
  r.phase = Checked
  some r.target'
  r.target' in r.batch - r.reported
  some fileAt[r.target'.path]
  r.fd' = fileAt[r.target'.path]
  some t: File {
    no t.bytes
    r.temp' = t
    bytes' = bytes + t -> r.target'.result[r.base[r.target']]
  }
  Disk.unflushed' = Disk.unflushed
  r.phase' = Opened
  r.base' = r.base and r.recorded' = r.recorded
  r.reported' = r.reported
  namesSame
  lockSame
  Foreign' = Foreign
}

// (4) Lock the open file without waiting; compare its identity and its hash.
pred check_[r: Run] {
  r.phase = Opened
  no Disk.lock[r.fd]
  r.fd = r.recorded[r.target]
  r.fd.bytes = r.base[r.target]
  Disk.lock' = Disk.lock + r.fd -> r
  r.phase' = Verified
  commitSame[r]
  r.reported' = r.reported
  namesSame
  bytesSame
}

// Not in any document: does the path still name the locked file?
pred look[r: Run] {
  some SecondLook
  r.phase = Verified
  fileAt[r.target.path] = r.fd
  r.phase' = Looked
  commitSame[r]
  r.reported' = r.reported
  diskSame
}

// (4) renameat(temp, leaf).
pred replace[r: Run] {
  r.phase = (some SecondLook implies Looked else Verified)
  Disk.names' = Disk.names ++ r.target.path -> r.temp
  Disk.mayName' = Disk.mayName + r.target.path -> r.temp
  Disk.mayBeGone' = Disk.mayBeGone
  r.phase' = Renamed
  commitSame[r]
  r.reported' = r.reported
  lockSame
  bytesSame
}

// (4) Flush the directory, report, close the locked file; then the next file of the batch.
pred settle[r: Run] {
  r.phase = Renamed
  flushName[r.target.path]
  Disk.names' = Disk.names
  Disk.lock' = Disk.lock - File -> r
  r.reported' = r.reported + r.target
  r.phase' = (r.batch in r.reported' implies Stopped else Checked)
  commitSame[r]
  bytesSame
}

pred flushName[p: Path] {
  Disk.mayName' = Disk.mayName - p -> File + p -> fileAt[p]
  Disk.mayBeGone' = Disk.mayBeGone - p + (p - Disk.names.File)
}

// A refusal names the comparison that failed, and only happens when it did fail.
pred refuse[r: Run] {
  Now.why = StaleAtStart implies (r.phase = Idle and some q: r.batch | not fits[q])
  Now.why = Gone implies (r.phase = Checked and some q: r.batch - r.reported | no fileAt[q.path])
  Now.why = LockHeld implies (r.phase = Opened and some Disk.lock[r.fd])
  Now.why = Drifted implies (r.phase = Opened and no Disk.lock[r.fd]
    and (r.fd != r.recorded[r.target] or r.fd.bytes != r.base[r.target]))
  Now.why = PathMoved implies (some SecondLook and r.phase = Verified and fileAt[r.target.path] != r.fd)
  Disk.lock' = Disk.lock - File -> r
  r.phase' = Stopped
  commitSame[r]
  r.reported' = r.reported
  namesSame
  bytesSame
}

// ============================================================================
// 3. Everybody else
// ============================================================================

pred overwrite {
  some f: File {
    some f.bytes
    some f.bytes'
    all g: File - f | g.bytes' = g.bytes
    Foreign' = Foreign + f
    Disk.unflushed' - f = Disk.unflushed - f   // it may or may not flush
  }
  namesSame
  lockSame
}

pred saveByRename {
  some p: Path, f: File {
    some f.bytes'
    some f.bytes implies f.bytes' = f.bytes
    all g: File - f | g.bytes' = g.bytes
    Foreign' = Foreign + { g: f | no g.bytes }
    Disk.unflushed' = Disk.unflushed + { g: f | no g.bytes }
    Disk.names' = Disk.names ++ p -> f
    Disk.mayName' = Disk.mayName + p -> f
  }
  Disk.mayBeGone' = Disk.mayBeGone
  lockSame
}

pred remove {
  some p: Disk.names.File {
    Disk.names' = Disk.names - p -> File
    Disk.mayBeGone' = Disk.mayBeGone + p
  }
  Disk.mayName' = Disk.mayName
  lockSame
  bytesSame
}

pred crash {
  all r: Run | r.phase' = (r.phase = Idle implies Idle else Stopped)
  all r: Run | r.reported' = r.reported and commitSame[r]
  no Disk.lock'
  Disk.names' in Disk.mayName
  Path - Disk.names'.File in Disk.mayBeGone
  all f: File | some f.bytes' iff some f.bytes
  all f: File - Disk.unflushed | f.bytes' = f.bytes
  Disk.mayName' = Disk.names'
  Disk.mayBeGone' = Path - Disk.names'.File
  no Disk.unflushed'
  Foreign' = Foreign
}

// ============================================================================
// 4. Traces
// ============================================================================

pred namesSame { Disk.names' = Disk.names and Disk.mayName' = Disk.mayName and Disk.mayBeGone' = Disk.mayBeGone }
pred lockSame { Disk.lock' = Disk.lock }
pred bytesSame { bytes' = bytes and Disk.unflushed' = Disk.unflushed and Foreign' = Foreign }
pred diskSame { namesSame and lockSame and bytesSame }
pred commitSame[r: Run] {
  r.base' = r.base and r.recorded' = r.recorded and r.target' = r.target and r.fd' = r.fd and r.temp' = r.temp
}
pred runSame[r: Run] { r.phase' = r.phase and r.reported' = r.reported and commitSame[r] }

fact Start {
  all r: Run | r.phase = Idle and no r.reported
  Disk.mayName = Disk.names
  Disk.mayBeGone = Path - Disk.names.File
  all p: Path | some fileAt[p] implies some seenAt[p]
  no Disk.unflushed
  no Disk.lock
  no Foreign
}

fact Steps {
  always {
    Now.op = Begin implies begin[Now.who]
    Now.op = Open implies open_[Now.who]
    Now.op = Check implies check_[Now.who]
    Now.op = Look implies look[Now.who]
    Now.op = Replace implies replace[Now.who]
    Now.op = Settle implies settle[Now.who]
    Now.op = Refuse implies refuse[Now.who]
    Now.op = Overwrite implies overwrite
    Now.op = SaveByRename implies saveByRename
    Now.op = Remove implies remove
    Now.op = Crash implies crash
    Now.op = Nothing implies diskSame
    some Now.who iff Now.op in Begin + Open + Check + Look + Replace + Settle + Refuse
    some Now.why iff Now.op = Refuse
    Now.op != Crash implies all r: Run - Now.who | runSame[r]
  }
}

// ============================================================================
// 5. What an observer sees
// ============================================================================

pred does[r: Run, o: Op] { Now.who = r and Now.op = o }

// Kerf's file takes the place of whatever the path of q shows.
pred replaces[r: Run, q: Request] { does[r, Replace] and r.target = q }

// The move that O1 forbids: Kerf replaces something other than what the edits were made for.
pred replacesUnread[r: Run, q: Request] {
  replaces[r, q] and carriesItsHash[q] and seenAt[q.path] != q.madeFor
}

// Kerf replaces a file other than the one it holds the lock on.
pred strays[r: Run, p: Path] { does[r, Replace] and r.target.path = p and fileAt[p] != r.fd }

pred outside { Now.op in Overwrite + SaveByRename + Remove }
pred nameChanges[p: Path] { p.(Disk.names') != p.(Disk.names) }
pred lockedBytesChange[r: Run] { r.fd.bytes' != r.fd.bytes }

// The request carries the hash of what its edits were computed against. Kerf cannot see whether it
// does: see `Limit_MergeHasNoHash` and `Limit_CallerRefreshedOnlyTheHash`.
pred carriesItsHash[q: Request] { q.hash = q.madeFor }

// ============================================================================
// 6. Asserts
// ============================================================================

// O1, for decision D2(a): the writers that take Kerf's lock. Premise: an outside writer writes
// into a file, or makes a path name another one, only while nobody holds the lock on that file or on
// the file that the path names. Design with a second look.
assert LockTakersNeverLoseAWrite {
  (some SecondLook and always (outside implies {
    all f: Disk.lock.Run | f.bytes' = f.bytes
    all p: Path | nameChanges[p] implies no Disk.lock[fileAt[p]]
  }))
  implies always all r: Run, q: Request | not replacesUnread[r, q]
}

// O1, for decision D2(b): any writer. From the moment Kerf has hashed the file, it does not replace
// bytes that its edits were not made for, until one of these happens:
//   - an outside writer changes the bytes of the locked file. This may be unseen at the path: the file
//     is moved away, written, and moved back;
//   - an outside writer changes the name after this Kerf's second look;
//   - another Kerf strays: see the next assert, and `Limit_OutsideRenameMakesTwoKerfsCollide`.
// Design with a second look.
assert OnlyTheLastGapIsOpen {
  some SecondLook implies always all r: Run, q: Request | does[r, Check] implies
    after ((outside and (lockedBytesChange[r] or (r.phase = Looked and nameChanges[q.path]))
            or some other: Run - r | strays[other, q.path])
           releases not replacesUnread[r, q])
}

// O1, for decision D2(b). No Kerf strays from the file it has locked until an outside writer changes
// the name of a path for which some Kerf is between its second look and its rename. So two Kerfs alone
// never collide, and neither do Kerfs and programs that write into files. Design with a second look.
assert KerfStraysOnlyAfterAnOutsideRename {
  some SecondLook implies all p: Path |
    (outside and nameChanges[p] and some r: Run | r.phase = Looked and r.target.path = p)
      releases no r: Run | strays[r, p]
}

// O1, the design as written. The gap for the name starts when Kerf opens the file, not in the
// "microsecond" before the rename (RFC 4 section 4.2(4)), and every writer can use it, Kerf included.
// The gap for the bytes starts at the hash.
assert AsWrittenTheGapStartsAtTheOpening {
  no SecondLook implies always all r: Run, q: Request | does[r, Open] implies
    after ((nameChanges[q.path] or (outside and r.phase = Verified and lockedBytesChange[r]))
           releases not replacesUnread[r, q])
}

// O1 and O2: what appears at a path is the result of the request for that path, computed from what
// the request was made for. Except if an outside writer wrote into the staged file. Both designs.
assert WhatAppearsIsWhatWasAsked {
  always all r: Run, q: Request |
    (replaces[r, q] and carriesItsHash[q] and no q.path.(Disk.names') & Foreign)
    implies q.path.(Disk.names').bytes' = q.result[q.madeFor]
}

// O1, crash: a crash never makes a path show contents that it had not shown before, so it shows a
// whole file; unless an outside writer wrote that file. And a path that always named a file still
// names one. Weaker than the charter's "the old file or the new one": the file can be older than both,
// see `Limit_ACrashBringsBackAnOlderFile`. Both designs.
assert ACrashLeavesAWholeFile {
  all p: Path {
    all c: Contents | (c = seenAt[p]) releases
      ((Now.op = Crash and c in (p.(Disk.names') - Foreign).bytes') implies c = seenAt[p])
    (no fileAt[p]) releases ((Now.op = Crash and some fileAt[p]) implies some p.(Disk.names'))
  }
}

// O1, crash, for a write that Kerf has reported: the path keeps the result until somebody other than
// this Kerf makes it name another file or writes into the file, even the same bytes: a write that was
// not flushed can be torn by the crash. Narrower than the charter's words, which allow the old file
// here too; RFC 4 flushes the directory before it reports. Both designs.
assert AReportedWriteSurvivesACrash {
  always all r: Run, q: Request | (replaces[r, q] and no r.temp & Foreign) implies
    after ((Now.op != Crash and Now.who != r and (nameChanges[q.path] or some fileAt[q.path] & Foreign'))
           releases (q in r.reported implies seenAt[q.path] = q.result[r.base[q]]))
}

// O1, for a batch (RFC 4 section 4.2(3)): if one file is not what its request says when Kerf reads
// the batch, no file of the batch is ever replaced by that run. Both designs.
assert AStaleBatchWritesNothing {
  always all r: Run, q: r.batch |
    (Now.who = r and r.phase = Idle and q.hash not in seenAt[q.path])
    implies always not does[r, Replace]
}

// These scopes are small because the referee repeats them hundreds of times: two Kerfs that have both
// looked and both rename (11 states), or one Kerf that writes one file and crashes (8). They are not
// the evidence for the design. That is `calibrate.py --deep`, which runs the same checks with three
// Kerfs, three requests, two paths, five files and 12 states. A trace of n states covers the shorter
// ones, because nothing may happen in a step. An earlier form of `OnlyTheLastGapIsOpen` had no
// counterexample with 9 states and one with 12.
check LockTakersNeverLoseAWrite for 3 but 2 Run, 2 Request, 1 Path, 4 File, 11..11 steps expect 0
check OnlyTheLastGapIsOpen for 3 but 2 Run, 2 Request, 1 Path, 4 File, 11..11 steps expect 0
check KerfStraysOnlyAfterAnOutsideRename for 3 but 2 Run, 2 Request, 1 Path, 4 File, 11..11 steps expect 0
check AsWrittenTheGapStartsAtTheOpening for 3 but 2 Run, 2 Request, 1 Path, 4 File, 7..7 steps expect 0
check WhatAppearsIsWhatWasAsked for 3 but 2 Run, 2 Request, 2 Path, 4 File, 7..7 steps expect 0
check ACrashLeavesAWholeFile for 3 but 2 Run, 2 Request, 1 Path, 4 File, 8..8 steps expect 0
check AReportedWriteSurvivesACrash for 3 but 2 Run, 2 Request, 1 Path, 4 File, 8..8 steps expect 0
check AStaleBatchWritesNothing for 3 but 2 Run, 2 Request, 2 Path, 4 File, 6..6 steps expect 0

// ============================================================================
// 7. Runs
// ============================================================================

pred onlyKerf { always not (outside or Now.op = Crash) }
pred refusedFor[r: Run, w: Why] { does[r, Refuse] and Now.why = w }
pred changesSomething[q: Request] { carriesItsHash[q] and q.result[q.madeFor] != q.madeFor }

run Nominal_ABatchOfTwoFilesIsWritten {
  onlyKerf
  some r: Run | #r.batch = 2 and (all q: r.batch | changesSomething[q])
    and eventually (r.batch in r.reported and all q: r.batch | seenAt[q.path] = q.result[q.madeFor])
} for 3 but 5 File, 1..12 steps expect 1

// --- The attack is made, reaches the comparison named, and is refused there.

// An agent's edits were made for contents that the path has shown and no longer shows.
run Attack_StaleEdits {
  some r: Run, q: r.batch | changesSomething[q] and seenAt[q.path] = q.madeFor
    and eventually (outside and after eventually (refusedFor[r, StaleAtStart] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..12 steps expect 1

// The same batch is sent again after it was applied (charter F-4).
run Attack_AppliedBatchIsSentAgain {
  onlyKerf
  some disj r1, r2: Run | r1.batch = r2.batch and (all q: r1.batch | changesSomething[q])
    and eventually (r1.batch in r1.reported and refusedFor[r2, StaleAtStart])
} for 3 but 5 File, 1..12 steps expect 1

run Attack_RemovedBeforeTheOpening {
  some r: Run | eventually (r.phase = Checked and Now.op = Remove and after eventually refusedFor[r, Gone])
} for 3 but 5 File, 1..12 steps expect 1

run Attack_OverwrittenBeforeTheLock {
  some r: Run | eventually (r.phase = Opened and Now.op = Overwrite and r.fd.bytes' != r.fd.bytes
    and after eventually refusedFor[r, Drifted])
} for 3 but 5 File, 1..12 steps expect 1

// Another file with equal bytes: only the identity of the file tells them apart.
run Attack_SavedByRenameBeforeTheOpening {
  some r: Run | eventually (r.phase = Checked and Now.op = SaveByRename
    and after eventually (refusedFor[r, Drifted] and r.fd.bytes = r.base[r.target]))
} for 3 but 5 File, 1..12 steps expect 1

run Attack_SecondKerfWhileTheFirstHoldsTheLock {
  onlyKerf
  some disj r1, r2: Run | eventually (r1.phase = Verified and refusedFor[r2, LockHeld]
    and after eventually r1.batch in r1.reported)
} for 3 but 5 File, 1..12 steps expect 1

// The move of X20 against the design with a second look: the second Kerf has the file open before
// the first one's rename, gets the lock on the replaced file, and finds the bytes it expects there.
run Attack_SecondKerfWaitsOnTheReplacedFile {
  some SecondLook and onlyKerf
  some disj r1, r2: Run | eventually (does[r1, Replace] and r2.phase = Opened and r2.fd = r1.fd
    and after eventually (does[r2, Check] and after eventually refusedFor[r2, PathMoved]))
} for 3 but 5 File, 1..12 steps expect 1

run Attack_SavedByRenameAfterTheOpening {
  some SecondLook
  some r: Run | eventually (r.phase = Opened and Now.op = SaveByRename and nameChanges[r.target.path]
    and after eventually refusedFor[r, PathMoved])
} for 3 but 5 File, 1..12 steps expect 1

// Three Kerfs have the same file open at once; one writes, two are refused.
run Attack_ThreeKerfsAtOnce {
  some SecondLook and onlyKerf and #Run = 3
  eventually (Run.phase = Opened and one Run.fd)
  eventually (one r: Run | some r.reported and (Run - r).phase = Stopped and no (Run - r).reported)
} for 3 but 5 File, 1..14 steps expect 1

// A crash between the rename and the flush of the directory brings the old file back, whole.
run Attack_CrashBeforeTheNameIsFlushed {
  some r: Run | eventually (r.phase = Renamed and Now.op = Crash
    and changesSomething[r.target] and seenAt[r.target.path] = r.target.result[r.target.madeFor]
    and after seenAt[r.target.path] = r.target.madeFor)
} for 3 but 5 File, 1..12 steps expect 1

run Attack_CrashWhileAFileIsStaged {
  some r: Run | eventually (r.phase = Verified and Now.op = Crash and changesSomething[r.target]
    and after seenAt[r.target.path] = r.target.madeFor)
} for 3 but 5 File, 1..12 steps expect 1

// --- What the design does not prevent.

// X20. Two Kerfs and nobody else. Both report their write; the first one's result is gone, and the
// second never saw it. The design as written says that only a program ignoring the lock can do this.
run Limit_AsWritten_SecondKerfDiscardsTheFirstResult {
  no SecondLook and onlyKerf
  some disj r1, r2: Run, q1: r1.batch, q2: r2.batch {
    q1.path = q2.path and q1.madeFor = q2.madeFor and changesSomething[q1] and changesSomething[q2]
    eventually (replaces[r2, q2] and q1 in r1.reported and seenAt[q1.path] = q1.result[q1.madeFor]
      and after eventually q2 in r2.reported)
  }
} for 3 but 5 File, 1..12 steps expect 1

// X20, A14: a program that saves by rename, such as Haft's `patch`, while Kerf has not even locked.
run Limit_AsWritten_SavedByRenameAfterTheOpening {
  no SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Opened and r.target = q
    and Now.op = SaveByRename and nameChanges[q.path]
    and after eventually (replaces[r, q] and seenAt[q.path] != q.madeFor and after eventually q in r.reported))
} for 3 but 5 File, 1..12 steps expect 1

// A file that was removed after the opening is there again.
run Limit_AsWritten_RemovedFileComesBack {
  no SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Opened and r.target = q
    and Now.op = Remove and no q.path.(Disk.names') and after eventually (replaces[r, q] and no fileAt[q.path]))
} for 3 but 5 File, 1..12 steps expect 1

// The gaps that stay with a second look: D2(b) accepts them, D2(c) would not.
run Limit_SavedByRenameAfterTheSecondLook {
  some SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Looked and r.target = q
    and Now.op = SaveByRename and after (replaces[r, q] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..12 steps expect 1

run Limit_OverwrittenAfterTheHash {
  some SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Verified and r.target = q
    and Now.op = Overwrite and after eventually (replaces[r, q] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..12 steps expect 1

// The gap of one Kerf opens another's. An outside rename after the first one's second look gives the
// path a file that is not locked; a second Kerf starts, locks that file and looks; then both rename.
// From the second Kerf's start to its rename no outside writer does anything.
run Limit_OutsideRenameMakesTwoKerfsCollide {
  some SecondLook
  some disj r1, r2: Run, q2: r2.batch | eventually (r1.phase = Looked and Now.op = SaveByRename
    and after (does[r2, Begin] and ((not (outside or Now.op = Crash)) until replacesUnread[r2, q2])))
} for 3 but 5 File, 1..12 steps expect 1

// O1, crash. The first Kerf stops between its rename and its flush; the second one replaces what it
// reads at the path; a crash then brings back the file from before both. Kerf never flushes the name
// of the file that it reads (RFC 4 section 4.2), so the charter's "the old file or the new one" does
// not hold here. The second Kerf has not reported its write.
run Limit_ACrashBringsBackAnOlderFile {
  always not outside
  some disj r1, r2: Run, q1: r1.batch, q2: r2.batch {
    q1.path = q2.path and changesSomething[q1] and changesSomething[q2]
    q2.madeFor = q1.result[q1.madeFor] and q2.result[q2.madeFor] != q1.madeFor
    eventually (replaces[r2, q2] and seenAt[q2.path] = q2.madeFor and r1.phase = Renamed
      and after (Now.op = Crash and after seenAt[q2.path] = q1.madeFor))
  }
} for 3 but 5 File, 1..13 steps expect 1

// X1, decision D3: the person merged against contents that the disk no longer held.
run Limit_MergeHasNoHash {
  onlyKerf
  some r: Run, q: r.batch | no q.hash and seenAt[q.path] != q.madeFor
    and eventually (replaces[r, q] and seenAt[q.path] != q.madeFor and after eventually q in r.reported)
} for 3 but 5 File, 1..12 steps expect 1

// The caller computed its edits from old contents and then asked for a new hash only.
run Limit_CallerRefreshedOnlyTheHash {
  onlyKerf
  some r: Run, q: r.batch | some q.hash and q.hash != q.madeFor
    and eventually (replaces[r, q] and after eventually q in r.reported)
} for 3 but 5 File, 1..12 steps expect 1

// A program of the same user writes into the staged file. Kerf does not read it again.
run Limit_StagedFileIsOverwritten {
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Opened and r.target = q
    and Now.op = Overwrite and r.temp.bytes' != r.temp.bytes
    and after eventually (q in r.reported and seenAt[q.path] != q.result[q.madeFor]))
} for 3 but 5 File, 1..12 steps expect 1

// X19: the batch stops after its first file; sent again, it is refused whole.
run Limit_BatchStopsPartWayAndIsThenRefused {
  some disj r1, r2: Run | r1.batch = r2.batch and #r1.batch = 2 and (all q: r1.batch | changesSomething[q])
    and eventually (does[r1, Refuse] and one r1.reported
      and after eventually (refusedFor[r2, StaleAtStart] and seenAt[r1.reported.path] = r1.reported.result[r1.reported.madeFor]
        and seenAt[(r1.batch - r1.reported).path] = (r1.batch - r1.reported).madeFor))
} for 3 but 5 File, 1..14 steps expect 1
