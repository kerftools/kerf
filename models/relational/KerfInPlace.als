/*
 * `kerf splice --in-place`: what is true of a file that Kerf replaces while others write to it.
 *
 * Normative text: docs/rfcs/2026-12-31-cli-collet-interop-and-splice-port.md (RFC 4) sections 4.1
 *                 and 4.2; docs/rfcs/2026-12-31-model-and-completeness-basis.md (RFC 1), H1, H2.
 * Objectives:     docs/world-charter.md, accepted as proposed on 1 January 2027. Each assert names
 *                 the row it serves, or says that no row asks for it. D2 and D3 are contested, so
 *                 they stay open and every link is `provisional`: the proposed D2(b) and D3(a) are
 *                 in force until the owner answers.
 * Run with:       models/relational/calibrate.py
 *
 * Evidence class: bounded-model, of a design. There is no Kerf code, so nothing here is a statement
 * about a program. "No counterexample" is meant within the scopes written on the commands.
 *
 * THE DESIGNS
 *   As written: RFC 4 section 4.2. The lock is taken on the file that was opened, and no step looks
 *     at the path again afterwards (inventory X20).
 *   `SecondLook` exists: after the lock and the hash, Kerf compares the file the path names with the
 *     file it locked, and refuses if they differ.
 *   `FlushLocked` exists too: before that second look, Kerf flushes the locked file and the directory.
 *   NO DOCUMENT HAS EITHER STEP. They are repairs, and the runs named `Limit_*` show what each one
 *   still leaves open.
 *
 * NAMES
 *   `Contents`  the charter's File (the bytes) and its Hash at once, by assumption A-2. Two halves.
 *   `File`      an inode: what an open descriptor and a lock stay attached to.
 *   `Path`      one name in the directory that Kerf opened (`parent_fd`), not the text of a path. Two
 *               names may be hard links to one file.
 *   `Request`   the charter's Edit set for one path. Ledger rows E7 (file edit), E9 (hash).
 *   Haft's `patch` is an outside writer that saves by rename and takes no lock (ledger row O5 and
 *   section 3, inventory A14): `saveByRename`. So is any editor that saves this way.
 *
 * OUTSIDE ACTORS, each at any time, in any order, any number of times
 *   overwrite      a person in an editor, `git`, an agent: new bytes in any existing file, also in
 *                  one that Kerf has staged, and also bytes that were there before
 *   saveByRename   the path names another file: a new one, or one that existed before
 *   remove         the path names nothing
 *   swapStaged     the temporary name that Kerf will rename names another file
 *   kill           one Kerf stops; the system drops its lock; nothing on the disk is lost
 *   crash          every run stops; anything not flushed is lost or kept
 *   second Kerf    another `Run`; a third one too. It may carry the same batch (replay)
 *   callers        a request may carry a stale hash, a hash of something else, or none (a merge)
 *
 * WHAT EACH RESTRICTION IS
 *   The design: the guards and effects of section 2, `OneRequestPerPath` (E0506).
 *   Signed in the charter: A-1, a rename is atomic and survives a crash once its directory is flushed,
 *     native Linux file systems only (`replace`, `crash`, `flushName`); A-2, equal hashes mean equal
 *     bytes (`Contents`); S-5, a file is its bytes.
 *   Search bounds: the numbers on the commands.
 *   RESTS ON, NOT IN THE CHARTER:
 *     E-1  Before the first step everything is flushed, and no lock is held (`Start`).
 *     E-2  A flush that returns has worked, and no step meets a full disk or another I/O error.
 *     E-3  The directory stays the same one while Kerf runs, and no name in it is a symbolic link.
 *     E-4  A write into a file, and a file saved by rename, change a whole half at once.
 *     E-5  A lock belongs to one holder and goes away with the program that holds it (flock).
 *     E-6  Steps happen one after the other (`Steps`). A step that the RFC describes as one, such as
 *          opening the file, or the system call that compares an identity, is one step here.
 *
 * A HASH DOES NOT SEE ONE INSTANT. The hash under the lock is read in two steps, one for each half, and
 * others may write in between: `Limit_TheHashOfAFileThatNeverWas`. The first read of a file is one
 * step: with a hash in the request its result is what the edits were made for, however it was read;
 * for a merge, which has none, a mixed first read is not modelled.
 *
 * NARROW READINGS of a silent text
 *   - A merge carries no hash (X1), and works from what Kerf reads at the start.
 *   - The files of a batch are read one after the other (X19); nothing says they are read at once.
 *   - After a part-way stop nothing is undone, and the files already written stay (X19, F-1).
 *   - The lock is released when the file is settled; the text says only that it is held at the rename.
 *
 * NOT MODELLED
 *   - Symbolic links, `--root`, parent directories moved during a run, other file types (E0104, E0105).
 *   - How a result is computed (KerfEditSets.als) and syntax checks: `result` is any function.
 *   - Owner, mode, attributes, whether hard links stay linked (S-5); programs that go on writing into
 *     the replaced file; leftover temporary files; I/O errors; network and overlay file systems.
 *   - `no_change`: here Kerf also replaces a file by an identical one. The RFC skips that write.
 */
module KerfInPlace

// ============================================================================
// 1. The disk, the requests and the runs
// ============================================================================

sig Piece {}
sig Contents { front, back: one Piece }
fact ContentsAreTheirBytes { all disj c1, c2: Contents | c1.front != c2.front or c1.back != c2.back }

sig Path {}
sig File { var bytes: lone Contents }   // no bytes: this inode is not in use yet

one sig Disk {
  var names: Path -> lone File,         // what a program sees
  var mayName: Path -> File,            // what the path may name after a crash
  var mayBeGone: set Path,              // the path may name nothing after a crash
  var unflushed: set File,              // the bytes may be anything after a crash
  var lock: File -> lone Run            // flock: attached to the file, not to the path
}

// History, read only by the asserts: files that an outside writer has written, or has put in the place
// of a staged one.
var sig Foreign in File {}

sig Request {
  path: one Path,
  madeFor: one Contents,                // what the caller had read when it computed the edits
  hash: lone Contents,                  // what the request says; empty for a merge
  result: Contents -> one Contents
}

enum Phase { Idle, Checked, Opened, Locked, Verified, Flushed, Looked, Renamed, Stopped }

sig Run {
  batch: some Request,
  var phase: one Phase,
  var base: Request -> lone Contents,   // B_disk of the first read
  var recorded: Request -> lone File,   // (st_dev, st_ino) of the first read
  var target: lone Request,             // the file being committed
  var fd: lone File,                    // verify_fd
  var half: lone Piece,                 // the first half of the file, as read under the lock
  var temp: lone File,                  // what the temporary name names
  var reported: set Request             // `written: true`
}

lone sig SecondLook {}
lone sig FlushLocked {}
fact FlushOnlyWithALook { some FlushLocked implies some SecondLook }

fact OneRequestPerPath {                // E0506
  all r: Run, disj q1, q2: r.batch | q1.path != q2.path
}

// What the step from this state to the next one is.
enum Op { Read, Open, Lock, Hash, Flush, Look, Replace, Settle, Refuse,
          Overwrite, SaveByRename, Remove, SwapStaged, Kill, Crash, Nothing }
enum Why { StaleAtStart, Gone, LockHeld, Drifted, PathMoved }
one sig Now { var op: one Op, var who: lone Run }

fun fileAt[p: Path]: set File { p.(Disk.names) }
fun seenAt[p: Path]: set Contents { fileAt[p].bytes }

// ============================================================================
// 2. Kerf, step by step (RFC 4 section 4.2). Each guard is a predicate of its own, so that section 6
//    can ask whether a run can always go on.
// ============================================================================

pred fits[q: Request] {
  some fileAt[q.path]
  q.hash in seenAt[q.path]              // an absent hash fits anything
}
fun unread[r: Run]: set Request { r.batch - r.recorded.File }

// (3) Every file of the batch is read and compared before the first write, one after the other.
pred canRead[r: Run, q: Request] { r.phase = Idle and q in unread[r] and fits[q] }
pred read[r: Run] {
  some q: Request {
    canRead[r, q]
    r.base' = r.base + q -> seenAt[q.path]
    r.recorded' = r.recorded + q -> fileAt[q.path]
    r.phase' = (unread[r] = q implies Checked else Idle)
  }
  r.target' = r.target
  commitSame[r]
  r.reported' = r.reported
  diskSame
}

// (4) Stage a flushed temporary file, then open the leaf again.
pred canOpen[r: Run, q: Request] { r.phase = Checked and q in r.batch - r.reported and some fileAt[q.path] }
pred open_[r: Run] {
  some q: Request, t: File {
    canOpen[r, q]
    no t.bytes
    r.target' = q
    r.fd' = fileAt[q.path]
    r.temp' = t
    bytes' = bytes + t -> q.result[r.base[q]]
  }
  no r.half'
  Disk.unflushed' = Disk.unflushed
  r.phase' = Opened
  readSame[r]
  r.reported' = r.reported
  namesSame
  lockSame
  Foreign' = Foreign
}

// (4) Lock the open file without waiting, and read its first half.
pred canLock[r: Run] { r.phase = Opened and no Disk.lock[r.fd] }
pred lock_[r: Run] {
  canLock[r]
  Disk.lock' = Disk.lock + r.fd -> r
  r.half' = r.fd.bytes.front
  r.phase' = Locked
  r.target' = r.target and r.fd' = r.fd and r.temp' = r.temp
  readSame[r]
  r.reported' = r.reported
  namesSame
  bytesSame
}

// (4) Read the second half; compare the identity and the hash.
pred hashFits[r: Run] { r.half = r.base[r.target].front and r.fd.bytes.back = r.base[r.target].back }
pred canHash[r: Run] { r.phase = Locked and r.fd = r.recorded[r.target] and hashFits[r] }
pred hash_[r: Run] {
  canHash[r]
  r.phase' = Verified
  onlyPhase[r]
  diskSame
}

// Not in any document: flush the locked file and the directory, so that a crash gives back this file.
pred canFlush[r: Run] { some FlushLocked and r.phase = Verified }
pred flush[r: Run] {
  canFlush[r]
  flushName[r.target.path]
  Disk.names' = Disk.names
  Disk.unflushed' = Disk.unflushed - r.fd
  r.phase' = Flushed
  onlyPhase[r]
  bytes' = bytes
  Foreign' = Foreign
  lockSame
}

// Not in any document: does the path still name the locked file?
pred mayLook[r: Run] { some SecondLook and r.phase = (some FlushLocked implies Flushed else Verified) }
pred canLook[r: Run] { mayLook[r] and fileAt[r.target.path] = r.fd }
pred look[r: Run] {
  canLook[r]
  r.phase' = Looked
  onlyPhase[r]
  diskSame
}

// (4) renameat(temp, leaf). It renames a name: whatever the temporary name names is installed.
pred canReplace[r: Run] { r.phase = (some SecondLook implies Looked else Verified) }
pred replace[r: Run] {
  canReplace[r]
  Disk.names' = Disk.names ++ r.target.path -> r.temp
  Disk.mayName' = Disk.mayName + r.target.path -> r.temp
  Disk.mayBeGone' = Disk.mayBeGone
  r.phase' = Renamed
  onlyPhase[r]
  lockSame
  bytesSame
}

// (4) Flush the directory, report, close the locked file; then the next file of the batch.
pred canSettle[r: Run] { r.phase = Renamed }
pred settle[r: Run] {
  canSettle[r]
  flushName[r.target.path]
  Disk.names' = Disk.names
  Disk.lock' = Disk.lock - File -> r
  r.reported' = r.reported + r.target
  r.phase' = (r.batch in r.reported' implies Stopped else Checked)
  readSame[r]
  commitSame[r] and r.target' = r.target
  bytesSame
}

pred flushName[p: Path] {
  Disk.mayName' = Disk.mayName - p -> File + p -> fileAt[p]
  Disk.mayBeGone' = Disk.mayBeGone - p + (p - Disk.names.File)
}

// Why a run may refuse now. A refusal needs a comparison that fails.
pred mayRefuse[r: Run, w: Why] {
  w = StaleAtStart implies (r.phase = Idle and some q: unread[r] | not fits[q])
  w = Gone implies (r.phase = Checked and some q: r.batch - r.reported | no fileAt[q.path])
  w = LockHeld implies (r.phase = Opened and some Disk.lock[r.fd])
  w = Drifted implies (r.phase = Locked and (r.fd != r.recorded[r.target] or not hashFits[r]))
  w = PathMoved implies (mayLook[r] and fileAt[r.target.path] != r.fd)
}
pred refuse[r: Run] {
  some w: Why | mayRefuse[r, w]
  stop[r]
  namesSame
  bytesSame
}

// A run ends before it is done; the system or Kerf itself lets go of the lock.
pred stop[r: Run] {
  r.phase' = Stopped
  Disk.lock' = Disk.lock - File -> r
  onlyPhase[r]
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

// Between the staging and the rename, the temporary name is given to another file.
pred staged[r: Run] { r.phase in Opened + Locked + Verified + Flushed + Looked }
pred swapStaged[r: Run] {
  staged[r]
  some f: File - r.temp {
    some f.bytes
    r.temp' = f
    Foreign' = Foreign + f
  }
  r.phase' = r.phase and r.target' = r.target and r.fd' = r.fd and r.half' = r.half
  readSame[r]
  r.reported' = r.reported
  bytes' = bytes and Disk.unflushed' = Disk.unflushed
  namesSame
  lockSame
}

pred started[r: Run] { r.phase != Idle or some r.recorded }
pred kill[r: Run] {
  started[r] and r.phase != Stopped
  stop[r]
  namesSame
  bytesSame
}

pred crash {
  all r: Run | r.phase' = (started[r] implies Stopped else Idle)
  all r: Run | onlyPhase[r]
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
pred readSame[r: Run] { r.base' = r.base and r.recorded' = r.recorded }
pred commitSame[r: Run] { r.fd' = r.fd and r.temp' = r.temp and r.half' = r.half }
pred onlyPhase[r: Run] { readSame[r] and commitSame[r] and r.target' = r.target and r.reported' = r.reported }

fact Start {
  all r: Run | r.phase = Idle and no r.reported and no r.recorded and no r.base
  Disk.mayName = Disk.names
  Disk.mayBeGone = Path - Disk.names.File
  all p: Path | some fileAt[p] implies some seenAt[p]
  no Disk.unflushed
  no Disk.lock
  no Foreign
}

fact Steps {
  always {
    Now.op = Read implies read[Now.who]
    Now.op = Open implies open_[Now.who]
    Now.op = Lock implies lock_[Now.who]
    Now.op = Hash implies hash_[Now.who]
    Now.op = Flush implies flush[Now.who]
    Now.op = Look implies look[Now.who]
    Now.op = Replace implies replace[Now.who]
    Now.op = Settle implies settle[Now.who]
    Now.op = Refuse implies refuse[Now.who]
    Now.op = Overwrite implies overwrite
    Now.op = SaveByRename implies saveByRename
    Now.op = Remove implies remove
    Now.op = SwapStaged implies swapStaged[Now.who]
    Now.op = Kill implies kill[Now.who]
    Now.op = Crash implies crash
    Now.op = Nothing implies diskSame
    some Now.who iff Now.op not in Overwrite + SaveByRename + Remove + Crash + Nothing
    Now.op != Crash implies all r: Run - Now.who | r.phase' = r.phase and onlyPhase[r]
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

// After this step of the run the path of q names the staged file, and that one holds the result of q or
// was touched by an outsider. Said without the name of the step, so that a step that claims to replace
// and does not is no replacement.
pred installs[r: Run, q: Request] {
  Now.who = r and q.path.(Disk.names') = r.temp
  r.temp.bytes' = q.result[r.base[q]] or some r.temp & Foreign
}

// The step in which this run reads the file of q for the first time.
pred reads[r: Run, q: Request] { does[r, Read] and no r.recorded[q] and some r.recorded'[q] }

pred outside { Now.op in Overwrite + SaveByRename + Remove }
pred nameChanges[p: Path] { p.(Disk.names') != p.(Disk.names) }
pred lockedBytesChange[r: Run] { r.fd.bytes' != r.fd.bytes }

// The request carries the hash of what its edits were computed against. Kerf cannot see whether it
// does: see `Limit_MergeHasNoHash` and `Limit_CallerRefreshedOnlyTheHash`.
pred carriesItsHash[q: Request] { q.hash = q.madeFor }

// ============================================================================
// 6. Asserts
//
//    Most of these say that Kerf does not do something, so a Kerf that never writes passes them. The
//    last four are there for that: the cheats in mutants.json (never replaces, reports without
//    replacing, keeps the lock for ever, refuses everything) pass all the others and fail there.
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

// O1, and LESS than decision D2(b) asks. From the moment Kerf has the lock and starts to read, it does
// not replace bytes that its edits were not made for, until one of these happens:
//   - an outside writer changes the bytes of the locked file, also while Kerf reads it, and also before
//     the second look, which D2(b) does not allow for (`Limit_OverwrittenAfterTheHash`);
//   - an outside writer changes the name after this Kerf's second look;
//   - another Kerf strays: see the next assert.
// It starts again with every lock that is taken. Design with a second look.
assert OnlyTheLastGapIsOpen {
  some SecondLook implies always all r: Run, q: Request | does[r, Lock] implies
    after ((outside and (lockedBytesChange[r] or (r.phase = Looked and nameChanges[q.path]))
            or some other: Run - r | strays[other, q.path])
           releases not replacesUnread[r, q])
}

// O1. No Kerf strays from the file it has locked until an outside writer changes the name of a path for
// which some Kerf is between its second look and its rename. So two Kerfs alone never collide, and
// neither do Kerfs and programs that write into files. This speaks of the FIRST time only: one such
// change can set off a chain of Kerfs that stray one after the other. Design with a second look.
assert KerfStraysOnlyAfterAnOutsideRename {
  some SecondLook implies all p: Path |
    (outside and nameChanges[p] and some r: Run | r.phase = Looked and r.target.path = p)
      releases no r: Run | strays[r, p]
}

// O1, the design as written. The gap for the name starts when Kerf opens the file, not in the
// "microsecond" before the rename (RFC 4 section 4.2(4)), and every writer can use it, Kerf included.
// The gap for the bytes starts with the lock.
assert AsWrittenTheGapStartsAtTheOpening {
  no SecondLook implies always all r: Run, q: Request | does[r, Open] implies
    after ((nameChanges[q.path] or (outside and r.phase in Locked + Verified and lockedBytesChange[r]))
           releases not replacesUnread[r, q])
}

// RFC 4 section 4.2(4): Kerf renames only while it holds open the very file that it read at the start,
// not another one with equal bytes. No charter row asks for it: O1 is about the bytes. All designs.
assert TheFileHeldIsTheFileThatWasRead {
  always all r: Run, q: Request, f: File | (reads[r, q] and f = fileAt[q.path])
    implies after always (replaces[r, q] implies r.fd = f)
}

// O1 and O2: what appears at a path is the result of the request for that path, computed from what
// the request was made for. Except if an outsider wrote into the staged file, or put another file under
// its name: see `Limit_StagedFileIsOverwritten` and `Limit_StagedNameIsGivenToAnotherFile`. All designs.
assert WhatAppearsIsWhatWasAsked {
  always all r: Run, q: Request |
    (replaces[r, q] and carriesItsHash[q] and no q.path.(Disk.names') & Foreign)
    implies q.path.(Disk.names').bytes' = q.result[q.madeFor]
}

// O1, crash: a crash never makes a path show contents that it had not shown before, so it shows a
// whole file; unless an outside writer wrote that file. And a path that always named a file still
// names one. Weaker than the charter's "the old file or the new one": the file can be older than both,
// see `Limit_ACrashBringsBackAnOlderFile`, and the next assert. All designs.
assert ACrashLeavesAWholeFile {
  all p: Path {
    all c: Contents | (c = seenAt[p]) releases
      ((Now.op = Crash and c in (p.(Disk.names') - Foreign).bytes') implies c = seenAt[p])
    (no fileAt[p]) releases ((Now.op = Crash and some fileAt[p]) implies some p.(Disk.names'))
  }
}

// O1, crash, in the charter's own words: the old file or the new one, whole. Only the design that
// flushes the locked file and the directory before the second look gives this, and only if nobody has
// touched the staged file, and until an outside writer acts again or another Kerf strays.
assert ACrashLeavesTheOldFileOrTheNewOne {
  some FlushLocked implies always all r: Run, q: Request |
    (does[r, Flush] and r.target = q and no r.temp & Foreign) implies
    after ((outside or Now.op = SwapStaged or some other: Run - r | strays[other, q.path])
           releases ((Now.op = Crash and r.phase in Looked + Renamed) implies
             (some q.path.(Disk.names') and q.path.(Disk.names').bytes' in r.fd.bytes + r.temp.bytes)))
}

// O1, crash, for a write that Kerf has reported: the path keeps the result until somebody other than
// this Kerf makes it name another file or writes into the file, even the same bytes: a write that was
// not flushed can be torn by the crash. Narrower than the charter's words, which allow the old file
// here too; RFC 4 flushes the directory before it reports. All designs.
assert AReportedWriteSurvivesACrash {
  always all r: Run, q: Request | (replaces[r, q] and no r.temp & Foreign) implies
    after ((Now.op != Crash and Now.who != r and (nameChanges[q.path] or some fileAt[q.path] & Foreign'))
           releases (q in r.reported implies seenAt[q.path] = q.result[r.base[q]]))
}

// O1, for a batch (RFC 4 section 4.2(3)): no file of a batch is replaced before every file of it was
// read and was what its request says. They were not all so at one moment: see
// `Limit_TheBatchWasNeverGoodAtOnce`. All designs.
assert EveryFileIsReadBeforeTheFirstWrite {
  all r: Run, q: r.batch |
    (reads[r, q] and q.hash in seenAt[q.path])
      releases not does[r, Replace]
}

// --- What a Kerf that does nothing, or lies, would fail.

// No charter row asks for this one (section 4 leaves faithfulness out); RFC 4 says `written: true`. A
// write is reported only after this run has put the result at the path, or a file that an outsider has
// touched. All designs.
assert AReportedWriteHappened {
  all r: Run, q: Request | installs[r, q] releases q not in r.reported
}

// No charter row asks for progress. If every file is what its request says, no Kerf is at work and no
// one interferes from then on, then a run that keeps taking steps reports every write. All designs.
assert AnUndisturbedRunFinishes {
  always all r: Run | {
    not started[r] and all q: r.batch | fits[q]
    all other: Run - r | not started[other] or other.phase = Stopped
    always (Now.op = Nothing or (Now.who = r and Now.op not in SwapStaged + Kill))
    always (r.phase = Stopped or eventually Now.who = r)
  } implies eventually r.batch in r.reported
}

// The last one says nothing of a run that cannot take a step. So: a run that has not stopped can take
// its next step, or has a reason to refuse. (Or there is no unused file left: a bound of the search.)
assert ARunIsNeverStuck {
  always all r: Run | r.phase != Stopped implies {
    (some q: Request | canRead[r, q] or canOpen[r, q])
      or canLock[r] or canHash[r] or canFlush[r] or canLook[r] or canReplace[r] or canSettle[r]
      or some w: Why | mayRefuse[r, w]
  }
}

// A lock is held only between the lock and the report: not by a run that stopped, was killed or has
// gone on to its next file. No charter row asks for it. All designs.
assert ALockEndsWithItsFile {
  always all r: Run | some Disk.lock.r implies r.phase in Locked + Verified + Flushed + Looked + Renamed
}

// These scopes are small because the referee repeats them hundreds of times: two Kerfs that both rename
// (13 states), or one that writes one file and crashes (9). A trace of n states covers the shorter ones,
// because nothing may happen in a step. `calibrate.py --deep` runs the same checks with three Kerfs.
check LockTakersNeverLoseAWrite for 3 but 2 Run, 2 Request, 1 Path, 4 File, 13..13 steps expect 0
check OnlyTheLastGapIsOpen for 3 but 2 Run, 2 Request, 1 Path, 4 File, 13..13 steps expect 0
check KerfStraysOnlyAfterAnOutsideRename for 3 but 2 Run, 2 Request, 1 Path, 4 File, 13..13 steps expect 0
check AsWrittenTheGapStartsAtTheOpening for 3 but 2 Run, 2 Request, 1 Path, 4 File, 8..8 steps expect 0
check TheFileHeldIsTheFileThatWasRead for 3 but 2 Run, 2 Request, 1 Path, 4 File, 8..8 steps expect 0
check WhatAppearsIsWhatWasAsked for 3 but 2 Run, 2 Request, 2 Path, 4 File, 8..8 steps expect 0
check ACrashLeavesAWholeFile for 3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps expect 0
check ACrashLeavesTheOldFileOrTheNewOne for 3 but 2 Run, 2 Request, 1 Path, 4 File, 10..10 steps expect 0
check AReportedWriteSurvivesACrash for 3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps expect 0
check EveryFileIsReadBeforeTheFirstWrite for 3 but 2 Run, 2 Request, 2 Path, 4 File, 8..8 steps expect 0
check AReportedWriteHappened for 3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps expect 0
check AnUndisturbedRunFinishes for 3 but 2 Run, 2 Request, 1 Path, 4 File, 12..12 steps expect 0
check ARunIsNeverStuck for 3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps expect 0
check ALockEndsWithItsFile for 3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps expect 0

// ============================================================================
// 7. Runs
// ============================================================================

pred onlyKerf { always not (outside or Now.op = Crash) }
pred refusedFor[r: Run, w: Why] { does[r, Refuse] and mayRefuse[r, w] }
pred changesSomething[q: Request] { carriesItsHash[q] and q.result[q.madeFor] != q.madeFor }

run Nominal_ABatchOfTwoFilesIsWritten {
  onlyKerf
  some r: Run | #r.batch = 2 and (all q: r.batch | changesSomething[q])
    and eventually (r.batch in r.reported and all q: r.batch | seenAt[q.path] = q.result[q.madeFor])
} for 3 but 5 File, 1..14 steps expect 1

// --- The attack is made, reaches the comparison named, and is refused there.

// An agent's edits were made for contents that the path has shown and no longer shows.
run Attack_StaleEdits {
  some r: Run, q: r.batch | changesSomething[q] and seenAt[q.path] = q.madeFor
    and eventually (outside and after eventually (refusedFor[r, StaleAtStart] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..14 steps expect 1

// The same batch is sent again after it was applied (charter F-4).
run Attack_AppliedBatchIsSentAgain {
  onlyKerf
  some disj r1, r2: Run | r1.batch = r2.batch and (all q: r1.batch | changesSomething[q])
    and eventually (r1.batch in r1.reported and refusedFor[r2, StaleAtStart])
} for 3 but 5 File, 1..14 steps expect 1

run Attack_RemovedBeforeTheOpening {
  some r: Run | eventually (r.phase = Checked and Now.op = Remove and after eventually refusedFor[r, Gone])
} for 3 but 5 File, 1..14 steps expect 1

run Attack_OverwrittenBeforeTheLock {
  some r: Run | eventually (r.phase = Opened and Now.op = Overwrite and r.fd.bytes' != r.fd.bytes
    and after eventually refusedFor[r, Drifted])
} for 3 but 5 File, 1..14 steps expect 1

// Another file with equal bytes: only the identity of the file tells them apart.
run Attack_SavedByRenameBeforeTheOpening {
  some r: Run | eventually (r.phase = Checked and Now.op = SaveByRename
    and after eventually (refusedFor[r, Drifted] and r.fd.bytes = r.base[r.target]))
} for 3 but 5 File, 1..14 steps expect 1

run Attack_SecondKerfWhileTheFirstHoldsTheLock {
  onlyKerf
  some disj r1, r2: Run | eventually (r1.phase = Verified and refusedFor[r2, LockHeld]
    and after eventually r1.batch in r1.reported)
} for 3 but 5 File, 1..14 steps expect 1

// The move of X20 against the design with a second look: the second Kerf has the file open before
// the first one's rename, gets the lock on the replaced file, and finds the bytes it expects there.
run Attack_SecondKerfWaitsOnTheReplacedFile {
  some SecondLook and onlyKerf
  some disj r1, r2: Run | eventually (does[r1, Replace] and r2.phase = Opened and r2.fd = r1.fd
    and after eventually (does[r2, Lock] and after eventually refusedFor[r2, PathMoved]))
} for 3 but 5 File, 1..14 steps expect 1

run Attack_SavedByRenameAfterTheOpening {
  some SecondLook
  some r: Run | eventually (r.phase = Opened and Now.op = SaveByRename and nameChanges[r.target.path]
    and after eventually refusedFor[r, PathMoved])
} for 3 but 5 File, 1..14 steps expect 1

// Three Kerfs have the same file open at once; one writes, two are refused.
run Attack_ThreeKerfsAtOnce {
  some SecondLook and onlyKerf and #Run = 3
  eventually (Run.phase = Opened and one Run.fd)
  eventually (one r: Run | some r.reported and (Run - r).phase = Stopped and no (Run - r).reported)
} for 3 but 5 File, 1..18 steps expect 1

// A crash between the rename and the flush of the directory brings the old file back, whole.
run Attack_CrashBeforeTheNameIsFlushed {
  some r: Run | eventually (r.phase = Renamed and Now.op = Crash
    and changesSomething[r.target] and seenAt[r.target.path] = r.target.result[r.target.madeFor]
    and after seenAt[r.target.path] = r.target.madeFor)
} for 3 but 5 File, 1..14 steps expect 1

// A Kerf is killed while it holds the lock; the next one is not stopped by it.
run Attack_KilledKerfLeavesNoLock {
  always not (outside or Now.op = Crash)
  some disj r1, r2: Run | eventually (r1.phase = Looked and does[r1, Kill] and r2.phase = Opened and r2.fd = r1.fd
    and after eventually r2.batch in r2.reported)
} for 3 but 5 File, 1..14 steps expect 1

// A removal is not flushed either: after a crash the path may name nothing.
run Attack_CrashAfterARemoval {
  some p: Path | some fileAt[p] and Now.op = Remove and after (no fileAt[p] and Now.op = Crash and after no fileAt[p])
} for 3 but 5 File, 1..14 steps expect 1

run Attack_CrashWhileAFileIsStaged {
  some r: Run | eventually (r.phase = Verified and Now.op = Crash and changesSomething[r.target]
    and after seenAt[r.target.path] = r.target.madeFor)
} for 3 but 5 File, 1..14 steps expect 1

// --- What the design does not prevent.

// X20. Two Kerfs and nobody else. Both report their write; the first one's result is gone, and the
// second never saw it. The design as written says that only a program ignoring the lock can do this.
run Limit_AsWritten_SecondKerfDiscardsTheFirstResult {
  no SecondLook and onlyKerf
  some disj r1, r2: Run, q1: r1.batch, q2: r2.batch {
    q1.path = q2.path and q1.madeFor = q2.madeFor and changesSomething[q1] and changesSomething[q2]
    q1.result[q1.madeFor] != q2.result[q2.madeFor]
    eventually (replaces[r2, q2] and q1 in r1.reported and seenAt[q1.path] = q1.result[q1.madeFor]
      and after eventually q2 in r2.reported)
  }
} for 3 but 5 File, 1..14 steps expect 1

// X20, A14: a program that saves by rename, such as Haft's `patch`, while Kerf has not even locked.
run Limit_AsWritten_SavedByRenameAfterTheOpening {
  no SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Opened and r.target = q
    and Now.op = SaveByRename and nameChanges[q.path]
    and after eventually (replaces[r, q] and seenAt[q.path] != q.madeFor and after eventually q in r.reported))
} for 3 but 5 File, 1..14 steps expect 1

// A file that was removed after the opening is there again.
run Limit_AsWritten_RemovedFileComesBack {
  no SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Opened and r.target = q
    and Now.op = Remove and no q.path.(Disk.names') and after eventually (replaces[r, q] and no fileAt[q.path]))
} for 3 but 5 File, 1..14 steps expect 1

// The gaps that stay with a second look: D2(b) accepts them, D2(c) would not.
run Limit_SavedByRenameAfterTheSecondLook {
  some SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Looked and r.target = q
    and Now.op = SaveByRename and after (replaces[r, q] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..14 steps expect 1

// The bytes of the locked file change after the hash and before the second look: the look compares the
// identity only, so it does not see this. D2(b) as worded does not accept this one.
run Limit_OverwrittenAfterTheHash {
  some SecondLook
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Verified and r.target = q
    and Now.op = Overwrite and after eventually (replaces[r, q] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..14 steps expect 1

// The gap of one Kerf opens another's. An outside rename after the first one's second look gives the
// path a file that is not locked; a second Kerf starts, locks that file and looks; then both rename.
// From the second Kerf's start to its rename no outside writer does anything.
run Limit_OutsideRenameMakesTwoKerfsCollide {
  some SecondLook
  some disj r1, r2: Run, q2: r2.batch | eventually (r1.phase = Looked and Now.op = SaveByRename
    and after (does[r2, Read] and ((not (outside or Now.op = Crash)) until replacesUnread[r2, q2])))
} for 3 but 5 File, 1..14 steps expect 1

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
} for 3 but 5 File, 1..16 steps expect 1

// The repair that flushes the directory before Kerf reads does not help: an editor saves by rename right
// after that flush. The first state here is what such a flush leaves. Kerf reads the new file, replaces
// it, and a crash gives back the one from before both.
run Limit_FlushBeforeReadingIsTooEarly {
  some r: Run, q: r.batch, old: Contents - q.madeFor {
    old = seenAt[q.path] and changesSomething[q] and q.result[q.madeFor] != old
    Now.op = SaveByRename and after (seenAt[q.path] = q.madeFor and always not outside
      and eventually (r.phase = Renamed and Now.op = Crash and after seenAt[q.path] = old))
  }
} for 3 but 5 File, 1..14 steps expect 1

// With the flush under the lock, the last gap stays: an outside rename after the second look, then the
// rename, then a crash. The path shows neither what Kerf replaced nor what it wrote.
run Limit_FlushLockedLeavesTheLastGap {
  some FlushLocked
  some r: Run, q: r.batch, lost: Contents | changesSomething[q]
    and eventually (r.phase = Looked and r.target = q and Now.op = SaveByRename
      and after (replaces[r, q] and lost = seenAt[q.path] and lost != q.madeFor and lost != q.result[q.madeFor]
        and after (Now.op = Crash and after seenAt[q.path] = q.madeFor)))
} for 3 but 5 File, 1..14 steps expect 1

// The hash is right and the file never had these contents: others write between the two halves.
run Limit_TheHashOfAFileThatNeverWas {
  some r: Run, q: r.batch | changesSomething[q]
    and eventually (does[r, Open] and r.target' = q
      and after (always (r.phase in Opened + Locked implies r.fd.bytes != q.madeFor)
        and eventually does[r, Hash]))
} for 4 but 2 Run, 2 Request, 1 Path, 5 File, 1..14 steps expect 1

// The two files of a batch were each right when they were read, and never both at one moment.
run Limit_TheBatchWasNeverGoodAtOnce {
  some r: Run | #r.batch = 2 and (all q: r.batch | changesSomething[q])
    and always (r.phase = Idle implies some q: r.batch | not fits[q]) and eventually r.phase = Checked
} for 3 but 5 File, 1..14 steps expect 1

// X1, decision D3: the person merged against contents that the disk no longer held.
run Limit_MergeHasNoHash {
  onlyKerf
  some r: Run, q: r.batch | no q.hash and seenAt[q.path] != q.madeFor
    and eventually (replaces[r, q] and seenAt[q.path] != q.madeFor and after eventually q in r.reported)
} for 3 but 5 File, 1..14 steps expect 1

// The caller computed its edits from old contents and then asked for a new hash only.
run Limit_CallerRefreshedOnlyTheHash {
  onlyKerf
  some r: Run, q: r.batch | some q.hash and q.hash != q.madeFor
    and eventually (replaces[r, q] and after eventually q in r.reported)
} for 3 but 5 File, 1..14 steps expect 1

// A program of the same user writes into the staged file. Kerf does not read it again.
run Limit_StagedFileIsOverwritten {
  some r: Run, q: r.batch | changesSomething[q] and eventually (r.phase = Opened and r.target = q
    and Now.op = Overwrite and r.temp.bytes' != r.temp.bytes
    and after eventually (q in r.reported and seenAt[q.path] != q.result[q.madeFor]))
} for 3 but 5 File, 1..14 steps expect 1

// The temporary name is given to another file before the rename. Kerf installs that file and reports
// its own write.
run Limit_StagedNameIsGivenToAnotherFile {
  some r: Run, q: r.batch | changesSomething[q] and eventually (does[r, SwapStaged] and r.target = q
    and after eventually (q in r.reported and seenAt[q.path] != q.result[q.madeFor]))
} for 3 but 5 File, 1..14 steps expect 1

// One outside rename, and then three Kerfs in turn replace what they never read: A after its second
// look, B on the file that came in between, C on what A wrote.
run Limit_OneRenameSetsOffAChain {
  some SecondLook and no FlushLocked
  some disj a, b, c: Run, qa: a.batch, qb: b.batch, qc: c.batch {
    does[a, Read] and after (does[a, Open] and after (does[a, Lock] and after (does[a, Hash] and after (
    does[a, Look] and after (Now.op = SaveByRename and after (
    does[b, Read] and after (does[b, Open] and after (does[b, Lock] and after (does[b, Hash] and after (
    does[b, Look] and after (replacesUnread[a, qa] and after (does[a, Settle] and after (
    does[c, Read] and after (does[c, Open] and after (does[c, Lock] and after (does[c, Hash] and after (
    does[c, Look] and after (replacesUnread[b, qb] and after (does[b, Settle] and after (
    replacesUnread[c, qc] and after does[c, Settle]))))))))))))))))))))
  }
} for exactly 3 Run, exactly 3 Request, 3 Contents, 3 Piece, 1 Path, 5 File, 23..23 steps expect 1

// X19: the batch stops after its first file; sent again, it is refused whole.
run Limit_BatchStopsPartWayAndIsThenRefused {
  some disj r1, r2: Run | r1.batch = r2.batch and #r1.batch = 2 and (all q: r1.batch | changesSomething[q])
    and eventually (does[r1, Refuse] and one r1.reported
      and after eventually (refusedFor[r2, StaleAtStart] and seenAt[r1.reported.path] = r1.reported.result[r1.reported.madeFor]
        and seenAt[(r1.batch - r1.reported).path] = (r1.batch - r1.reported).madeFor))
} for 3 but 5 File, 1..18 steps expect 1
