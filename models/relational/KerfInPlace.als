/*
 * `kerf splice --in-place`: what is true of a file that Kerf replaces while others write to it.
 *
 * FROZEN ON 3 JANUARY 2027, AND NOT EVIDENCE. By the owner's decision the protocol goes to a small
 * executable world: see docs/checks/in-place-protocol-facts.md. This text is a repair that was stopped.
 * Most of its commands have never been run as they stand, so an `expect` and a sentence such as "gives
 * this" say what is intended. THE SCOPE, before the checks, lists what did run. What the text below says about
 * "no counterexample" is true of no check in this file.
 *
 * Normative text: docs/rfcs/2026-12-31-cli-collet-interop-and-splice-port.md (RFC 4) sections 4.1
 *                 and 4.2; docs/rfcs/2026-12-31-model-and-completeness-basis.md (RFC 1), H1, H2.
 * Objectives:     docs/world-charter.md, accepted as proposed on 1 January 2027. Each assert names
 *                 the row it serves, or says that no row asks for it. D2 and D3 are contested, so
 *                 they stay open and every link is `provisional`: the proposed D2(b) and D3(a) are
 *                 in force until the owner answers. D3(b) can be switched on (`MergeWithoutHash`).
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
 *   `MergeWithoutHash` exists: decision D3(b), a merge that names no hash works from whatever Kerf reads.
 *     Without it, D3(a): such a request is refused (`NoHash`). No RFC says where a merge gets its hash.
 *
 * WHO COMPUTES EACH INPUT OF THE SAFETY STATEMENTS
 *   the caller, and Kerf believes it: `path`, the edits behind `result`, which requests form a batch.
 *   the caller, and Kerf compares it: `hash`, with the hash of the bytes that Kerf reads. It may be
 *     missing, stale or of something else. So no assert has a condition on it: a request without one
 *     names nothing that may be replaced (`mayReplace`).
 *   the caller, and nobody can check it: `madeFor`. Only runs read it. That the hash is the one the
 *     edits were made for is an assumption about the caller: `Limit_CallerRefreshedOnlyTheHash`.
 *   Kerf: `base`, `recorded`, `fd`, `half`, `temp`, `phase`, `reported`.
 *   the system: `names`, `lock`, and what a crash leaves (`mayName`, `mayBeGone`, `unflushed`).
 *   the history of this file, for the asserts only: `Outside.left`, `Outside.loose`. They say which bytes
 *     an outsider left where, so they excuse those bytes and nothing else. A staged file starts
 *     without either.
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
 *   callers        a request may carry a stale hash, a hash of something else, or none (a merge); a batch
 *                  may be empty, or name one path twice. Each has its refusal
 *
 * WHAT EACH RESTRICTION IS
 *   The design: section 2.
 *   Signed in the charter: A-1, a rename is atomic and survives a crash once its directory is flushed,
 *     native Linux file systems only (`replace`, `crash`, `flushName`); A-2, equal hashes mean equal
 *     bytes (`Contents`); S-5, a file is its bytes.
 *   Search bounds: the numbers on the commands.
 *   RESTS ON, NOT IN THE CHARTER:
 *     E-1  Before the first step everything is flushed, and no lock is held (`Start`).
 *     E-2  A flush that returns has worked, and no step meets a full disk or another I/O error.
 *          LIMIT: after a flush that failed, neither "written" nor "not written" is true (#28).
 *     E-3  The directory stays the same one while Kerf runs, and no name in it is a symbolic link.
 *          LIMIT, seen on a file system: if the directory is moved out of the root after the second
 *          look and made again, the look still passes, the rename changes the file outside the root,
 *          and the path inside does not show the result (#26).
 *     E-4  A write into a file, and a file saved by rename, change a whole half at once.
 *     E-5  A lock belongs to one holder and goes away with the program that holds it (flock).
 *          LIMIT, seen on a file system: `flock` and a lock taken with `fcntl` do not see each other. An
 *          outsider "who takes the lock" takes this kind (#24).
 *     E-6  Steps happen one after the other (`Steps`). A step that the RFC describes as one, such as
 *          opening the file, or the system call that compares an identity, is one step here.
 *
 * WHAT THE STATEMENTS READ THE STATE THROUGH. Sections 2 and 5 share these, so a fault in them would move
 * both; what they leave out is unseen everywhere in this file.
 *   `fileAt` which file a path names, as a program sees it. Not what a crash may leave (`mayName`), not the
 *            directory it is in, not whether the name is a link.
 *   `seenAt` the bytes of that file. Not its owner, mode, times or attributes, and not that a reader needs
 *            time to read them.
 *   `phase`, `target`, `fd`, `temp`, `reported`: what Kerf believes. The statements about the disk compare
 *            them with `names`, `bytes` and `lock`.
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
 *   - `no_change`: here Kerf also replaces a file by an identical one. The RFC skips that write, and with
 *     it the lock and the second reading, so its report speaks of the moment of the first one (#29).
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

// History, read only by the asserts: what outside writers did to the bytes of files. It says WHAT they
// left, not only that they were there: a mark "an outsider has touched this file" would excuse every
// later fault of Kerf on that file as well.
one sig Outside {
  var left: File -> lone Contents,      // the bytes an outsider last wrote there, or gave a staged name
  var loose: set File                   // an outsider's write that nobody has flushed since
}

sig Request {
  path: one Path,
  madeFor: one Contents,                // what the caller had read when it computed the edits. Kerf
                                        // never sees this, so no assert reads it
  hash: lone Contents,                  // what the request says: the caller's word, or nothing
  result: Contents -> one Contents
}

enum Phase { Idle, Checked, Opened, Locked, Verified, Flushed, Looked, Renamed, Stopped }

sig Run {
  batch: set Request,                   // what the caller sends: also nothing, or one path twice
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
lone sig MergeWithoutHash {}            // decision D3(b); without it D3(a)
fact FlushOnlyWithALook { some FlushLocked implies some SecondLook }

// What the step from this state to the next one is.
enum Op { Read, Open, Lock, Hash, Flush, Look, Replace, Settle, End, Refuse, Spin,
          Overwrite, SaveByRename, Remove, SwapStaged, Kill, Crash, Nothing }
enum Why { AskedTwice, NoHash, StaleAtStart, Gone, LockHeld, Drifted, PathMoved }
one sig Now {
  var op: one Op,
  var who: lone Run,                    // whose step it is
  var why: lone Why,                    // why it refuses
  var hit: lone File                    // the file an outsider writes into
}

fun fileAt[p: Path]: set File { p.(Disk.names) }
fun seenAt[p: Path]: set Contents { fileAt[p].bytes }

// ============================================================================
// 2. Kerf, step by step (RFC 4 section 4.2)
//
//    `turn` is the whole program: the phase says what Kerf does next, and every comparison has an
//    answer for both outcomes. So a comparison that wrongly fails leads to a refusal, and a step that
//    does not work leaves the run where it is (`spin`; no design does that, the planted faults do). Both
//    are traces, which a check can see. If a step had a guard instead, a broken one would only make
//    traces disappear, and no check fails for want of a trace.
// ============================================================================

pred turn[r: Run] {
  r.phase = Idle implies start[r]
  r.phase = Checked implies some q: r.batch - r.reported {
    present[q] implies open_[r, q] else refuse[r, Gone]
  }
  r.phase = Opened implies (unlocked[r] implies lock_[r] else refuse[r, LockHeld])
  r.phase = Locked implies ((sameFile[r] and hashFits[r]) implies hash_[r] else refuse[r, Drifted])
  r.phase = Verified implies (some FlushLocked implies flush[r] else lookOrReplace[r])
  r.phase = Flushed implies lookOrReplace[r]
  r.phase = Looked implies replace[r]
  r.phase = Renamed implies settle[r]
  r.phase != Stopped
}
pred start[r: Run] {
  no r.batch implies end[r]
  asksTwice[r] implies refuse[r, AskedTwice]
  (some r.batch and not asksTwice[r]) implies some q: unread[r] {
    fits[q] implies read[r, q]
      else refuse[r, ((no q.hash and no MergeWithoutHash) implies NoHash else StaleAtStart)]
  }
}
pred lookOrReplace[r: Run] {
  some SecondLook implies (stillNamed[r] implies look[r] else refuse[r, PathMoved]) else replace[r]
}

// The comparisons.
pred asksTwice[r: Run] { some disj q1, q2: r.batch | q1.path = q2.path }   // E0506
pred fits[q: Request] {
  some fileAt[q.path]
  some q.hash implies q.hash = seenAt[q.path] else some MergeWithoutHash
}
pred present[q: Request] { some fileAt[q.path] }
pred unlocked[r: Run] { no Disk.lock[r.fd] }
pred sameFile[r: Run] { r.fd = r.recorded[r.target] }
pred hashFits[r: Run] { r.half = r.base[r.target].front and r.fd.bytes.back = r.base[r.target].back }
pred stillNamed[r: Run] { fileAt[r.target.path] = r.fd }

fun unread[r: Run]: set Request { r.batch - r.recorded.File }

// (3) Every file of the batch is read and compared before the first write, one after the other.
pred read[r: Run, q: Request] {
  Now.op = Read
  r.base' = r.base + q -> seenAt[q.path]
  r.recorded' = r.recorded + q -> fileAt[q.path]
  r.phase' = (unread[r] = q implies Checked else Idle)
  r.reported' = r.reported
  commitSame[r] and r.target' = r.target
  diskSame
}

// (4) Stage a flushed temporary file, then open the leaf again.
pred open_[r: Run, q: Request] {
  Now.op = Open
  some t: File {
    no t.bytes
    r.temp' = t
    bytes' = bytes + t -> q.result[r.base[q]]
  }
  r.target' = q
  r.fd' = fileAt[q.path]
  r.half' = r.half
  Disk.unflushed' = Disk.unflushed
  r.phase' = Opened
  readSame[r]
  r.reported' = r.reported
  namesSame
  lockSame
  historySame
}

// (4) Lock the open file without waiting, and read its first half.
pred lock_[r: Run] {
  Now.op = Lock
  Disk.lock' = Disk.lock + r.fd -> r
  r.half' = r.fd.bytes.front
  r.phase' = Locked
  r.target' = r.target and r.fd' = r.fd and r.temp' = r.temp
  readSame[r]
  r.reported' = r.reported
  namesSame
  bytesSame
}

// (4) Read the second half; the identity and the hash are what they were.
pred hash_[r: Run] {
  Now.op = Hash
  r.phase' = Verified
  onlyPhase[r]
  diskSame
}

// Not in any document: flush the locked file and the directory, so that a crash gives back this file.
pred flush[r: Run] {
  Now.op = Flush
  flushName[r.target.path]
  Disk.names' = Disk.names
  Disk.unflushed' = Disk.unflushed - r.fd
  r.phase' = Flushed
  onlyPhase[r]
  bytes' = bytes
  Outside.left' = Outside.left
  Outside.loose' = Outside.loose - r.fd
  lockSame
}

// Not in any document: the path still names the locked file.
pred look[r: Run] {
  Now.op = Look
  r.phase' = Looked
  onlyPhase[r]
  diskSame
}

// (4) renameat(temp, leaf). It renames a name: whatever the temporary name names is installed.
pred replace[r: Run] {
  Now.op = Replace
  Disk.names' = Disk.names ++ r.target.path -> r.temp
  Disk.mayName' = Disk.mayName + r.target.path -> r.temp
  Disk.mayBeGone' = Disk.mayBeGone
  r.phase' = Renamed
  onlyPhase[r]
  lockSame
  bytesSame
}

// (4) Flush the directory, report, close the locked file; then the next file of the batch.
pred settle[r: Run] {
  Now.op = Settle
  flushName[r.target.path]
  Disk.names' = Disk.names
  Disk.lock' = Disk.lock - File -> r
  r.reported' = r.reported + r.target
  r.phase' = (r.batch in r.reported' implies Stopped else Checked)
  readSame[r]
  commitSame[r] and r.target' = r.target
  bytesSame
}

// Nothing was asked.
pred end[r: Run] {
  Now.op = End
  r.phase' = Stopped
  onlyPhase[r]
  diskSame
}

pred refuse[r: Run, w: Why] {
  Now.op = Refuse
  Now.why = w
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

// Kerf takes its turn and nothing comes of it. No design does this.
pred spin[r: Run] {
  Now.op = Spin
  r.phase' = r.phase
  onlyPhase[r]
  diskSame
}

pred flushName[p: Path] {
  Disk.mayName' = Disk.mayName - p -> File + p -> fileAt[p]
  Disk.mayBeGone' = Disk.mayBeGone - p + (p - Disk.names.File)
}

// ============================================================================
// 3. Everybody else
// ============================================================================

pred overwrite {
  some f: File {
    some f.bytes
    some f.bytes'
    all g: File - f | g.bytes' = g.bytes
    Disk.unflushed' - f = Disk.unflushed - f   // it may or may not flush
    Now.hit = f
    Outside.left' = Outside.left ++ f -> f.bytes'
    Outside.loose' = Outside.loose - f + (f & Disk.unflushed')
  }
  namesSame
  lockSame
}

pred saveByRename {
  some p: Path, f: File {
    some f.bytes'
    some f.bytes implies f.bytes' = f.bytes
    all g: File - f | g.bytes' = g.bytes
    Disk.unflushed' = Disk.unflushed + { g: f | no g.bytes }
    Outside.left' = Outside.left + { g: f, c: f.bytes' | no g.bytes }
    Outside.loose' = Outside.loose + { g: f | no g.bytes }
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

// The temporary name is given to another file. At any time: outside the span from the staging to the
// rename it changes nothing that Kerf uses.
pred swapStaged[r: Run] {
  some f: File - r.temp {
    some f.bytes
    r.temp' = f
    Outside.left' = Outside.left ++ f -> f.bytes
  }
  Outside.loose' = Outside.loose
  r.phase' = r.phase and r.target' = r.target and r.fd' = r.fd and r.half' = r.half
  readSame[r]
  r.reported' = r.reported
  bytes' = bytes and Disk.unflushed' = Disk.unflushed
  namesSame
  lockSame
}

pred started[r: Run] { r.phase != Idle or some r.recorded }
// A run that is killed before it has started never starts.
pred kill[r: Run] {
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
  Outside.left' = Outside.left ++ Outside.loose <: bytes'
  no Outside.loose'
}

// ============================================================================
// 4. Traces
// ============================================================================

pred namesSame { Disk.names' = Disk.names and Disk.mayName' = Disk.mayName and Disk.mayBeGone' = Disk.mayBeGone }
pred lockSame { Disk.lock' = Disk.lock }
pred historySame { Outside.left' = Outside.left and Outside.loose' = Outside.loose }
pred bytesSame { bytes' = bytes and Disk.unflushed' = Disk.unflushed and historySame }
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
  no Outside.left
  no Outside.loose
}

fact Steps {
  always {
    (some Now.who and Now.op not in SwapStaged + Kill) implies turn[Now.who]
    Now.op = Overwrite implies overwrite
    Now.op = SaveByRename implies saveByRename
    Now.op = Remove implies remove
    Now.op = SwapStaged implies swapStaged[Now.who]
    Now.op = Kill implies kill[Now.who]
    Now.op = Crash implies crash
    Now.op = Nothing implies diskSame
    some Now.who iff Now.op not in Overwrite + SaveByRename + Remove + Crash + Nothing
    some Now.hit implies Now.op = Overwrite
    some Now.why implies Now.op = Refuse
    Now.op != Crash implies all r: Run - Now.who | r.phase' = r.phase and onlyPhase[r]
  }
}

// Only to save search. Neither line removes anything that a statement can tell apart: a pause in the
// middle of a trace changes no state; a temporary name that is taken before the staging is taken back by
// it, and after the rename Kerf does not use it; a run that has stopped has nothing to kill.
fact Search {
  always (Now.op = Nothing implies after Now.op = Nothing)
  always (Now.op = SwapStaged implies Now.who.phase in Opened + Locked + Verified + Flushed + Looked)
  always (Now.op = Kill implies Now.who.phase != Stopped)
}

// ============================================================================
// 5. What an observer sees
// ============================================================================

// What is seen is seen in the state, not in the name that the mechanism gives a step: a step under another
// name that does the same is the same.

pred does[r: Run, o: Op] { Now.who = r and Now.op = o }                       // for runs only
pred byKerf[r: Run] { Now.who = r and Now.op != SwapStaged }
pred enters[r: Run, x: Phase] { r.phase != x and r.phase' = x }
pred nameChanges[p: Path] { p.(Disk.names') != p.(Disk.names) }

// A Kerf makes the path of q name another file.
pred replaces[r: Run, q: Request] { byKerf[r] and q in r.batch and nameChanges[q.path] }

// The bytes that a request allows Kerf to replace: those its hash names. Only under decision D3(b), and
// only without a hash, those that Kerf read itself. A request without a hash names nothing, so under
// D3(a) no write for it is allowed: the statement has no case in which the caller switches it off.
fun mayReplace[r: Run, q: Request]: lone Contents {
  (some MergeWithoutHash and no q.hash) implies r.base[q] else q.hash
}

// The move that O1 forbids: Kerf replaces something other than that.
pred replacesUnread[r: Run, q: Request] { replaces[r, q] and seenAt[q.path] != mayReplace[r, q] }

// Kerf replaces a file other than the one it holds the lock on.
pred strays[r: Run, p: Path] { byKerf[r] and nameChanges[p] and p.(Disk.names) != Disk.lock.r }

// After this step of the run the path of q names the staged file, and that one holds the result of q, or
// exactly what an outsider left in it. Said without the name of the step, so that a step that claims to
// replace and does not is no replacement.
pred installs[r: Run, q: Request] {
  Now.who = r and q.path.(Disk.names') = r.temp
  some r.temp.bytes' and r.temp.bytes' in q.result[r.base[q]] + Outside.left[r.temp]
}

// The step in which this run reads the file of q for the first time.
pred reads[r: Run, q: Request] { no r.recorded[q] and some r.recorded'[q] }

pred outside { Now.op in Overwrite + SaveByRename + Remove }
pred lockedBytesChange[r: Run] { r.fd.bytes' != r.fd.bytes }

// The request carries the hash of what its edits were computed against. Kerf cannot see whether it
// does, so only runs use this, to show what follows if it does not: `Limit_MergeHasNoHash` and
// `Limit_CallerRefreshedOnlyTheHash`.
pred carriesItsHash[q: Request] { q.hash = q.madeFor }

// ============================================================================
// 6. Asserts
//
//    Most of these say that Kerf does not do something, so a Kerf that never writes passes them. So some
//    ask for something to happen, and each check with a condition has runs `Case_<assert>_<design>` in
//    its own scope: an outsider has moved, the condition holds, and the thing the assert speaks of is
//    there. A condition that an assert and its cases share is a predicate of this section.
//    The asserts use no predicate of sections 2 to 4, only the state.
//    Each assert speaks of every moment up to and including the first one at which its condition fails.
// ============================================================================

// O1, for decision D2(a): the writers that take Kerf's lock. Premise: an outside writer writes
// into a file, or makes a path name another one, only while nobody holds the lock on that file or on
// the file that the path names. Design with a second look.
pred breaksTheLock {
  outside and ((some f: Disk.lock.Run | f.bytes' != f.bytes)
    or some p: Path | nameChanges[p] and some Disk.lock[p.(Disk.names)])
}
assert LockTakersNeverLoseAWrite {
  some SecondLook implies (breaksTheLock releases no r: Run, q: Request | replacesUnread[r, q])
}

// O1, and LESS than decision D2(b) asks. From the moment Kerf has the lock and starts to read, it does
// not replace bytes that its request does not name, until one of these happens:
//   - an outside writer changes the bytes of the locked file, also while Kerf reads it, and also before
//     the second look, which D2(b) does not allow for (`Limit_OverwrittenAfterTheHash`);
//   - an outside writer changes the name after this Kerf's second look;
//   - another Kerf strays: see the next assert.
// It starts again with every lock that is taken. Design with a second look.
pred takesALock[r: Run] { no Disk.lock.r and some Disk.lock'.r }
pred lastGap[r: Run, q: Request] {
  (outside and (lockedBytesChange[r] or (r.phase = Looked and nameChanges[q.path])))
    or some other: Run - r | strays[other, q.path]
}
assert OnlyTheLastGapIsOpen {
  some SecondLook implies always all r: Run, q: Request | takesALock[r] implies
    after (lastGap[r, q] releases not replacesUnread[r, q])
}

// O1. No Kerf strays from the file it has locked until an outside writer changes the name of a path for
// which some Kerf is between its second look and its rename. So two Kerfs alone never collide, and
// neither do Kerfs and programs that write into files. This speaks of the FIRST time only: one such
// change can set off a chain of Kerfs that stray one after the other. Design with a second look.
pred renamedAfterALook[p: Path] {
  outside and nameChanges[p] and some r: Run | r.phase = Looked and r.target.path = p
}
assert KerfStraysOnlyAfterAnOutsideRename {
  some SecondLook implies all p: Path | renamedAfterALook[p] releases no r: Run | strays[r, p]
}

// O1, the design as written. The gap for the name starts when Kerf opens the file, not in the
// "microsecond" before the rename (RFC 4 section 4.2(4)), and every writer can use it, Kerf included.
// The gap for the bytes starts with the lock.
pred gapAsWritten[r: Run, q: Request] {
  nameChanges[q.path] or (outside and r.phase in Locked + Verified and lockedBytesChange[r])
}
assert AsWrittenTheGapStartsAtTheOpening {
  no SecondLook implies always all r: Run, q: Request | enters[r, Opened] implies
    after (gapAsWritten[r, q] releases not replacesUnread[r, q])
}

// RFC 4 section 4.2(4): Kerf renames only while it holds open the very file that it read at the start,
// not another one with equal bytes. No charter row asks for it: O1 is about the bytes. All designs.
assert TheFileHeldIsTheFileThatWasRead {
  always all r: Run, q: Request, f: File | (reads[r, q] and f = fileAt[q.path])
    implies after always (replaces[r, q] implies r.fd = f)
}

// O1 and O2: what appears at a path is the result of the request for that path, computed from the
// contents that the request names; or exactly what an outsider left in the staged file or under its
// name, see `Limit_StagedFileIsOverwritten` and `Limit_StagedNameIsGivenToAnotherFile`. Kerf adds
// nothing of its own to either. All designs.
assert WhatAppearsIsWhatWasAsked {
  always all r: Run, q: Request | replaces[r, q] implies {
    some q.path.(Disk.names').bytes'
    q.path.(Disk.names').bytes' in q.result[mayReplace[r, q]] + Outside.left[q.path.(Disk.names')]
  }
}

// O1, crash: a crash never makes a path show contents that it had not shown before, so it shows a
// whole file. Two exceptions, both an outsider's: bytes that he left in that very file, and a write of
// his that nobody had flushed. And a path that always named a file still names one. Weaker than the
// charter's "the old file or the new one": the file can be older than both, see
// `Limit_ACrashBringsBackAnOlderFile`, and the next assert. All designs.
pred crashShows[p: Path, c: Contents] {
  Now.op = Crash and some f: p.(Disk.names') - Outside.loose | c = f.bytes' and c != Outside.left[f]
}
assert ACrashLeavesAWholeFile {
  all p: Path {
    all c: Contents | (c = seenAt[p]) releases (crashShows[p, c] implies c = seenAt[p])
    (no fileAt[p]) releases ((Now.op = Crash and some fileAt[p]) implies some p.(Disk.names'))
  }
}

// O1, crash, in the charter's own words: the old file or the new one, whole. Only the design that
// flushes the locked file and the directory before the second look gives this, and only if the staged
// file holds no write of an outsider that is not flushed, and until an outside writer acts again or
// another Kerf strays.
pred flushesWithACleanStage[r: Run, q: Request] { enters[r, Flushed] and r.target = q and no r.temp & Outside.loose }
assert ACrashLeavesTheOldFileOrTheNewOne {
  some FlushLocked implies always all r: Run, q: Request | flushesWithACleanStage[r, q] implies
    after ((outside or Now.op = SwapStaged or some other: Run - r | strays[other, q.path])
           releases ((Now.op = Crash and r.phase in Looked + Renamed) implies
             (some q.path.(Disk.names') and q.path.(Disk.names').bytes' in r.fd.bytes + r.temp.bytes)))
}

// O1, crash, for a write that Kerf has reported: the path keeps the bytes that were installed until
// somebody other than this Kerf makes it name another file or writes into the file, even the same bytes:
// a write that was not flushed can be torn by the crash. Narrower than the charter's words, which allow
// the old file here too; RFC 4 flushes the directory before it reports. All designs.
pred installsFlushed[r: Run, q: Request, c: Contents] {
  replaces[r, q] and c = r.temp.bytes and no r.temp & Outside.loose
}
pred someoneElseTakesOver[r: Run, q: Request] {
  Now.op != Crash and Now.who != r and (nameChanges[q.path] or (Now.op = Overwrite and Now.hit = fileAt[q.path]))
}
assert AReportedWriteSurvivesACrash {
  always all r: Run, q: Request, c: Contents | installsFlushed[r, q, c] implies
    after (someoneElseTakesOver[r, q] releases (q in r.reported implies seenAt[q.path] = c))
}

// O1, for a batch (RFC 4 section 4.2(3)): no file of a batch is replaced before every file of it was
// read and was what its request says; under D3(b) a request may say nothing. They were not all so at
// one moment: see `Limit_TheBatchWasNeverGoodAtOnce`. All designs.
pred readsWhatItNames[r: Run, q: Request] {
  reads[r, q] and ((some q.hash and q.hash = seenAt[q.path]) or (no q.hash and some MergeWithoutHash))
}
pred writes[r: Run] { byKerf[r] and some p: Path | nameChanges[p] }
assert EveryFileIsReadBeforeTheFirstWrite {
  all r: Run, q: r.batch | readsWhatItNames[r, q] releases not writes[r]
}

// RFC 4, `E0506`: a batch that names one path twice writes nothing. All designs.
pred namesOnePathTwice[r: Run] { some q: r.batch | q.path in (r.batch - q).path }
assert ABatchThatNamesOnePathTwiceWritesNothing {
  all r: Run | namesOnePathTwice[r] implies always not writes[r]
}

// --- What a Kerf that does nothing, or lies, would fail.

// No charter row asks for this one (section 4 leaves faithfulness out); RFC 4 says `written: true`. A
// write is reported only after this run has put the result at the path, or exactly what an outsider
// left in the staged file. All designs.
assert AReportedWriteHappened {
  all r: Run, q: Request | installs[r, q] releases q not in r.reported
}

// No charter row asks for progress. If every file is what its request says, no Kerf is at work and no
// one interferes from then on, then a run that is given the processor again and again reports every write
// and holds no lock. The condition is about the scheduler, the caller and the others, never about a
// step of Kerf happening: a Kerf that takes its turns and gets nowhere meets it. All designs.
pred getsTurns[r: Run] { always (r.phase = Stopped or eventually (byKerf[r] and Now.op != Kill)) }
pred undisturbed[r: Run] {
  r.phase = Idle and no r.recorded and not namesOnePathTwice[r]
  all q: r.batch | some q.hash and q.hash = seenAt[q.path]
  all other: Run - r | other.phase = Stopped or (other.phase = Idle and no other.recorded)
  always (Now.op = Nothing or (byKerf[r] and Now.op != Kill))
  getsTurns[r]
}
pred finished[r: Run] { r.batch in r.reported and no Disk.lock.r }
assert AnUndisturbedRunFinishes {
  always all r: Run | undisturbed[r] implies eventually finished[r]
}

// No charter row asks for this. Whatever the others do and whatever it was asked, a Kerf that is given
// the processor again and again comes to an end and holds no lock. All designs.
assert EveryRunEnds {
  always all r: Run | getsTurns[r] implies eventually (r.phase = Stopped and no Disk.lock.r)
}

// No run holds a lock for a file that it has reported, or after it stopped or was killed. No charter row
// asks for it. All designs.
assert ALockEndsWithItsFile {
  always all r: Run | some Disk.lock.r implies (r.phase != Stopped and some r.target - r.reported)
}

// THE SCOPE, AND WHAT WAS RUN
//
// Two files need 13 states as written, 15 with the second look and 17 with the flush: the runs `Bound_*`
// (one Kerf; one state fewer has no instance). Each check has one state more.
// Also run on this text, as expected: the cases of the first five asserts, and those of
// `WhatAppearsIsWhatWasAsked` without the merge.
// NO CHECK HAS FINISHED IN ITS SCOPE. One finished in a smaller one: `AReportedWriteHappened` with the second
// look at 14 states, too few for two files: no counterexample, 183 s. In the scope for all designs
// together, at 18 states and before the fact `Search`, the same check had no answer when it was stopped.
// Thirteen planted faults were run, each against one or two asserts in every design they are about; each
// was seen (`caught_by` in mutants.json). Since the unchanged checks have no result, that shows that the checks
// can fail, not that they pass. Nothing else here has a result: not the other cases, the runs `Attack_*`
// and `Limit_*`, the other faults, or the referee.

LockTakersNeverLoseAWrite_SecondLook: check LockTakersNeverLoseAWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
LockTakersNeverLoseAWrite_FlushLocked: check LockTakersNeverLoseAWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
LockTakersNeverLoseAWrite_MergeWithoutHash: check LockTakersNeverLoseAWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 0
OnlyTheLastGapIsOpen_SecondLook: check OnlyTheLastGapIsOpen for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
OnlyTheLastGapIsOpen_FlushLocked: check OnlyTheLastGapIsOpen for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
OnlyTheLastGapIsOpen_MergeWithoutHash: check OnlyTheLastGapIsOpen for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 0
KerfStraysOnlyAfterAnOutsideRename_SecondLook: check KerfStraysOnlyAfterAnOutsideRename for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
KerfStraysOnlyAfterAnOutsideRename_FlushLocked: check KerfStraysOnlyAfterAnOutsideRename for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
AsWrittenTheGapStartsAtTheOpening_AsWritten: check AsWrittenTheGapStartsAtTheOpening for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AsWrittenTheGapStartsAtTheOpening_AsWrittenMerge: check AsWrittenTheGapStartsAtTheOpening for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 0
TheFileHeldIsTheFileThatWasRead_AsWritten: check TheFileHeldIsTheFileThatWasRead for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
TheFileHeldIsTheFileThatWasRead_SecondLook: check TheFileHeldIsTheFileThatWasRead for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
TheFileHeldIsTheFileThatWasRead_FlushLocked: check TheFileHeldIsTheFileThatWasRead for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
WhatAppearsIsWhatWasAsked_AsWritten: check WhatAppearsIsWhatWasAsked for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
WhatAppearsIsWhatWasAsked_SecondLook: check WhatAppearsIsWhatWasAsked for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
WhatAppearsIsWhatWasAsked_FlushLocked: check WhatAppearsIsWhatWasAsked for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
WhatAppearsIsWhatWasAsked_MergeWithoutHash: check WhatAppearsIsWhatWasAsked for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 0
ACrashLeavesAWholeFile_AsWritten: check ACrashLeavesAWholeFile for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
ACrashLeavesAWholeFile_SecondLook: check ACrashLeavesAWholeFile for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
ACrashLeavesAWholeFile_FlushLocked: check ACrashLeavesAWholeFile for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
ACrashLeavesTheOldFileOrTheNewOne_FlushLocked: check ACrashLeavesTheOldFileOrTheNewOne for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
AReportedWriteSurvivesACrash_AsWritten: check AReportedWriteSurvivesACrash for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AReportedWriteSurvivesACrash_SecondLook: check AReportedWriteSurvivesACrash for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AReportedWriteSurvivesACrash_FlushLocked: check AReportedWriteSurvivesACrash for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
EveryFileIsReadBeforeTheFirstWrite_AsWritten: check EveryFileIsReadBeforeTheFirstWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
EveryFileIsReadBeforeTheFirstWrite_SecondLook: check EveryFileIsReadBeforeTheFirstWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
EveryFileIsReadBeforeTheFirstWrite_FlushLocked: check EveryFileIsReadBeforeTheFirstWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
EveryFileIsReadBeforeTheFirstWrite_MergeWithoutHash: check EveryFileIsReadBeforeTheFirstWrite for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 0
ABatchThatNamesOnePathTwiceWritesNothing_AsWritten: check ABatchThatNamesOnePathTwiceWritesNothing for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
ABatchThatNamesOnePathTwiceWritesNothing_SecondLook: check ABatchThatNamesOnePathTwiceWritesNothing for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
ABatchThatNamesOnePathTwiceWritesNothing_FlushLocked: check ABatchThatNamesOnePathTwiceWritesNothing for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
AReportedWriteHappened_AsWritten: check AReportedWriteHappened for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AReportedWriteHappened_SecondLook: check AReportedWriteHappened for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AReportedWriteHappened_FlushLocked: check AReportedWriteHappened for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
AnUndisturbedRunFinishes_AsWritten: check AnUndisturbedRunFinishes for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AnUndisturbedRunFinishes_SecondLook: check AnUndisturbedRunFinishes for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
AnUndisturbedRunFinishes_FlushLocked: check AnUndisturbedRunFinishes for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
EveryRunEnds_AsWritten: check EveryRunEnds for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
EveryRunEnds_SecondLook: check EveryRunEnds for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
EveryRunEnds_FlushLocked: check EveryRunEnds for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0
ALockEndsWithItsFile_AsWritten: check ALockEndsWithItsFile for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
ALockEndsWithItsFile_SecondLook: check ALockEndsWithItsFile for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 0
ALockEndsWithItsFile_FlushLocked: check ALockEndsWithItsFile for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 0

// --- How many states two files need. One Kerf is enough to say it: `undisturbed` keeps the others still.
pred twoFilesAreWritten[r: Run] {
  #r.batch = 2 and all q: r.batch | changesSomething[q]
  undisturbed[r] and eventually (finished[r] and all q: r.batch | seenAt[q.path] = q.result[q.madeFor])
}
run Bound_AsWritten_12 { no SecondLook and no MergeWithoutHash and some r: Run | twoFilesAreWritten[r] } for 3 but 1 Run, 2 Request, 2 Path, 4 File, 1..12 steps expect 0
run Bound_AsWritten_13 { no SecondLook and no MergeWithoutHash and some r: Run | twoFilesAreWritten[r] } for 3 but 1 Run, 2 Request, 2 Path, 4 File, 1..13 steps expect 1
run Bound_SecondLook_14 { some SecondLook and no FlushLocked and no MergeWithoutHash and some r: Run | twoFilesAreWritten[r] } for 3 but 1 Run, 2 Request, 2 Path, 4 File, 1..14 steps expect 0
run Bound_SecondLook_15 { some SecondLook and no FlushLocked and no MergeWithoutHash and some r: Run | twoFilesAreWritten[r] } for 3 but 1 Run, 2 Request, 2 Path, 4 File, 1..15 steps expect 1
run Bound_FlushLocked_16 { some FlushLocked and no MergeWithoutHash and some r: Run | twoFilesAreWritten[r] } for 3 but 1 Run, 2 Request, 2 Path, 4 File, 1..16 steps expect 0
run Bound_FlushLocked_17 { some FlushLocked and no MergeWithoutHash and some r: Run | twoFilesAreWritten[r] } for 3 but 1 Run, 2 Request, 2 Path, 4 File, 1..17 steps expect 1

// ============================================================================
// 6b. The cases
// ============================================================================


// A request as the design wants it: with the right hash; or, where a merge needs none, without.
pred asksForAChange[q: Request] {
  (some MergeWithoutHash implies no q.hash else q.hash = q.madeFor) and q.result[q.madeFor] != q.madeFor
}

// An outsider writes between two Kerfs that both replace the same path.
pred caseLockTakersNeverLoseAWrite {
  some disj r1, r2: Run, q1: r1.batch, q2: r2.batch {
    q1 != q2 and q1.path = q2.path and asksForAChange[q1] and asksForAChange[q2]
    (not breaksTheLock) until (replaces[r1, q1] and after ((not breaksTheLock) until (outside
      and after ((not breaksTheLock) until replaces[r2, q2]))))
  }
}
run Case_LockTakersNeverLoseAWrite_SecondLook { caseLockTakersNeverLoseAWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_LockTakersNeverLoseAWrite_FlushLocked { caseLockTakersNeverLoseAWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1
run Case_LockTakersNeverLoseAWrite_MergeWithoutHash { caseLockTakersNeverLoseAWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 1

// An outsider acts while Kerf holds the lock, not in the gap, and Kerf replaces.
pred caseOnlyTheLastGapIsOpen {
  some r: Run, q: r.batch | asksForAChange[q] and eventually (takesALock[r] and r.target = q
    and after (((not lastGap[r, q]) until replaces[r, q]) and ((not replaces[r, q]) until outside)))
}
run Case_OnlyTheLastGapIsOpen_SecondLook { caseOnlyTheLastGapIsOpen } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_OnlyTheLastGapIsOpen_FlushLocked { caseOnlyTheLastGapIsOpen } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1
run Case_OnlyTheLastGapIsOpen_MergeWithoutHash { caseOnlyTheLastGapIsOpen } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 1

// Two Kerfs replace one path, and an outsider gives it another file while neither has looked.
pred caseKerfStraysOnlyAfterAnOutsideRename {
  some p: Path, disj r1, r2: Run {
    always not renamedAfterALook[p]
    eventually (outside and nameChanges[p])
    eventually (byKerf[r1] and nameChanges[p])
    eventually (byKerf[r2] and nameChanges[p])
  }
}
run Case_KerfStraysOnlyAfterAnOutsideRename_SecondLook { caseKerfStraysOnlyAfterAnOutsideRename } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_KerfStraysOnlyAfterAnOutsideRename_FlushLocked { caseKerfStraysOnlyAfterAnOutsideRename } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// An outsider acts after the opening, not in the gap, and Kerf replaces.
pred caseAsWrittenTheGapStartsAtTheOpening {
  no SecondLook
  some r: Run, q: r.batch | asksForAChange[q] and eventually (enters[r, Opened] and r.target' = q
    and after (((not gapAsWritten[r, q]) until replaces[r, q]) and ((not replaces[r, q]) until outside)))
}
run Case_AsWrittenTheGapStartsAtTheOpening_AsWritten { caseAsWrittenTheGapStartsAtTheOpening } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AsWrittenTheGapStartsAtTheOpening_AsWrittenMerge { caseAsWrittenTheGapStartsAtTheOpening } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 1

// The second file of a batch is replaced, after an outsider has acted.
pred caseTheFileHeldIsTheFileThatWasRead {
  some r: Run, q: r.batch, f: File | eventually (reads[r, q] and f = fileAt[q.path]
    and after eventually (outside and after eventually (replaces[r, q] and some r.reported)))
}
run Case_TheFileHeldIsTheFileThatWasRead_AsWritten { caseTheFileHeldIsTheFileThatWasRead } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_TheFileHeldIsTheFileThatWasRead_SecondLook { caseTheFileHeldIsTheFileThatWasRead } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_TheFileHeldIsTheFileThatWasRead_FlushLocked { caseTheFileHeldIsTheFileThatWasRead } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// One batch: its own result appears at one path, and what an outsider left at the other.
pred caseWhatAppearsIsWhatWasAsked {
  some r: Run, disj q1, q2: r.batch {
    asksForAChange[q1] and asksForAChange[q2]
    eventually (replaces[r, q1] and q1.path.(Disk.names').bytes' = q1.result[q1.madeFor] and no Outside.left[r.temp])
    eventually (replaces[r, q2] and q2.path.(Disk.names').bytes' != q2.result[q2.madeFor])
  }
}
run Case_WhatAppearsIsWhatWasAsked_AsWritten { caseWhatAppearsIsWhatWasAsked } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_WhatAppearsIsWhatWasAsked_SecondLook { caseWhatAppearsIsWhatWasAsked } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_WhatAppearsIsWhatWasAsked_FlushLocked { caseWhatAppearsIsWhatWasAsked } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1
run Case_WhatAppearsIsWhatWasAsked_MergeWithoutHash { caseWhatAppearsIsWhatWasAsked } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 1

// An outsider has written, Kerf has replaced, and a crash gives the path other contents than it just had,
// from a file that no outsider left like that.
pred caseACrashLeavesAWholeFile {
  some p: Path, c: Contents | eventually (outside and after eventually (crashShows[p, c] and c != seenAt[p]
    and some Run.temp & fileAt[p]))
}
run Case_ACrashLeavesAWholeFile_AsWritten { caseACrashLeavesAWholeFile } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_ACrashLeavesAWholeFile_SecondLook { caseACrashLeavesAWholeFile } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_ACrashLeavesAWholeFile_FlushLocked { caseACrashLeavesAWholeFile } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// The exception: a file torn from an outsider's write.
pred caseACrashLeavesAWholeFile_Torn {
  some p: Path, c: Contents | (c != seenAt[p]) until
    (Now.op = Crash and c != seenAt[p] and p.(Disk.names') in Outside.loose and c = p.(Disk.names').bytes')
}
run Case_ACrashLeavesAWholeFile_Torn_AsWritten { caseACrashLeavesAWholeFile_Torn } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1

// The old file, after an outsider has made the old one.
pred caseACrashLeavesTheOldFileOrTheNewOne_Old {
  some r: Run, q: r.batch | asksForAChange[q] and eventually (outside and after eventually (flushesWithACleanStage[r, q]
    and after ((not (outside or Now.op = SwapStaged)) until (Now.op = Crash and r.phase = Renamed
      and q.path.(Disk.names').bytes' = q.madeFor))))
}
run Case_ACrashLeavesTheOldFileOrTheNewOne_Old_FlushLocked { caseACrashLeavesTheOldFileOrTheNewOne_Old } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// The new file, after an outsider has made the old one.
pred caseACrashLeavesTheOldFileOrTheNewOne_New {
  some r: Run, q: r.batch | asksForAChange[q] and eventually (outside and after eventually (flushesWithACleanStage[r, q]
    and after ((not (outside or Now.op = SwapStaged)) until (Now.op = Crash and r.phase = Renamed
      and q.path.(Disk.names').bytes' = q.result[q.madeFor]))))
}
run Case_ACrashLeavesTheOldFileOrTheNewOne_New_FlushLocked { caseACrashLeavesTheOldFileOrTheNewOne_New } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// The write is reported, an outsider has acted, the system crashes, and the result is there.
pred caseAReportedWriteSurvivesACrash {
  some r: Run, q: r.batch, c: Contents | asksForAChange[q] and eventually (outside and after eventually (
    installsFlushed[r, q, c] and after ((not someoneElseTakesOver[r, q]) until (Now.op = Crash
      and q in r.reported and after seenAt[q.path] = c))))
}
run Case_AReportedWriteSurvivesACrash_AsWritten { caseAReportedWriteSurvivesACrash } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AReportedWriteSurvivesACrash_SecondLook { caseAReportedWriteSurvivesACrash } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AReportedWriteSurvivesACrash_FlushLocked { caseAReportedWriteSurvivesACrash } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// Two files, an outsider between the readings, and a write.
pred caseEveryFileIsReadBeforeTheFirstWrite {
  some r: Run, disj q1, q2: r.batch | eventually (readsWhatItNames[r, q1] and after eventually (outside
    and after eventually (readsWhatItNames[r, q2] and after eventually writes[r])))
}
run Case_EveryFileIsReadBeforeTheFirstWrite_AsWritten { caseEveryFileIsReadBeforeTheFirstWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_EveryFileIsReadBeforeTheFirstWrite_SecondLook { caseEveryFileIsReadBeforeTheFirstWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_EveryFileIsReadBeforeTheFirstWrite_FlushLocked { caseEveryFileIsReadBeforeTheFirstWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1
run Case_EveryFileIsReadBeforeTheFirstWrite_MergeWithoutHash { caseEveryFileIsReadBeforeTheFirstWrite } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, exactly 1 MergeWithoutHash expect 1

// Both requests fit, and the other Kerf writes one of them.
pred caseABatchThatNamesOnePathTwiceWritesNothing {
  eventually outside
  some disj r1, r2: Run, disj q1, q2: r1.batch | q1.path = q2.path and q1.hash = q2.hash and q1.hash = seenAt[q1.path]
    and q1 in r2.batch and eventually does[r1, Refuse] and eventually writes[r2]
}
run Case_ABatchThatNamesOnePathTwiceWritesNothing_AsWritten { caseABatchThatNamesOnePathTwiceWritesNothing } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_ABatchThatNamesOnePathTwiceWritesNothing_SecondLook { caseABatchThatNamesOnePathTwiceWritesNothing } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_ABatchThatNamesOnePathTwiceWritesNothing_FlushLocked { caseABatchThatNamesOnePathTwiceWritesNothing } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// Two files are installed and reported, and an outsider has acted.
pred caseAReportedWriteHappened {
  eventually outside
  some r: Run | #r.batch = 2 and (all q: r.batch | asksForAChange[q] and eventually installs[r, q])
    and eventually r.batch in r.reported
}
run Case_AReportedWriteHappened_AsWritten { caseAReportedWriteHappened } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AReportedWriteHappened_SecondLook { caseAReportedWriteHappened } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AReportedWriteHappened_FlushLocked { caseAReportedWriteHappened } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// An outsider has made one of the files; then two files are written.
pred caseAnUndisturbedRunFinishes {
  some r: Run | outside and not twoFilesAreWritten[r] and after twoFilesAreWritten[r]
}
run Case_AnUndisturbedRunFinishes_AsWritten { caseAnUndisturbedRunFinishes } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AnUndisturbedRunFinishes_SecondLook { caseAnUndisturbedRunFinishes } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_AnUndisturbedRunFinishes_FlushLocked { caseAnUndisturbedRunFinishes } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// A run ends because its file changed under the lock, and the other one because it is done.
pred caseEveryRunEnds {
  some disj r1, r2: Run | getsTurns[r1] and getsTurns[r2] and eventually (some Disk.lock.r1 and outside
    and after eventually (does[r1, Refuse] and after eventually finished[r2])) and some r2.batch
}
run Case_EveryRunEnds_AsWritten { caseEveryRunEnds } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_EveryRunEnds_SecondLook { caseEveryRunEnds } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_EveryRunEnds_FlushLocked { caseEveryRunEnds } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// A lock is held while an outsider acts, and is gone when the file is reported.
pred caseALockEndsWithItsFile {
  some r: Run | eventually (some Disk.lock.r and outside and after eventually (some Disk.lock.r
    and after (no Disk.lock.r and r.target in r.reported)))
}
run Case_ALockEndsWithItsFile_AsWritten { caseALockEndsWithItsFile } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 14..14 steps, 0 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_ALockEndsWithItsFile_SecondLook { caseALockEndsWithItsFile } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 16..16 steps, exactly 1 SecondLook, 0 FlushLocked, 0 MergeWithoutHash expect 1
run Case_ALockEndsWithItsFile_FlushLocked { caseALockEndsWithItsFile } for 3 but 2 Run, 3 Request, 2 Path, 5 File, 18..18 steps, exactly 1 SecondLook, exactly 1 FlushLocked, 0 MergeWithoutHash expect 1

// ============================================================================
// 7. Runs
// ============================================================================

pred onlyKerf { always not (outside or Now.op = Crash) }
pred refusedFor[r: Run, w: Why] { does[r, Refuse] and Now.why = w }
pred changesSomething[q: Request] { carriesItsHash[q] and q.result[q.madeFor] != q.madeFor }

// --- The attack is made, reaches the comparison named, and is refused there.

// An agent's edits were made for contents that the path has shown and no longer shows.
run Attack_StaleEdits {
  some r: Run, q: r.batch | changesSomething[q] and seenAt[q.path] = q.madeFor
    and eventually (outside and after eventually (refusedFor[r, StaleAtStart] and seenAt[q.path] != q.madeFor))
} for 3 but 5 File, 1..14 steps expect 1

// RFC 4, `E0506`.
run Attack_OnePathTwice {
  some r: Run, disj q1, q2: r.batch | q1.path = q2.path and eventually refusedFor[r, AskedTwice]
} for 3 but 5 File, 1..14 steps expect 1

run Nominal_NothingIsAsked { some r: Run | no r.batch and eventually does[r, End] } for 3 but 5 File, 1..14 steps expect 1

// Decision D3(a): a merge that does not say what it was made for is refused, and nothing is written.
run Attack_MergeWithoutAHash {
  onlyKerf
  some r: Run | (some q: r.batch | no q.hash and some fileAt[q.path]) and eventually refusedFor[r, NoHash]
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

// X1, decision D3(b), and RFC 3 section 5.3 as far as it says anything: the person merged against
// contents that the disk no longer held. Under D3(a) this does not happen, see
// `Attack_MergeWithoutAHash`. It stays until the owner has answered D3.
run Limit_MergeHasNoHash {
  some MergeWithoutHash and onlyKerf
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
