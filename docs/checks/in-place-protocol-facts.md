# The in-place write: facts for whoever builds the executable world

By the owner's decision of 3 January 2027 the protocol behind `splice --in-place` is tried as a small executable world, and the long temporal model (`models/relational/KerfInPlace.als`) is frozen. This file gathers what is known about the protocol. It designs nothing.

Nothing here comes from a Kerf: there is no code. Each fact has its source:

- **RFC 4**: `docs/rfcs/2026-12-31-cli-collet-interop-and-splice-port.md`, by line.
- **charter**: `docs/world-charter.md`, by line. Its rows D2 and D3 are open; the proposed options are in force provisionally.
- **inventory**: `docs/world-inventory.md`, by row.
- **model**: a run or a predicate of `KerfInPlace.als`. It describes a schedule; it is not evidence that the schedule happens.
- **replay**: the system calls of RFC 4 §4.2 made in order by a script, on Linux 6.18 and ext4. Commands and output are in pull request #33.
- **reading**: it follows from the text or from the system calls, and nobody has run it.

## 1. The steps, in order

One request names one path, a hash and edits. A batch is a set of requests.

| Step | What Kerf does | Reads | Writes | Source |
|---|---|---|---|---|
| 0 | Opens the root, once; walks to the parent directory of each path, one segment at a time, without following links | directories | nothing | RFC 4:141, 142 |
| 1 | For **every** file of the batch: opens the leaf, reads the bytes, records device, inode and mode, compares the hash with the request's, computes the result in memory | the leaf | nothing | RFC 4:143 |
| | Two requests for one path are refused only if their hashes conflict (`E0506`); the model refuses any two. If the result equals the file, the steps below are skipped | | | RFC 4:109, 143 |
| 2 | Creates `.kerf-tmp-<pid>-<seq>` in the parent directory; the create fails if the name exists | | a name, an empty file | RFC 4:145 |
| 3 | Writes the new bytes, sets the mode recorded in step 1, flushes the file | | the staged file | RFC 4:145 |
| 4 | Opens the leaf again. From here Kerf holds a file, not a name | the name | nothing | RFC 4:146 |
| 5 | Takes `flock` on the opened file, without waiting; refuses if it is held | the lock | the lock | RFC 4:146 |
| 6 | Compares device and inode with step 1, and the hash of the whole file with the request's | the opened file, in pieces | nothing | RFC 4:146 |
| 6a | *In no document.* Flushes the locked file and the directory | | durability only | #22 |
| 6b | *In no document.* The second look: the name still gives the locked file | the name | nothing | #22 |
| 7 | Renames the staged name over the leaf, in the directory opened in step 0 | | the name | RFC 4:147 |
| 8 | Flushes the directory | | durability only | RFC 4:147 |
| 9 | Reports the file as written and closes the locked file, which drops the lock. No text says where the lock ends | | the report | RFC 4:147; reading |

Then steps 2 to 9 for the next file (RFC 4:149). A refusal after step 2 removes the staged name (RFC 4:146).

Where the texts do not fit together:

- The port gives the bytes of a file and takes a hash, and carries no identity (RFC 4:120-134), so step 6 cannot be built on it (#34).
- `--merge` names no hash (inventory X1). Under D3(a) a request without one is refused; under D3(b) it works from what step 1 reads (charter:115).
- After a failed flush in step 8 the new file is visible and may not survive. Neither "written" nor "not written" is true, and no text names a third answer (#28).

## 2. The actors, and what each may do between any two steps

| Actor | May do | Does not do | Source |
|---|---|---|---|
| Editor, `git`, agent | write new bytes into any file that exists: the leaf, the locked file, the staged file. Also bytes that were there before. Flushed or not | take Kerf's lock | charter:31, 32, 114; model `overwrite` |
| Program that saves by rename | make the path name another file, a new one or an older one. Haft's `patch` is specified this way | take Kerf's lock | charter:33; inventory A14; model `saveByRename` |
| Anyone with access | remove the path | | model `remove` |
| Another program of the same user | rename a file over the staged name, or write into the staged file | | model `swapStaged`; #26 |
| Another program of the same user | **move a parent directory out of the root, also after the second look, and make a new one with the old name**; put a symbolic link in the way | | replay; #26 |
| Program with another kind of lock | hold an `fcntl` lock on the file. `flock` is granted all the same | | replay; #24 |
| Second Kerf, third Kerf | every step of section 1, on the same path, interleaved in any way | wait for a lock | charter:34; inventory A13 |
| The caller | send a stale hash, a hash of other contents, none, one path twice, an empty batch, or a batch that was already applied. Send a fresh hash with edits made for an older file: **Kerf cannot see that** | | charter:32, 138; model `Limit_CallerRefreshedOnlyTheHash` |
| The system | kill one Kerf at any step: the locks go, what was handed to the system stays | lose data | #28 |
| The system | crash: every program stops, and what was not flushed is lost or kept, each part by itself | tear a file that was flushed | charter:35, 54 |
| The disk | fail a write, a flush or a rename; be full | | #28 |

Who takes the lock is the whole question of D2 (charter:114): (a) O1 holds against those who take it; (b), proposed, against any writer except in the last gap; (c) against any.

## 3. The durable things

| Thing | Created by | Changed by | Removed by |
|---|---|---|---|
| The leaf's **name** | its owner | step 7; a save by rename | a removal |
| The leaf's **file** (inode) | its owner | a write into it. Never by Kerf, which reads it and replaces the name | the system, when no name and no open descriptor is left. A Kerf that waits on the old file still holds it |
| The **staged name** | step 2 | a swap by another program | step 7 (it becomes the leaf); a refusal. **Nobody, after a kill or a crash** |
| The **staged file** | step 2 | step 3; another program | becomes the leaf's file in step 7 |
| The **lock** | step 5. It belongs to the opened file, not to the name | nobody | step 9, a refusal, a kill, a crash |
| The **report** | step 9 | | It is not stored. Kerf keeps no state between runs |

After step 7 the path names a file that nobody has locked: the lock stays on the replaced one (inventory X20).

## 4. What is left if everything stops

"Old" is the file the path named at step 4. A kill loses nothing, so the kill column is what other programs see.

| Stopped | The path after a kill | The path after a crash | Left over |
|---|---|---|---|
| before step 2 | old | old, if it was durable | nothing |
| in step 2 or 3 | old | the same | the staged name, with no bytes, some or all |
| after step 3, before step 7 | old | the same | the staged name with all the new contents. After a crash the name may be gone: no step has flushed the directory |
| after step 7, before step 8 | new | **old or new**, each whole | nothing after a kill. After a crash that gives old, possibly the staged name |
| after step 8 | new | new | nothing |
| in a batch, in file *k* | files 1 to *k*-1 new, *k* as above, the rest old | the same | as above, for file *k* |

"If it was durable" matters. If an earlier Kerf stopped between steps 7 and 8, the old file itself was never flushed into the directory, and a crash can bring back the one **before** it (#22, model `Limit_ACrashBringsBackAnOlderFile`). Step 6a is the proposed answer.

After a batch that stopped part-way the same batch is refused whole, because its first files no longer have the hash it names (inventory X19, charter:135, 138).

These rows are a reading of RFC 4 and of charter A-1. No power cut has been tried (#27).

## 5. Two machines, two clones

The same work goes on on two machines, one of them short-lived (said on 3 January 2027; #31).

- **Two clones** are two paths. No lock and no identity reaches from one to the other; changes meet in `git`, which is an outside writer on each side. A hash names contents and not a place, so a request made in one clone is accepted in the other if the bytes are equal.
- **A folder synchronised by copying** is two paths as well. The program that synchronises is a writer that takes no lock.
- **A network mount** is outside what RFC 4 promises (RFC 4:150), but nothing checks for it and no code names a refusal.
- **Leftovers travel.** The staged file lies beside the target, so `git add -A` or a synchronising program takes it along, with the whole new contents.
- **The staged name is not unique**: process numbers repeat, soonest on fresh machines and in containers. A leftover with the same name makes step 2 fail, and no text says what happens then.
- Kerf itself keeps nothing that would have to move to the other machine.

## 6. The statements to check

| | Statement | Comes from |
|---|---|---|
| 1 | The file that Kerf replaces has the contents that the request's hash names, whatever the writers of D2 do. Under D2(b), except for a change in the last gap: the bytes from step 6 on, the name from step 6b on | charter O1 (73), D2; inventory X20; #22. **Fails as written**: replay 1 |
| 2 | A request without a hash never leads to a write under D3(a). Under D3(b), what is replaced is what step 1 read. The statement has no condition that a caller can make false | charter D3; review finding 3 |
| 3 | Two Kerfs alone never lose a result that one of them has reported | inventory X20, A13; replay 1 |
| 4 | After a crash the path shows the old file or the new one, whole | charter O1; #22 item 3. Needs step 6a |
| 5 | A write that was reported survives a crash | RFC 4:147 |
| 6 | What appears at the path is the result of the request for that path. What an outsider did excuses his bytes, and nothing that Kerf does afterwards | charter O1, O2; review finding 5, third part |
| 7 | `written: true` is said only of a file that is at the path, **under the root** | replay 2; #26 |
| 8 | Nothing outside the root changes, also if a parent directory moves | RFC 4:141, 142. **Fails**: replay 2. A repeated walk before step 7 shortens the gap and does not close it |
| 9 | No file of a batch is written before every file of it was read and fitted | RFC 4:143 |
| 10 | If every file is what its request says and nobody interferes, every file of the batch is written and reported. To be tried with two files at least | No charter row; review findings 1 and 2. Without it a Kerf that never writes meets 1 to 9 |
| 11 | A Kerf that is allowed to run comes to an end, says what it did, and leaves no lock | No charter row; review finding 1 |
| 12 | A leftover never makes a later Kerf fail for a reason that has nothing to do with its target | No document; #31 |
| 13 | If the result equals the file, nothing is written. The report then speaks of the moment of step 1, since no lock is taken | RFC 4:143; #29 |

For 10 and 11 the charter needs a row, which is the owner's to sign. Proposed wording: "If every file is what its request says and nobody interferes, Kerf writes every file of the request and reports it. Whatever happens, a Kerf that is allowed to run comes to an end, says what it did, and leaves no lock."

What the old model teaches about checking them (pull request #33):

- A Kerf whose rename could never happen passed every check, because the checks asked whether a step was *allowed*. Count what was **done**.
- A Kerf that stopped after the first file passed, because no search was long enough for two. Steps 1 to 9 for two files have to fit into one schedule, with a move of an outsider and a second Kerf.
- A mark "an outsider has touched this file" excused every later fault of Kerf on that file.

## 7. Schedules worth replaying first

| Schedule | Expected as written | With 6a and 6b | Source |
|---|---|---|---|
| A and B both reach step 4; A goes to step 9; B goes on | B renames over A's result; both report success | B refuses at 6b | replay 1 |
| The parent directory is moved out and made again between 6b and 7 | the file outside the root changes, the path inside does not | the same | replay 2 |
| A program saves by rename between 6b and 7 | its file is lost | the same: the last gap | model `Limit_SavedByRenameAfterTheSecondLook` |
| A program writes into the locked file between 6 and 7 | its bytes are lost | the same: 6b compares the identity only | model `Limit_OverwrittenAfterTheHash` |
| An outside rename after A's 6b; B then locks the new file; both go on | | both rename; one rename can cost several writes | model `Limit_OutsideRenameMakesTwoKerfsCollide`, `Limit_OneRenameSetsOffAChain` |
| A is killed between 7 and 8; B replaces the file; crash between B's 7 and 8 | the file from before A can come back | not if 6a worked | model `Limit_ACrashBringsBackAnOlderFile` |
| A program writes while step 6 reads | the hash fits contents that the file never had | the same | model `Limit_TheHashOfAFileThatNeverWas` |
| The staged name is given to another file before 7 | that file is installed and reported | the same | model `Limit_StagedNameIsGivenToAnotherFile` |
