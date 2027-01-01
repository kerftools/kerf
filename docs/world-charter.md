# World charter: kerf

Status:    accepted by the owner on 1 January 2027, as proposed (section 6)
Brief:     docs/decision-brief.md, unsigned
Inventory: docs/world-inventory.md at `884177b`, design only
Code read: none
Nothing in this charter was run. Sections 2 and 3 are provisional on D1.

## 1. The world

All is intended. "Ledger" is Tally's `docs/family/seam-ledger.md`.

### Entities

| Entity | What it is | Inventory |
|---|---|---|
| File | the bytes of one input | N1, N36 |
| Hash | their SHA-256 | N2 |
| Span | a byte range, start included, end not | N3 |
| Edit | a span, new text, and the hash of the file it was made for | N17 |
| Edit set | all edits for one file | N19 |
| Found place | a match: path, hash, span, text | N33 |
| Lock | advisory, on the target | N38 |

Thirty-two others: inventory A.

### Outside actors

| Actor | What it can change without Kerf | Inventory |
|---|---|---|
| Person in an editor, `git` | any file, at any time | A1, A2 |
| Coding agent | files; sends stale edits | A3 |
| Program saving by rename | which file the path names | A14 |
| Second Kerf | the same target | A13 |
| Crash | stops a write at any point | A9 |

### Verbs

C changes, O observes. Fourteen others: inventory C1.

| Verb | Kind | Serves | Inventory |
|---|---|---|---|
| `splice`, printing the result | O | T1, T2 | V12 |
| `splice --diff` | O | T3 | V14 |
| `splice --in-place` | C | T1, T2, T3 | V16 |
| `splice --merge` | O or C | T4 | V17 |
| structural edit | O or C | T1, T4 | V13 |
| `toml`, `yaml --json`: read values | O | T1 | V3, V5 |
| `scan`: find places | O | T2, T5 | V9 |
| filter: text in, text out | O | T6 | V23 |

### Assumptions

A-1. On a local Linux file system a rename is atomic and, once flushed, survives a crash.
A-2. Equal SHA-256 hashes mean equal bytes.

### Seams

| Sibling | Kerf needs | Kerf provides | Ledger row | Status |
|---|---|---|---|---|
| Tally | a way in for found places | one record per place | C1, C2, C4 | provider silent |
| Tally | a use for formatting-only verdicts | the verdicts | C3 | provider contradicts |
| Tally | a gate telling finding from failure | distinct exit codes | C5 | agrees |
| Haft | edits with hash and span | a patch, a report per file | B1, B2 | agrees |
| Haft | no general refactors or script engine expected | edits in five formats | B3, B4 | provider contradicts |
| Both | not to be marked built | the same | B5, C6 | consumer assumes shipped |
| Strop | the selected text | the changed text | section 6 | provider silent |

## 2. Objectives

### O1. Safety: no write on a stale reading

Statement: Kerf never replaces a file whose contents differ from what its edits were computed against, and a crash leaves the old file or the new one, whatever the writers counted in D2 do meanwhile.
Protects: T1, T2, T3, T4.
Parameter: D2, D3.
Status: proposed (in force as proposed, provisional)
Evidence today: none. Inventory G, Safety.
Check to write: an invariant with the writers' moves and the crash written out, in TLA+.

### O2. Determinism: one file and one edit set, one result

Statement: The same file and set of edits give the same bytes whatever the order of the edits, and a set that conflicts is refused.
Protects: T1, T2, T3, T4.
Parameter: D4, D5.
Status: proposed (in force as proposed, provisional)
Evidence today: none. For another project's in-memory splice: inventory G, Determinism.
Check to write: order independence, as a property test over generated edit sets.

### O3. Closure: what Kerf hands over is accepted

Statement: Every record that Kerf emits for Tally lies within what Tally accepts, and text sent to the filter comes back changed as asked or is refused.
Protects: T5, T6.
Parameter: D6, D7.
Status: proposed (in force as proposed, provisional)
Evidence today: none. Inventory G, Closure.
Check to write: producer within consumer, by running the real pipe on shared test files.

### 2b. Why each objective is here

Not given to the writer of a check.

O1: a second Kerf opens the target, waits while the first renames its result into place, gets the lock on the replaced file, finds what it expected, and renames over the first result (X20, open).
O2: an agent sends two insertions at one offset, in a different line order on each run; following line order gives two files (X2, open).
O3: a person pipes citation marks into Tally, which documents no input for them (P7, open).
Other scenarios: inventory G.

## 3. Decisions

### 3a. Asked now

| id | Question | Options | Proposed | Against the proposal | Answer |
|---|---|---|---|---|---|
| D1 (contested) | Is section 1 the world? | (a) yes. (b) yes, without the filter. (c) no: name what is wrong | a | The filter is in no Kerf document (V23), and the RFCs, marked accepted, make structural edits a flag of `splice`, not a verb (V13) | |
| D2 (contested) | Against which writers does O1 hold? | (a) those that take Kerf's lock. (b) any, except between the last look at the path and the rename. (c) any, with no gap | b | No sibling says it takes the lock; Haft's `patch` renames without it (A14). The gap stays open to the likeliest writers | |
| D3 (contested) | What base does a merge work from? | (a) the file whose hash the caller gives; refused if the disk differs. (b) whatever Kerf reads at the start | a | A person merging by hand has no hash (X1 gives merge none); one taken a moment before protects little more than (b) | |
| D4 (contested) | Two insertions at one offset? | (a) refused. (b) refused unless the input states their order. (c) line order decides | b | Splicery's core refuses them always (X2), so (b) changes the code Kerf planned to copy, and its theorems | |
| D5 (contested) | Who owns the comma around a JSON element? | (a) the edit: the core works on bytes and never repairs syntax; structure is a separate verb over an existing parser. (b) Kerf, in `splice`, with its own parsers | a | RFC 3, marked accepted, says (b). No document names an existing parser for shell or YAML that Kerf could use | |
| D6 (contested) | What does Kerf hand Tally? | (a) its own records. (b) one neutral record (path, hash, span, text), defined by Tally. (c) an exit code only | b | Kerf's records already hold all four fields (N33). One span cannot hold a match broken over quoted lines (N5). T5 waits for Tally | |
| D7 (contested) | What may the filter receive? | (a) any text, file or selection; edits come separately, carry its hash and count from its start. (b) whole files only | a | Strop sends a selection, and no document says who would compute edits for one. T6 may need a reader, not a splice | |

### 3b. Stated defaults

| id | Choice | Default | Why this default |
|---|---|---|---|
| S-1 | Hash | SHA-256 over raw bytes, by one rule and shared test files | ledger Q6; RFC 1 |
| S-2 | Formatting-only verdict | only suggests renewing a pin | ledger Q9 |
| S-3 | Exit and error codes, locations | Collet's; failure (3) apart from bad usage (2); prefix `KERF_` | ledger Q10, asked in Tally's charter |
| S-4 | Same edit sent twice | a conflict, refused | narrowest; the core's overlap rule |
| S-5 | "File" in O1 | its bytes; not owner, links or attributes | narrowest |

### 3c. Deferred

| id | Question | Decided when | Until then, checks assume |
|---|---|---|---|
| F-1 | What follows a batch stopped part-way (X19)? | an RFC writes several files | each file is judged alone |
| F-2 | Does any YAML anchor block an edit, or one in use (X5)? | an RFC for the structural verb | any anchor |
| F-3 | How is a match in pieces handed over? | Tally defines its record | it is refused |
| F-4 | Is repeating an applied edit set a success? | idempotence is proposed | refused as stale |

## 4. Menu entries not chosen

Ingredient present, not at this sign-off:
Controllability (R1 to R20).
Faithfulness (N22, N37).
Idempotence (C2).
Coverage (N8).

## 5. Pointers

Documents disagree in 21 places: inventory C3, not filed.
Strong statements and other concerns: inventory I, H.
Earlier claims, not evidence: `models/relational/`, `docs/model/`, `docs/basis/` (inventory J).

## 6. Acceptance record

| id | Answer | The owner's words | Date | Where said |
|---|---|---|---|---|
| 3b | not struck | the quotation below | 1 January 2027 | in the working session |

Accepted by the owner on 1 January 2027, as proposed. The owner's words:

> "for the charters mark them as accepted please and if I find anything missing while going through them I'll come back here to brainstorm"

Every option marked as proposed is in force. The owner may reopen any row. A change to an accepted charter is an amendment proposed to the owner, never made by an agent.

**Contested rows, left for the owner: D1, D2, D3, D4, D5, D6 and D7.** A general acceptance does not answer a contested row; only the owner's answer by row id does. Until then each stays open, its proposed option is in force provisionally under the general acceptance, and a check written on it is marked `provisional`. One message can answer them all.

The deferred rows (3c) stay deferred until their deciding events.

## 7. Amendment log

| # | Date | What changed | Why (evidence) | Signed |
|---|---|---|---|---|
