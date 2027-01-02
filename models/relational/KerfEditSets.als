/*
 * `kerf splice`: one file and one edit set, one result.
 *
 * Normative text: docs/rfcs/2026-12-31-kernel-splice-and-verification.md (RFC 2) section 3, items
 *                 7 to 9 and 18; docs/rfcs/2026-12-31-builtin-codecs-and-micro-grammars.md (RFC 3)
 *                 section 5.3 for the merge.
 * Objectives:     docs/world-charter.md, O2 and the filter half of O3, accepted as proposed on 1 January 2027. D4 is
 *                 contested, so it stays open and every link is `provisional`: the proposed D4(b)
 *                 is in force until the owner answers. Both (a) and (b) are modelled.
 * Run with:       models/relational/calibrate.py
 *
 * Evidence class: bounded-model, of a design. There is no Kerf code, so nothing here is a statement
 * about a program. "No counterexample" is meant within the scopes written on the commands.
 *
 * WHAT IS MODELLED
 *   All `Edit`s of an instance are one edit set for one file. An `Arrival` is one order in which the
 *   lines of the request reach Kerf; any order may come. Kerf sorts by start, keeps the order of
 *   arrival for equal starts (RFC 2, item 6: ordered insertion), compares neighbours only, and then
 *   copies and replaces from left to right. The text of an edit is the edit itself: it is placed,
 *   never read.
 *   The edits that start at one offset are judged together, before the sort: each two of them must
 *   state different orders. Mixing stated order and order of arrival in one sort can go round in a
 *   circle (ranks 1, 3, none, 2), see `Attack_RanksThatGoRoundInACircle`.
 *
 * DECISION D4: two insertions at one offset
 *   As written: always refused.
 *   `StatedOrder` exists: refused unless the two edits state their order (`rank`). NO DOCUMENT HAS
 *     THIS; it is the option that the charter proposes. The request of RFC 4 section 2.2 has no such
 *     field, and the core that Kerf plans to copy refuses them always (`compatible`).
 *     It does not serve a merge by itself: `Limit_MergeThatChangesTheLastKeyAndAddsOne`.
 *   Line order decides: the third option; it is a planted fault in mutants.json.
 *
 * NAMES  `Edit`, `Edit set`, `Found place` as in the charter; ledger rows E7 and E8.
 *
 * WHAT EACH RESTRICTION IS
 *   The design: `Sort`, `Validate`, `Render` (RFC 2 section 3), `MergeLowering` (RFC 3 section 5.3).
 *   Nothing limits what the caller sends: also a span that ends before it starts, and no hash. Each has
 *   its refusal.
 *   Charter: S-4, the same edit sent twice is two edits, and a conflict.
 *   Search bounds: the numbers on the commands. None of these is an assumption about the world.
 *
 * NOT MODELLED
 *   - The bytes themselves: bounds, cuts inside a character or inside a line end, sizes, `pieces`.
 *   - Syntax: no tree, so nothing about context equality (K4), anchors (X5), the comma of a list (X3)
 *     or formatting-only verdicts (K5).
 *   - The first half of objective O3, records for Tally: NOT COVERED, issue #17. The second half, the
 *     filter, is checked below, and so is charter F-3, a found place in pieces.
 */
module KerfEditSets

open util/ordering[Offset] as off
open util/ordering[Line] as line

// Offsets 0 to n. The byte b is the one between b and the next offset; `off/last` starts no byte.
sig Offset {}
fun bytesOfFile: set Offset { Offset - off/last }

sig Line {}

sig Edit {
  lo, hi: one Offset,                   // [lo, hi)
  rank: lone Line,                      // the stated order, only read if StatedOrder exists. NOT A FIELD
                                        // of the request (RFC 4 section 2.2)
  from: lone Place                      // the found place it was made from. Not a field of it either
}
// The caller may send any two numbers, also a span that ends before it starts.
pred backward[e: Edit] { off/lt[e.hi, e.lo] }

lone sig StatedOrder {}

// A merge adds a new key to a table as an insertion at the table's one insertion offset (RFC 3, 5.3).
sig Table { insertAt: one Offset }
sig NewKey in Edit { table: one Table }
// A found place, as `scan` and the codecs emit it (RFC 4 section 2.1): the bytes that matched, and one
// span around them. In a quotation the marks at the start of each line lie in the span and did not match.
sig Place {
  found: some Offset,
  start, stop: lone Offset              // the span it hands over, if any: [start, stop)
}
fact FoundInTheFile { Place.found in bytesOfFile }
pred inPieces[p: Place] { some b: bytesOfFile - p.found | some p.found & off/prevs[b] and some p.found & off/nexts[b] }
// Exists: a place in pieces hands over its pieces and no span, so no edit can be made from it until Tally
// defines one (charter F-3, "refused"). NO DOCUMENT HAS THIS. Kerf cannot refuse such an edit later: the
// request has one `span` and nothing that says where it came from.
lone sig PiecesHaveNoSpan {}
fact HandOver {
  all p: Place | (some PiecesHaveNoSpan and inPieces[p]) implies no p.start + p.stop else {
    one p.start and one p.stop
    p.start in p.found and no p.found & off/prevs[p.start]
    some off/prev[p.stop] & p.found and no p.found & off/nexts[off/prev[p.stop]]
  }
  all e: Edit, p: e.from | some p.start and e.lo = p.start and e.hi = p.stop
}
fact MergeLowering { all k: NewKey | k.lo = k.table.insertAt and k.hi = k.lo }

one sig End {}

sig Arrival {
  at: Edit lone -> one Line,            // the order in the request: one edit on each line
  precedes: Edit -> Edit,               // the canonical order
  copied: Offset -> (Edit + End)        // a byte that is copied, and the edit it is copied before
}
sig Accepted in Arrival {}

pred insertion[e: Edit] { e.lo = e.hi }
// Two insertions that state their order. It only matters if they are at one offset.
pred orderStated[e1, e2: Edit] {
  some StatedOrder and insertion[e1] and insertion[e2]
  some e1.rank and some e2.rank and e1.rank != e2.rank
}

// Edits that start at one offset: each two of them state their order, or the set is refused. This
// looks at the edits only, not at the arrival.
pred startsSettled { all disj e1, e2: Edit | e1.lo = e2.lo implies orderStated[e1, e2] }

// Sort by start; at equal starts by the stated order if it is complete, else by arrival.
fact Sort {
  all a: Arrival, e1, e2: Edit | e1 -> e2 in a.precedes iff {
    e1 != e2
    off/lt[e1.lo, e2.lo] or (e1.lo = e2.lo and
      (startsSettled implies line/lt[e1.rank, e2.rank] else line/lt[a.at[e1], a.at[e2]]))
  }
}

fun neighbours[a: Arrival]: Edit -> Edit { a.precedes - a.precedes.(a.precedes) }

// RFC 2, item 8: the left one ends before the right one starts, and if they touch neither is empty.
pred compatible[l, r: Edit] {
  orderStated[l, r] or (off/lte[l.hi, r.lo] and (l.hi = r.lo implies not insertion[l] and not insertion[r]))
}

// RFC 2 section 3, item 3: a span ends where it starts or later.
pred inOrder { all e: Edit | off/lte[e.lo, e.hi] }

fact Validate {
  all a: Arrival | a in Accepted iff
    (inOrder and startsSettled and all l, r: Edit | l -> r in neighbours[a] implies compatible[l, r])
}

// Copy from where the previous edit ended to where the next one starts; then the rest of the file.
pred pastPrevious[a: Arrival, e: Edit, b: Offset] { all p: neighbours[a].e | off/lte[p.hi, b] }
fact Render {
  all a: Arrival, b: Offset, e: Edit |
    b -> e in a.copied iff (b in bytesOfFile and off/lt[b, e.lo] and pastPrevious[a, e, b])
  all a: Arrival, b: Offset |
    b -> End in a.copied iff (b in bytesOfFile and all e: Edit | no a.precedes[e] implies off/lte[e.hi, b])
}

// ============================================================================
// What a reader of the result sees: which bytes are kept, and what stands left of what
// ============================================================================

fun kept[a: Arrival]: set Offset { a.copied.(Edit + End) }

fun textThenText[a: Arrival]: Edit -> Edit { a.precedes }
fun byteThenText[a: Arrival]: Offset -> Edit { a.copied + (a.copied).(a.precedes) }

// A conflict, said without the sort and for any two edits, not for neighbours: one byte is named by
// both; or both insert at one place and neither comes before the other by its rank; or one inserts inside
// or at an end of what the other replaces.
//
// IT SHARES NO PREDICATE WITH THE MECHANISM, on purpose: no `insertion` (an edit that names no byte
// inserts) and no `orderStated`. With a shared one, a change to it moves the design and the statement
// together and no assert sees it. mutants.json plants such a change in both directions, accepting too
// much and too little, for each of the two.
fun named[e: Edit]: set Offset { { b: bytesOfFile | off/lte[e.lo, b] and off/lt[b, e.hi] } }
pred ranked[e1, e2: Edit] {
  some StatedOrder and some e1.rank and some e2.rank      // `lt` is true of an empty rank
  line/lt[e1.rank, e2.rank] or line/lt[e2.rank, e1.rank]
}
pred insertsInto[i, e: Edit] { no named[i] and some named[e] and off/lte[e.lo, i.lo] and off/lte[i.lo, e.hi] }
pred conflict[e1, e2: Edit] {
  some named[e1] & named[e2]
    or (no named[e1] and no named[e2] and e1.lo = e2.lo and not ranked[e1, e2])
    or insertsInto[e1, e2] or insertsInto[e2, e1]
}

// O2: two arrivals of one edit set are both refused, or both give the same result. Both designs.
// Passed by a tool that refuses everything, and by one that is always wrong in the same way: see the
// next three.
assert OrderOfArrivalDoesNotMatter {
  all a1, a2: Arrival {
    a1 in Accepted iff a2 in Accepted
    a1 in Accepted implies
      kept[a1] = kept[a2] and textThenText[a1] = textThenText[a2] and byteThenText[a1] = byteThenText[a2]
  }
}

// RFC 2 section 3, item 3. Both designs.
assert ABackwardSpanIsRefused { (some e: Edit | backward[e]) implies no Accepted }

// O2, "a set that conflicts is refused". Both designs.
assert AConflictIsRefused {
  (some disj e1, e2: Edit | conflict[e1, e2]) implies no Accepted
}

// The other half: a set without a conflict is accepted, in every order of arrival. The charter does
// not say it; a tool that refuses everything would pass the rest of this file. Both designs.
pred nothingWrongWithTheEdits { (no e: Edit | backward[e]) and no disj e1, e2: Edit | conflict[e1, e2] }
assert ASetWithoutConflictIsAccepted {
  nothingWrongWithTheEdits implies Arrival in Accepted
}

// O2: what is accepted does what every one of its edits asks. A byte goes if and only if some edit
// names it, and is copied once; each text stands where its edit says, and of any two texts one stands
// left of the other. Both designs.
assert AcceptedMeansEveryEditIsDone {
  all a: Accepted {
    kept[a] = { b: bytesOfFile | no e: Edit | b in named[e] }
    all b: kept[a] | one a.copied[b]
    all b: kept[a], e: Edit | b -> e in byteThenText[a] iff off/lt[b, e.lo]
    all disj e1, e2: Edit | e1 -> e2 in textThenText[a] iff e2 -> e1 not in textThenText[a]
  }
}

// O2, decision D4. As written, a merge that adds two keys to one table is refused, always (X2): the
// charter's task T4 is not served for two keys. With a stated order, a merge that only adds keys is
// accepted and no byte of the file is lost.
pred onlyRankedNewKeys {
  some StatedOrder and Edit = NewKey and all disj k1, k2: NewKey | ranked[k1, k2]
}
assert AMergeOfNewKeysNeedsAStatedOrder {
  no StatedOrder implies all disj k1, k2: NewKey | k1.table = k2.table implies no Accepted
  onlyRankedNewKeys implies (Arrival in Accepted and all a: Arrival | kept[a] = bytesOfFile)
}

// O2 and O3, charter F-3: an edit made from a found place replaces what was found and nothing else. Only
// if a place in pieces hands over no span; as written it does not hold, see
// `Limit_APlaceInPiecesLosesWhatIsBetween`.
pred rewritten[e: Edit, p: Place, a: Arrival] { a in Accepted and e.from = p and some p }
assert AnEditFromAPlaceReplacesOnlyWhatWasFound {
  some PiecesHaveNoSpan implies all e: Edit, p: Place, a: Arrival |
    rewritten[e, p, a] implies {
      no kept[a] & p.found
      all b: bytesOfFile - kept[a] - p.found | some other: Edit - e | b in named[other]
    }
}

// The other half: a place whose bytes follow each other can be edited. No charter row says it. Both designs.
assert APlaceInOnePieceHandsOverASpan {
  all p: Place | (all b: p.found | some off/next[b] & p.found or no off/nexts[b] & p.found) implies some p.start
}

// ============================================================================
// The filter: text on standard input, edited text on standard output (charter verb V23, O3, decision D7)
// ============================================================================
//
// NO KERF DOCUMENT HAS THIS VERB. What is modelled is the charter: the edits come separately, carry the
// hash of the text they were made for, and count from its start (D7(a), provisional).
// This is the half of O3 that needs no sibling. The other half, that every record Kerf emits for Tally
// lies within what Tally accepts, needs a text of Tally's that does not exist.

sig Text {}                             // some text, and its hash at once (charter A-2)
one sig Sent {
  madeFor: one Text,                    // the text that the offsets of the edits count in. Kerf never
                                        // sees this, so no assert reads it
  hash: lone Text                       // what the caller says about that; or nothing
}
abstract sig Exit {}
one sig Done, Refused extends Exit {}
sig Call {
  given: one Text,                      // standard input: a file or a selection
  by: one Arrival,
  exit: one Exit,
  prints: lone (Text + Arrival)         // a text as it came, or the result for an arrival on `given`
}

// Nothing is printed before everything is checked (RFC 2 section 3, RFC 4 section 4.2(3), which say it
// for files).
fact Filter {
  all c: Call {
    c.exit = Done iff (c.given = Sent.hash and c.by in Accepted)
    c.prints = (c.exit = Done implies c.by else none)
  }
}

pred everyEditIsDone[a: Arrival] {
  kept[a] = { b: bytesOfFile | no e: Edit | b in named[e] }
  all b: kept[a], e: Edit | b -> e in byteThenText[a] iff off/lt[b, e.lo]
}

// O3, the filter: the text comes back changed as asked, or is refused. "As asked": it is the text that
// the edits name by its hash, and every edit is done. "Refused": the exit says so, and nothing is
// printed that a caller could take for the answer. A request without a hash names no text.
assert TheFilterChangesTheTextAsAskedOrRefuses {
  all c: Call {
    c.exit = Done implies (c.given = Sent.hash and c.prints in Arrival and everyEditIsDone[c.prints])
    c.exit = Refused implies no c.prints
  }
}

// The other half, which a filter that refuses everything would fail. No charter row says it.
pred nothingWrong[c: Call] { c.given = Sent.hash and nothingWrongWithTheEdits }
assert TheFilterRefusesOnlyForAReason { all c: Call | nothingWrong[c] implies c.exit = Done }

// Arrivals do not act on each other, so a scope needs no more of them than the assert names.
check OrderOfArrivalDoesNotMatter for 5 but 4 Edit, 2 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check ABackwardSpanIsRefused for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check AConflictIsRefused for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check ASetWithoutConflictIsAccepted for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check AcceptedMeansEveryEditIsDone for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check AMergeOfNewKeysNeedsAStatedOrder for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check AnEditFromAPlaceReplacesOnlyWhatWasFound for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check APlaceInOnePieceHandsOverASpan for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check TheFilterChangesTheTextAsAskedOrRefuses for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0
check TheFilterRefusesOnlyForAReason for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 0

// ============================================================================
// The cases: each meets the condition of its assert, in the same scope
// ============================================================================

run Case_OrderOfArrivalDoesNotMatter_Accepted {
  some disj a1, a2: Accepted | a1.at != a2.at and #Edit = 4 and some kept[a1]
} for 5 but 4 Edit, 2 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_OrderOfArrivalDoesNotMatter_Refused {
  some disj a1, a2: Arrival - Accepted | a1.precedes != a2.precedes
} for 5 but 4 Edit, 2 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
// Each kind of conflict by itself.
run Case_ABackwardSpanIsRefused {
  #Edit = 2 and some Arrival and some e: Edit | backward[e]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AConflictIsRefused_OneByte {
  #Edit = 2 and some Arrival and some disj e1, e2: Edit | some named[e1] & named[e2]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AConflictIsRefused_OnePlace {
  #Edit = 2 and some Arrival and some StatedOrder and some disj e1, e2: Edit |
    no named[e1] and no named[e2] and e1.lo = e2.lo and e1.rank = e2.rank and some e1.rank
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AConflictIsRefused_Inside {
  #Edit = 2 and some Arrival and some disj e1, e2: Edit | insertsInto[e1, e2] and off/lt[e2.lo, e1.lo] and off/lt[e1.lo, e2.hi]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
// No edit, one, and four: two that touch, and two at one place that state their order.
run Case_ASetWithoutConflictIsAccepted_None {
  no Edit and some Arrival
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_ASetWithoutConflictIsAccepted_One {
  one Edit and some Arrival
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_ASetWithoutConflictIsAccepted_Four {
  #Edit = 4 and some Arrival and no disj e1, e2: Edit | conflict[e1, e2]
  some disj e1, e2: Edit | some named[e1] and some named[e2] and e1.hi = e2.lo
  some disj e1, e2: Edit | no named[e1 + e2] and e1.lo = e2.lo
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
// The same with two edits at one place where one of them is no new key: a merge is not the only caller.
run Case_ASetWithoutConflictIsAccepted_NoMerge {
  #Edit = 2 and no NewKey and some Arrival and no disj e1, e2: Edit | conflict[e1, e2]
  some disj e1, e2: Edit | no named[e1 + e2] and e1.lo = e2.lo
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AcceptedMeansEveryEditIsDone {
  #Edit = 3 and some a: Accepted | some kept[a] and some kept[a] & off/prevs[Edit.lo]
  some e: Edit | no named[e]
  some e: Edit | some named[e]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AMergeOfNewKeysNeedsAStatedOrder_Without {
  no StatedOrder and some Arrival and some disj k1, k2: NewKey | k1.table = k2.table
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AMergeOfNewKeysNeedsAStatedOrder_With {
  onlyRankedNewKeys and some Arrival and #Edit = 3 and one NewKey.table
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_AnEditFromAPlaceReplacesOnlyWhatWasFound {
  some PiecesHaveNoSpan and some e: Edit, p: Place, a: Arrival | rewritten[e, p, a] and #p.found > 1 and some kept[a]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_APlaceInOnePieceHandsOverASpan {
  some PiecesHaveNoSpan and some p: Place | #p.found > 1 and not inPieces[p]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
// The same edits, one text that they name and one that they do not.
run Case_TheFilterChangesTheTextAsAskedOrRefuses {
  #Edit = 2 and some disj c1, c2: Call | c1.by = c2.by and c1.exit = Done and c2.exit = Refused
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
// No edits: the text comes back as it is, and that is not a refusal.
run Case_TheFilterRefusesOnlyForAReason_NoEdits {
  no Edit and some c: Call | nothingWrong[c] and kept[c.prints] = bytesOfFile and some bytesOfFile
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1
run Case_TheFilterRefusesOnlyForAReason_Edits {
  #Edit = 3 and some c: Call | nothingWrong[c]
} for 5 but 4 Edit, 1 Arrival, 2 Table, 2 Place, 2 Text, 2 Call expect 1

// ============================================================================
// Runs
// ============================================================================

run Nominal_ThreeEditsInTwoOrders {
  #Edit = 3 and some e: Edit | insertion[e]
  some disj a1, a2: Accepted | a1.at != a2.at and some kept[a1]
} for 5 but 4 Edit, 3 Arrival expect 1

// Two insertions at one offset arrive in both orders; neither order is accepted.
run Attack_TwoInsertionsInEitherOrder {
  no StatedOrder and #Edit = 2
  some disj e1, e2: Edit, disj a1, a2: Arrival - Accepted {
    insertion[e1] and insertion[e2] and e1.lo = e2.lo
    e1 -> e2 in a1.precedes and e2 -> e1 in a2.precedes
  }
} for 5 but 4 Edit, 3 Arrival expect 1

// One edit inside another, not next to each other in the request.
run Attack_OneEditInsideAnother {
  #Edit = 3
  some disj e1, e2: Edit, a: Arrival - Accepted | off/lt[e1.lo, e2.lo] and off/lt[e2.hi, e1.hi]
    and some e3: Edit - e1 - e2 | off/lt[e1.hi, e3.lo] and line/lt[a.at[e1], a.at[e3]] and line/lt[a.at[e3], a.at[e2]]
} for 5 but 6 Offset, 4 Edit, 3 Arrival expect 1

// Two replacements that cross: [0, 2) and [1, 3). In both orders of arrival.
run Attack_TwoReplacementsCross {
  #Edit = 2
  some disj e1, e2: Edit, disj a1, a2: Arrival - Accepted {
    off/lt[e1.lo, e2.lo] and off/lt[e2.lo, e1.hi] and off/lt[e1.hi, e2.hi]
    line/lt[a1.at[e1], a1.at[e2]] and line/lt[a2.at[e2], a2.at[e1]]
  }
} for 5 but 4 Edit, 3 Arrival expect 1

// Four insertions at one offset arrive with the ranks 1, 3, none, 2. Two stated orders and the order
// of arrival of the one without a rank make a circle. The set is refused.
run Attack_RanksThatGoRoundInACircle {
  some StatedOrder
  some disj e1, e3, n, e2: Edit, a: Arrival - Accepted {
    all e: Edit | insertion[e] and e.lo = e1.lo
    some e1.rank and no n.rank and line/lt[e1.rank, e2.rank] and line/lt[e2.rank, e3.rank]
    line/lt[a.at[e1], a.at[e3]] and line/lt[a.at[e3], a.at[n]] and line/lt[a.at[n], a.at[e2]]
  }
} for 5 but 4 Edit, 3 Arrival expect 1

// Charter S-4.
run Attack_TheSameEditTwice {
  #Edit = 2 and some Arrival - Accepted
  some disj e1, e2: Edit | e1.lo = e2.lo and e1.hi = e2.hi and not insertion[e1]
} for 5 but 4 Edit, 3 Arrival expect 1

// With a stated order the merge of two new keys is accepted (decision D4, the proposed option).
run Option_StatedOrderAdmitsTheMerge {
  some StatedOrder and some Accepted
  some disj k1, k2: NewKey | k1.table = k2.table
} for 5 but 4 Edit, 3 Arrival expect 1

// Refused although only one result is possible: an insertion where a replacement ends. A stated order
// does not help.
run Limit_InsertionAfterAReplacementIsRefused {
  some StatedOrder and #Edit = 2 and some Arrival - Accepted
  some disj e1, e2: Edit | not insertion[e1] and insertion[e2] and e1.hi = e2.lo and line/lt[e1.rank, e2.rank]
} for 5 but 4 Edit, 3 Arrival expect 1

// Two edits of a merge: the last key of a table gets a new value, and a new key goes in right after it.
// Refused, also with a stated order: an insertion may not touch a replacement. So D4(b) does not serve
// task T4 by itself. If the merge puts everything that it does at one place into ONE edit, neither this
// nor two new keys need a rank, and the core stays as Splicery has it: an edit holds several pieces.
run Limit_MergeThatChangesTheLastKeyAndAddsOne {
  some StatedOrder and #Edit = 2 and some Arrival - Accepted
  some k: NewKey, e: Edit - NewKey | some named[e] and e.hi = k.table.insertAt and line/lt[e.rank, k.rank]
} for 5 but 4 Edit, 3 Arrival expect 1

// A found place in two pieces (`span_runs`, N5) has one `span`. An edit made from that span is
// accepted, and the bytes between the pieces, such as the marks of a quotation, are gone.
run Limit_APlaceInPiecesLosesWhatIsBetween {
  no PiecesHaveNoSpan
  some e: Edit, p: Place, a: Arrival | one Edit and rewritten[e, p, a] and some bytesOfFile - kept[a] - p.found
} for 5 but 4 Edit, 3 Arrival expect 1

// The editor sends a selection, and the offsets of the edits count in the whole file. The hash says so.
run Attack_EditsForTheFileSentWithASelection {
  some c: Call | Sent.hash = Sent.madeFor and c.given != Sent.madeFor and some Edit and c.by in Accepted
    and c.exit = Refused
} for 5 but 4 Edit, 3 Arrival expect 1

run Attack_FilterWithoutAHash {
  no Sent.hash and some c: Call | c.given = Sent.madeFor and c.by in Accepted and c.exit = Refused
} for 5 but 4 Edit, 3 Arrival expect 1

// The caller hashes the selection and keeps the offsets of the file. Kerf cannot tell, as in
// `Limit_CallerRefreshedOnlyTheHash` of KerfInPlace.als.
run Limit_TheCallerHashesTheSelectionAndCountsInTheFile {
  some c: Call | Sent.hash = c.given and c.given != Sent.madeFor and some Edit and c.exit = Done
} for 5 but 4 Edit, 3 Arrival expect 1
