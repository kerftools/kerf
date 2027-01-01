/*
 * `kerf splice`: one file and one edit set, one result.
 *
 * Normative text: docs/rfcs/2026-12-31-kernel-splice-and-verification.md (RFC 2) section 3, items
 *                 7 to 9 and 18; docs/rfcs/2026-12-31-builtin-codecs-and-micro-grammars.md (RFC 3)
 *                 section 5.3 for the merge.
 * Objectives:     docs/world-charter.md, O2, accepted as proposed on 1 January 2027. D4 is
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
 *     THIS; it is the option that the charter proposes.
 *   Line order decides: the third option; it is a planted fault in mutants.json.
 *
 * NAMES  `Edit`, `Edit set`, `Found place` as in the charter; ledger rows E7 and E8.
 *
 * WHAT EACH RESTRICTION IS
 *   The design: `Sort`, `Validate`, `Render` (RFC 2 section 3), `MergeLowering` (RFC 3 section 5.3).
 *   What the words mean: `Spans` (a span does not end before it starts).
 *   Charter: S-4, the same edit sent twice is two edits, and a conflict.
 *   Search bounds: the numbers on the commands. None of these is an assumption about the world.
 *
 * NOT MODELLED
 *   - The bytes themselves: bounds, cuts inside a character or inside a line end, sizes, `pieces`.
 *   - Syntax: no tree, so nothing about context equality (K4), anchors (X5), the comma of a list (X3)
 *     or formatting-only verdicts (K5).
 *   - Objective O3. Its consumer, Tally, has no text that reads a found place (ledger rows C1, C2,
 *     C4) and contradicts the use of a formatting verdict (C3). Read against Kerf, Tally accepts
 *     none of these records; an assert would test an invention of this file. The filter (V23) is in
 *     no Kerf document.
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
  rank: lone Line                       // the stated order, only read if StatedOrder exists
}
fact Spans { all e: Edit | off/lte[e.lo, e.hi] }

lone sig StatedOrder {}

// A merge adds a new key to a table as an insertion at the table's one insertion offset (RFC 3, 5.3).
sig Table { insertAt: one Offset }
sig NewKey in Edit { table: one Table }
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

fact Validate {
  all a: Arrival | a in Accepted iff
    (startsSettled and all l, r: Edit | l -> r in neighbours[a] implies compatible[l, r])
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
// both; or both insert at one place without stating an order; or one inserts inside or at an end of
// what the other replaces.
fun named[e: Edit]: set Offset { { b: bytesOfFile | off/lte[e.lo, b] and off/lt[b, e.hi] } }
pred insertsInto[i, e: Edit] { insertion[i] and not insertion[e] and off/lte[e.lo, i.lo] and off/lte[i.lo, e.hi] }
pred conflict[e1, e2: Edit] {
  some named[e1] & named[e2]
    or (insertion[e1] and insertion[e2] and e1.lo = e2.lo and not orderStated[e1, e2])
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

// O2, "a set that conflicts is refused". Both designs.
assert AConflictIsRefused {
  (some disj e1, e2: Edit | conflict[e1, e2]) implies no Accepted
}

// The other half: a set without a conflict is accepted, in every order of arrival. The charter does
// not say it; a tool that refuses everything would pass the rest of this file. Both designs.
assert ASetWithoutConflictIsAccepted {
  (no disj e1, e2: Edit | conflict[e1, e2]) implies Arrival in Accepted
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
assert AMergeOfNewKeysNeedsAStatedOrder {
  no StatedOrder implies all disj k1, k2: NewKey | k1.table = k2.table implies no Accepted
  (some StatedOrder and Edit = NewKey and all disj k1, k2: NewKey | some k1.rank and some k2.rank and k1.rank != k2.rank)
    implies (Arrival in Accepted and all a: Arrival | kept[a] = bytesOfFile)
}

// Arrivals do not act on each other, so a scope needs no more of them than the assert names.
check OrderOfArrivalDoesNotMatter for 5 but 4 Edit, 2 Arrival expect 0
check AConflictIsRefused for 5 but 4 Edit, 1 Arrival expect 0
check ASetWithoutConflictIsAccepted for 5 but 4 Edit, 1 Arrival expect 0
check AcceptedMeansEveryEditIsDone for 5 but 4 Edit, 1 Arrival expect 0
check AMergeOfNewKeysNeedsAStatedOrder for 5 but 4 Edit, 1 Arrival expect 0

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

// A found place in two pieces (`span_runs`, N5) has one `span`. An edit made from that span is
// accepted, and the bytes between the pieces, such as the marks of a quotation, are gone.
run Limit_APlaceInPiecesLosesWhatIsBetween {
  some matched: some bytesOfFile, e: Edit, a: Accepted, between: bytesOfFile - matched {
    e.lo in matched and off/prev[e.hi] in matched
    all b: matched | off/lte[e.lo, b] and off/lt[b, e.hi]
    off/lt[e.lo, between] and off/lt[between, e.hi] and between not in kept[a]
  }
} for 5 but 4 Edit, 3 Arrival expect 1
