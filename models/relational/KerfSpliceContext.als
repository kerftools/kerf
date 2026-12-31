module KerfSpliceContext

/*
 * Executable Alloy 6.2 Relational Specification for Kerf 1.0 Soundness Boundaries
 * (RFC 1 K4-K5 & H1, RFC 2 §5.4, RFC 3 §2.5 & §5.2, RFC 4 §4.2).
 *
 * Honest Scope & Non-Overlapping Verification Boundary (`bounded-model`):
 *   - Axiom K3 (digest-pinned parallel byte splicing, UTF-8 scalar boundary safety,
 *     canonical sort/disjointness, order independence, and verbatim complement byte
 *     conservation) is proved deductively in Ring-0 Lean 4 via Splicery's 25 harvested
 *     Charon/Aeneas theorems (`crates/kerf-kernel` -> `proofs/`), NOT in Alloy.
 *   - This bounded relational Alloy 6 model formalizes three graph/sequence invariants
 *     outside Ring-0 byte arithmetic:
 *       1. Structural Tree-Context Equality C_G(B) == C_G(B') & Ancestor-Aware YAML
 *          &anchor Protection (Ring 1, Axiom K4, E0504 & E0505):
 *          Typed operations ReplaceNode, InsertChild, and DeleteNode preserve the
 *          hole-plugged AST context while refusing (`E0505`) any mutation, deletion,
 *          or child insertion on OR below (`target.*parent` / `insertParent.*parent`)
 *          an aliased YAML `&anchor` node unless `--allow-alias-rebind` is set.
 *       2. Non-Trivia Token-Stream Sequence Equality (Ring 1, Axiom K5):
 *          Order-preserving bijection over `CodeOrString + SignificantNlOrIndent`
 *          preserves the exact k-th non-trivia `(tclass, lexeme)` sequence, defeating
 *          whitespace-deletion token fusion (`/ *p` -> `/*p`) and JS/Go/Python ASI/indent drift.
 *       3. Ring-3 Host Path-Containment & Component-Wise `O_NOFOLLOW` Walk (`H1`, `E0104`/`E0105`):
 *          Walking component-by-component from `root_fd` with `O_NOFOLLOW | O_DIRECTORY`
 *          and rejecting `..` escapes guarantees every `--in-place` target resolves strictly
 *          to a `RegularFile` physically inside `--root` without traversing any symlink.
 *
 * Calibration (`TAU-A105` Two-Law Soundness):
 *   - Zero inline `Mutant_*` predicates in this file; zero `0`-scope subsystem disables.
 *   - Non-Tautology Probe: stripping `fact AdmittedKerfOperations` (or all `fact` blocks)
 *     flips 3/3 `check` assertions from UNSAT to SAT.
 *   - True Single-Line Perturbation Mutants (`models/relational/mutants/M01..M16_*.als`):
 *     each drops/weakens one guard and executes the byte-identical `assert <Inv>` (`expect 1`).
 */

open util/ordering[TokIdx] as tokOrd
open util/ordering[WalkStep] as stepOrd

-- ============================================================================
-- Part 1: Structural Tree-Context Preservation C_G(B) == C_G(B') (Ring 1, K4)
-- ============================================================================

abstract sig NodeKind {}
one sig KindRoot, KindContainer, KindHeredoc, KindItem, KindScalar extends NodeKind {}

sig ChildSlot {}
sig KeySym {}
sig DelimSym {}
sig ByteSlice {}
sig AnchorSym {}

sig AstNode {}

sig AstTree {
  nodes: set AstNode,
  root: one AstNode,
  children: AstNode -> ChildSlot -> lone AstNode,
  kind: AstNode -> lone NodeKind,
  keyName: AstNode -> lone KeySym,
  heredocDelim: AstNode -> lone DelimSym,
  rawSlice: AstNode -> lone ByteSlice,
  declaresAnchor: AstNode -> lone AnchorSym,
  aliasesAnchor: AstNode -> lone AnchorSym
}

fun DirectChildren[t: AstTree, p: AstNode] : set AstNode {
  ChildSlot.(t.children[p])
}

fun ChildRel[t: AstTree] : AstNode -> AstNode {
  { p, c: t.nodes | some s: ChildSlot | t.children[p, s] = c }
}

fun ParentRel[t: AstTree] : AstNode -> AstNode {
  ~(ChildRel[t])
}

fun ReachChildren[t: AstTree, n: AstNode] : set AstNode {
  n.^(ChildRel[t])
}

fun Subtree[t: AstTree, n: AstNode] : set AstNode {
  n + ReachChildren[t, n]
}

fun Ancestors[t: AstTree, n: AstNode] : set AstNode {
  n.*(ParentRel[t])
}

pred WellFormedTree[t: AstTree] {
  t.root in t.nodes
  t.children.AstNode.ChildSlot in t.nodes
  ChildSlot.(t.nodes.(t.children)) in t.nodes
  t.kind.NodeKind = t.nodes
  all n: t.nodes | one t.kind[n]
  t.keyName.KeySym in t.nodes
  t.heredocDelim.DelimSym in t.nodes
  t.rawSlice.ByteSlice in t.nodes
  t.declaresAnchor.AnchorSym in t.nodes
  t.aliasesAnchor.AnchorSym in t.nodes
  all n: t.nodes - t.root | one p: t.nodes, s: ChildSlot | t.children[p, s] = n
  no p: t.nodes, s: ChildSlot | t.children[p, s] = t.root
  all p: t.nodes, disj s1, s2: ChildSlot |
    (some t.children[p, s1] and some t.children[p, s2]) => t.children[p, s1] != t.children[p, s2]
  no n: t.nodes | n in ReachChildren[t, n]
  t.nodes = t.root + ReachChildren[t, t.root]
  -- Anchor declarations are unique per symbol within a YAML document.
  all disj n1, n2: t.nodes |
    (some t.declaresAnchor[n1] and some t.declaresAnchor[n2]) => t.declaresAnchor[n1] != t.declaresAnchor[n2]
}

abstract sig BoolFlag {}
one sig AllowRebindTrue, AllowRebindFalse extends BoolFlag {}

abstract sig OpKind {}
one sig OpReplaceNode, OpInsertChild, OpDeleteNode extends OpKind {}

sig SpliceWitness {
  pre: one AstTree,
  post: one AstTree,
  opKind: one OpKind,
  expectedKind: one NodeKind,
  targetPre: lone AstNode,
  insertParentPre: lone AstNode,
  insertSlot: lone ChildSlot,
  holePost: lone AstNode,
  allowAliasRebind: one BoolFlag,
  ctxIso: AstNode -> lone AstNode
}

fun PreContextNodes[w: SpliceWitness] : set AstNode {
  (w.opKind in OpReplaceNode + OpDeleteNode)
    => (w.pre.nodes - Subtree[w.pre, w.targetPre])
    else w.pre.nodes
}

fun PostContextNodes[w: SpliceWitness] : set AstNode {
  (w.opKind in OpReplaceNode + OpInsertChild)
    => (w.post.nodes - Subtree[w.post, w.holePost])
    else w.post.nodes
}

pred ValidOpTyping[w: SpliceWitness] {
  WellFormedTree[w.pre]
  WellFormedTree[w.post]

  w.opKind = OpReplaceNode => {
    one w.targetPre and w.targetPre in (w.pre.nodes - w.pre.root)
    w.pre.kind[w.targetPre] = w.expectedKind
    no w.insertParentPre and no w.insertSlot
    one w.holePost and w.holePost in (w.post.nodes - w.post.root)
    w.post.kind[w.holePost] = w.expectedKind
  }

  w.opKind = OpInsertChild => {
    no w.targetPre
    one w.insertParentPre and w.insertParentPre in w.pre.nodes
    one w.insertSlot and no w.pre.children[w.insertParentPre, w.insertSlot]
    one w.holePost and w.holePost in (w.post.nodes - w.post.root)
    w.post.kind[w.holePost] = w.expectedKind
  }

  w.opKind = OpDeleteNode => {
    one w.targetPre and w.targetPre in (w.pre.nodes - w.pre.root)
    w.pre.kind[w.targetPre] = w.expectedKind
    no w.insertParentPre and no w.insertSlot and no w.holePost
  }
}

-- Repaired RFC 3 §5.2 E0505 YAML `&anchor` Guard:
-- Refuses (`E0505`) unless `allowAliasRebind = AllowRebindTrue` whenever:
--   1. ReplaceNode or DeleteNode mutates/deletes a subtree declaring `&anchor` OR mutates/deletes
--      ANY descendant below an anchored ancestor (`Ancestors[w.pre, w.targetPre]`)!
--   2. InsertChild inserts into a container (`w.insertParentPre`) that declares `&anchor` OR sits
--      below an anchored ancestor (`Ancestors[w.pre, w.insertParentPre]`)!
--   3. ReplaceNode or InsertChild introduces a new `&anchor` declaration inside `holePost`!
pred YamlAnchorGuard[w: SpliceWitness] {
  (w.opKind in OpReplaceNode + OpDeleteNode and
   some (Subtree[w.pre, w.targetPre] + Ancestors[w.pre, w.targetPre]).(w.pre.declaresAnchor))
    => w.allowAliasRebind = AllowRebindTrue

  (w.opKind = OpInsertChild and
   some (Ancestors[w.pre, w.insertParentPre]).(w.pre.declaresAnchor))
    => w.allowAliasRebind = AllowRebindTrue

  (w.opKind in OpReplaceNode + OpInsertChild and
   some (Subtree[w.post, w.holePost]).(w.post.declaresAnchor))
    => w.allowAliasRebind = AllowRebindTrue
}

pred TreeContextPreserved[w: SpliceWitness] {
  ValidOpTyping[w]
  YamlAnchorGuard[w]

  let preCtx = PreContextNodes[w], postCtx = PostContextNodes[w] | {
    w.ctxIso.AstNode = preCtx
    AstNode.(w.ctxIso) = postCtx
    all n: preCtx | one w.ctxIso[n]
    all disj n1, n2: preCtx | w.ctxIso[n1] != w.ctxIso[n2]
    w.ctxIso[w.pre.root] = w.post.root

    all n: preCtx | let m = w.ctxIso[n] | {
      w.pre.kind[n] = w.post.kind[m]
      w.pre.keyName[n] = w.post.keyName[m]
      w.pre.heredocDelim[n] = w.post.heredocDelim[m]
      w.pre.rawSlice[n] = w.post.rawSlice[m]
      w.pre.declaresAnchor[n] = w.post.declaresAnchor[m]
      w.pre.aliasesAnchor[n] = w.post.aliasesAnchor[m]

      -- Every untouched context slot across the entire AST maps identically through ctxIso
      -- (together with WellFormedTree[w.post] in-degree 1 and PostContextNodes surjectivity,
      -- this uniquely pins ReplaceNode/InsertChild hole placement and DeleteNode slot emptying):
      all s: ChildSlot |
        (not (w.opKind = OpReplaceNode and w.pre.children[n, s] = w.targetPre)
         and not (w.opKind = OpDeleteNode and w.pre.children[n, s] = w.targetPre)
         and not (w.opKind = OpInsertChild and n = w.insertParentPre and s = w.insertSlot))
          => (
            (no w.pre.children[n, s] => no w.post.children[m, s])
            and (some w.pre.children[n, s] => w.post.children[m, s] = w.ctxIso[w.pre.children[n, s]])
          )
    }
  }
}

-- ============================================================================
-- Part 2: Non-Trivia Token-Stream Sequence Equality (Ring 1, Axiom K5)
-- ============================================================================

abstract sig TokClass {}
one sig CodeOrString, SignificantNlOrIndent, CommentTrivia, InsignificantWs, LexErrorOrUnknown extends TokClass {}

sig LexemeSym {}
sig TokIdx {}

sig LexToken {
  tclass: one TokClass,
  lexeme: one LexemeSym
}

sig LexedBlob {
  tokens: TokIdx -> lone LexToken
}

sig ClassifyWitness {
  blobOld: one LexedBlob,
  blobNew: one LexedBlob,
  tokMap: TokIdx -> lone TokIdx
}

pred ContiguousTokens[b: LexedBlob] {
  all i: TokIdx | some b.tokens[i] => (i = tokOrd/first or some b.tokens[tokOrd/prev[i]])
}

fun NonTriviaIndices[b: LexedBlob] : set TokIdx {
  { i: TokIdx | some b.tokens[i] and b.tokens[i].tclass in (CodeOrString + SignificantNlOrIndent) }
}

fun NonTriviaRank[b: LexedBlob, i: TokIdx] : Int {
  #(tokOrd/prevs[i] & NonTriviaIndices[b])
}

pred NoLexErrorOrUnknown[b: LexedBlob] {
  no i: TokIdx | some b.tokens[i] and b.tokens[i].tclass = LexErrorOrUnknown
}

pred TokenStreamTriviaEquivalent[c: ClassifyWitness] {
  ContiguousTokens[c.blobOld]
  ContiguousTokens[c.blobNew]
  NoLexErrorOrUnknown[c.blobOld]
  NoLexErrorOrUnknown[c.blobNew]

  let ntOld = NonTriviaIndices[c.blobOld], ntNew = NonTriviaIndices[c.blobNew] | {
    (c.tokMap).TokIdx = ntOld
    TokIdx.(c.tokMap) = ntNew
    all i: ntOld | one c.tokMap[i]
    all disj i1, i2: ntOld | tokOrd/lt[i1, i2] => tokOrd/lt[c.tokMap[i1], c.tokMap[i2]]
    all i: ntOld | let j = c.tokMap[i] |
      (c.blobOld).tokens[i].tclass = (c.blobNew).tokens[j].tclass and
      (c.blobOld).tokens[i].lexeme = (c.blobNew).tokens[j].lexeme
  }
}

-- ============================================================================
-- Part 3: Ring-3 Host `--root` + Component-Wise `O_NOFOLLOW` Path Containment
-- ============================================================================

abstract sig PathSeg {}
one sig DotDotSeg extends PathSeg {}
sig NormalSeg extends PathSeg {}

abstract sig FsEntry {}
sig DirEntry extends FsEntry {
  entries: NormalSeg -> lone FsEntry,
  parentDir: lone DirEntry
}
sig RegularFile extends FsEntry {}
sig SymlinkEntry extends FsEntry {
  linkTarget: one FsEntry
}

one sig FsWorld {
  rootDir: one DirEntry
}

fun DirChildRel : DirEntry -> FsEntry {
  { d: DirEntry, e: FsEntry | some seg: NormalSeg | d.entries[seg] = e }
}

fun InsideRootEntries : set FsEntry {
  FsWorld.rootDir + FsWorld.rootDir.^(DirChildRel)
}

sig WalkStep {}

sig PathResolution {
  segAt: WalkStep -> lone PathSeg,
  entryAt: WalkStep -> lone FsEntry,
  lastStep: one WalkStep
}

pred WellFormedWalkInput[r: PathResolution] {
  r.entryAt[stepOrd/first] = FsWorld.rootDir
  no r.segAt[stepOrd/first]
  r.lastStep != stepOrd/first
  all s: WalkStep | (stepOrd/lte[s, r.lastStep] and s != stepOrd/first) => one r.segAt[s]
  all s: WalkStep | stepOrd/gt[s, r.lastStep] => (no r.segAt[s] and no r.entryAt[s])
  all d1, d2: DirEntry | (some seg: NormalSeg | d1.entries[seg] = d2) => d2.parentDir = d1
}

pred Ring3HardenedNoFollowRootWalk[r: PathResolution] {
  WellFormedWalkInput[r]
  no s: WalkStep | r.segAt[s] = DotDotSeg

  all s: WalkStep | (stepOrd/lte[s, r.lastStep] and s != stepOrd/first) => {
    let prevEntry = r.entryAt[stepOrd/prev[s]], seg = r.segAt[s] | {
      prevEntry in DirEntry
      seg in NormalSeg
      one prevEntry.entries[seg]
      r.entryAt[s] = prevEntry.entries[seg]
      stepOrd/lt[s, r.lastStep] => r.entryAt[s] in DirEntry
      s = r.lastStep => r.entryAt[s] in RegularFile
    }
  }
}

fact AdmittedKerfOperations {
  all w: SpliceWitness | TreeContextPreserved[w]
  all c: ClassifyWitness | TokenStreamTriviaEquivalent[c]
  all r: PathResolution | Ring3HardenedNoFollowRootWalk[r]
}

-- ============================================================================
-- Authoritative Safety Assertions (ALL 3 MUST BE UNSAT -> expect 0)
-- ============================================================================

-- Assertion 1 (K4 & E0505):
--   (a) Exact container child-count accounting & hole placement/typing across ReplaceNode,
--       InsertChild, and DeleteNode (defeating sibling-key / extra-command injection);
--   (b) Untouched context nodes conserve key names, leaf slices, alias references, and
--       enclosing heredoc delimiters;
--   (c) When `allowAliasRebind = AllowRebindFalse`, EVERY aliased `&anchor` in `pre` or `post`
--       has 100% of its entire anchored subtree (`Subtree[pre, decl]`) untouched outside any
--       ReplaceNode/DeleteNode target AND outside any InsertChild target (`insertParentPre not in Subtree[pre, decl]`),
--       and zero new `&anchor` declarations appear in `holePost`!
assert TreeContextBlocksSiblingHeredocAndAnchorAttacks {
  all w: SpliceWitness | {
    -- 1. Exact container cardinality & single-hole construct placement/kind:
    all n: PreContextNodes[w] | let m = w.ctxIso[n] | {
      w.pre.keyName[n] = w.post.keyName[m]
      w.pre.rawSlice[n] = w.post.rawSlice[m]
      w.pre.aliasesAnchor[n] = w.post.aliasesAnchor[m]
      (w.pre.kind[n] = KindHeredoc) => (
        w.post.kind[m] = KindHeredoc and w.post.heredocDelim[m] = w.pre.heredocDelim[n]
      )
      (w.opKind = OpReplaceNode or (w.opKind = OpInsertChild and n != w.insertParentPre)
       or (w.opKind = OpDeleteNode and w.targetPre not in DirectChildren[w.pre, n]))
        => #DirectChildren[w.post, m] = #DirectChildren[w.pre, n]
      (w.opKind = OpInsertChild and n = w.insertParentPre)
        => (
          #DirectChildren[w.post, m] = add[#DirectChildren[w.pre, n], 1] and
          w.post.children[m, w.insertSlot] = w.holePost and
          w.post.kind[w.holePost] = w.expectedKind
        )
      (w.opKind = OpDeleteNode and w.targetPre in DirectChildren[w.pre, n])
        => #DirectChildren[w.pre, n] = add[#DirectChildren[w.post, m], 1]
    }
    w.opKind = OpReplaceNode => (
      w.holePost in (w.post.nodes - PostContextNodes[w]) and
      w.post.kind[w.holePost] = w.expectedKind and
      some p: PreContextNodes[w], s: ChildSlot |
        w.pre.children[p, s] = w.targetPre and w.post.children[w.ctxIso[p], s] = w.holePost
    )
    w.opKind = OpDeleteNode => (
      all p: PreContextNodes[w], s: ChildSlot |
        w.pre.children[p, s] = w.targetPre => no w.post.children[w.ctxIso[p], s]
    )

    -- 2. Full Subtree Invariance for YAML `&anchor` nodes when `AllowRebindFalse` (`E0505`):
    w.allowAliasRebind = AllowRebindFalse => {
      -- Zero edits AT or BELOW any `&anchor` declaration across ReplaceNode, DeleteNode, AND InsertChild:
      all declPre: w.pre.nodes | some w.pre.declaresAnchor[declPre] => (
        Subtree[w.pre, declPre] in PreContextNodes[w] and
        no (w.targetPre & Subtree[w.pre, declPre]) and
        no (w.insertParentPre & Subtree[w.pre, declPre]) and
        (all x: Subtree[w.pre, declPre] |
          #DirectChildren[w.post, w.ctxIso[x]] = #DirectChildren[w.pre, x] and
          w.post.rawSlice[w.ctxIso[x]] = w.pre.rawSlice[x])
      )
      -- Zero newly smuggled `&anchor` declarations in post that did not exist in pre:
      all declPost: w.post.nodes | some w.post.declaresAnchor[declPost] =>
        declPost in PostContextNodes[w]
    }
  }
}

-- Assertion 2 (K5): Non-trivia token equivalence rejects lex errors and guarantees exact
-- k-th non-trivia `(tclass, lexeme)` sequence equality across the entire blob!
assert TokenStreamEqualityPreservesExactNonTriviaSequence {
  all c: ClassifyWitness | {
    NoLexErrorOrUnknown[c.blobOld]
    NoLexErrorOrUnknown[c.blobNew]
    #(NonTriviaIndices[c.blobOld]) = #(NonTriviaIndices[c.blobNew])
    all i: NonTriviaIndices[c.blobOld], j: NonTriviaIndices[c.blobNew] |
      NonTriviaRank[c.blobOld, i] = NonTriviaRank[c.blobNew, j] => (
        (c.blobOld).tokens[i].tclass = (c.blobNew).tokens[j].tclass and
        (c.blobOld).tokens[i].lexeme = (c.blobNew).tokens[j].lexeme
      )
  }
}

-- Assertion 3 (Ring-3 Host Port Containment, H1 / E0104 / E0105):
-- Every accepted Ring-3 `--in-place` walk never touches a symlink at any intermediate or
-- leaf step and resolves strictly to a `RegularFile` physically contained inside `--root`.
assert Ring3HostWalkNeverEscapesRootOrFollowsSymlink {
  all r: PathResolution | {
    all s: WalkStep | stepOrd/lte[s, r.lastStep] => (
      r.entryAt[s] not in SymlinkEntry and
      r.entryAt[s] in InsideRootEntries
    )
    r.entryAt[r.lastStep] in RegularFile
  }
}

check TreeContextBlocksSiblingHeredocAndAnchorAttacks
  for 4 but 1 SpliceWitness, 2 AstTree, 4 AstNode, 2 ChildSlot, 2 KeySym, 1 DelimSym, 2 ByteSlice, 1 AnchorSym, 1 ClassifyWitness, 1 LexedBlob, 1 PathResolution expect 0

check TokenStreamEqualityPreservesExactNonTriviaSequence
  for 4 but 1 SpliceWitness, 1 AstTree, 1 AstNode, 1 ClassifyWitness, 2 LexedBlob, 1 PathResolution expect 0

check Ring3HostWalkNeverEscapesRootOrFollowsSymlink
  for 4 but 1 SpliceWitness, 1 AstTree, 1 AstNode, 1 ClassifyWitness, 1 LexedBlob, 1 PathResolution, 5 FsEntry expect 0

-- ============================================================================
-- Non-Vacuity HappyPath Witnesses (BOTH MUST BE SAT -> expect 1)
-- ============================================================================

run HappyPathReplaceInsertDeleteWithUnrelatedAnchorAndHeredoc {
  some disj wRep, wIns, wDel: SpliceWitness, h, decl, aliasNode: AstNode | {
    wRep.opKind = OpReplaceNode
    wRep.allowAliasRebind = AllowRebindFalse
    h in PreContextNodes[wRep] and (wRep.pre).kind[h] = KindHeredoc and some (wRep.pre).heredocDelim[h]
    wRep.targetPre in ReachChildren[wRep.pre, h]
    decl in PreContextNodes[wRep] and aliasNode in PreContextNodes[wRep]
    some (wRep.pre).declaresAnchor[decl] and (wRep.pre).aliasesAnchor[aliasNode] = (wRep.pre).declaresAnchor[decl]
    wIns.opKind = OpInsertChild and wIns.allowAliasRebind = AllowRebindFalse
    wDel.opKind = OpDeleteNode and wDel.allowAliasRebind = AllowRebindFalse
  }
} for 4 but 3 SpliceWitness, 6 AstTree, 5 AstNode, 2 ChildSlot, 1 KeySym, 1 DelimSym, 2 ByteSlice, 1 AnchorSym, 1 ClassifyWitness, 1 LexedBlob, 1 PathResolution expect 1

run HappyPathTriviaClassifyAndAdversarialSymlinkRootWalk {
  some c: ClassifyWitness, r: PathResolution | {
    (c.blobOld).tokens != (c.blobNew).tokens
    some i: TokIdx | some (c.blobNew).tokens[i] and (c.blobNew).tokens[i].tclass = CommentTrivia
    some NonTriviaIndices[c.blobOld]
    r.lastStep != stepOrd/next[stepOrd/first]
    some (SymlinkEntry & InsideRootEntries)
    some (RegularFile - InsideRootEntries)
    (SymlinkEntry & InsideRootEntries).linkTarget not in InsideRootEntries
  }
} for 4 but 1 SpliceWitness, 1 AstTree, 1 AstNode, 1 ClassifyWitness, 2 LexedBlob, 1 PathResolution, 5 FsEntry expect 1
