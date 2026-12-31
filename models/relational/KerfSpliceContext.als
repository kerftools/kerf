module KerfSpliceContext

/*
 * Executable Alloy 6 Relational Specification for Kerf 1.0 Soundness Invariants
 * (RFC 1 K3-K5, RFC 2 §5, RFC 3 §2.5 & §5, RFC 4 §4.2).
 *
 * Formalizes three load-bearing relational boundaries and calibrates each with
 * non-vacuity probes (SAT) and negative-control mutants (SAT counterexamples):
 *
 *   1. Structural Tree-Context Equality C_G(B) == C_G(B') (K4):
 *      Typed operations ReplaceNode, InsertChild, and DeleteNode preserve the
 *      hole-plugged AST spine, sibling multiset/slots, heredoc delimiters, and
 *      untouched leaf slices while forbidding silent YAML &anchor rebinding (E0505).
 *
 *   2. Non-Trivia Token-Stream Equality (K5):
 *      Full-blob non_trivia(lex_L(B_old)) == non_trivia(lex_L(B_new)) retains
 *      language-significant newlines/indents as non-trivia tokens and defeats
 *      whitespace-deletion token-fusion bugs (`x = y / *p` -> `x = y /*p`).
 *
 *   3. Hardened --root + Component-Wise O_NOFOLLOW Host Walk (K3 / H1):
 *      Walking component-by-component from root_fd with O_NOFOLLOW | O_DIRECTORY
 *      and rejecting `..` root escapes guarantees every `--in-place` write stays
 *      strictly on a regular file inside `--root`.
 */

open util/ordering[TokIdx] as tokOrd
open util/ordering[WalkStep] as stepOrd

-- ============================================================================
-- Part 1: Structural Tree-Context Preservation C_G(B) == C_G(B') (Axiom K4)
-- ============================================================================

abstract sig NodeKind {}
one sig KindRoot, KindTableOrScript, KindHeredoc, KindItem, KindScalarOrWord extends NodeKind {}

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

pred WellFormedTree[t: AstTree] {
  t.root in t.nodes
  -- Relations are scoped strictly to t.nodes.
  t.children. AstNode .ChildSlot in t.nodes
  ChildSlot.(t.nodes.(t.children)) in t.nodes
  t.kind.NodeKind = t.nodes
  all n: t.nodes | one t.kind[n]
  t.keyName.KeySym in t.nodes
  t.heredocDelim.DelimSym in t.nodes
  t.rawSlice.ByteSlice in t.nodes
  t.declaresAnchor.AnchorSym in t.nodes
  t.aliasesAnchor.AnchorSym in t.nodes
  -- Tree shape: root has no parent; every non-root node has a unique parent and slot; acyclic.
  all n: t.nodes - t.root | one p: t.nodes, s: ChildSlot | t.children[p, s] = n
  no p: t.nodes, s: ChildSlot | t.children[p, s] = t.root
  all p: t.nodes, disj s1, s2: ChildSlot |
    (some t.children[p, s1] and some t.children[p, s2]) => t.children[p, s1] != t.children[p, s2]
  no n: t.nodes | n in ReachChildren[t, n]
  -- Every node in t.nodes is reachable from t.root.
  t.nodes = t.root + ReachChildren[t, t.root]
  -- Anchor declarations are unique per symbol within a document.
  all disj n1, n2: t.nodes |
    (some t.declaresAnchor[n1] and some t.declaresAnchor[n2]) => t.declaresAnchor[n1] != t.declaresAnchor[n2]
}

fun DirectChildren[t: AstTree, p: AstNode] : set AstNode {
  ChildSlot.(t.children[p])
}

fun ChildRel[t: AstTree] : AstNode -> AstNode {
  { p, c: t.nodes | some s: ChildSlot | t.children[p, s] = c }
}

fun ReachChildren[t: AstTree, n: AstNode] : set AstNode {
  n.^(ChildRel[t])
}

fun Subtree[t: AstTree, n: AstNode] : set AstNode {
  n + ReachChildren[t, n]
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
  -- For ReplaceNode / DeleteNode: target node in pre (never root).
  targetPre: lone AstNode,
  -- For InsertChild: target container in pre and child slot opened for the hole.
  insertParentPre: lone AstNode,
  insertSlot: lone ChildSlot,
  -- For ReplaceNode / InsertChild: the single newly-parsed hole subtree root in post.
  holePost: lone AstNode,
  allowAliasRebind: one BoolFlag,
  -- Explicit context isomorphism C_G(B) -> C_G(B') on all non-hole AST nodes!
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
    -- Per-hole single-node construct fidelity:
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

pred YamlAnchorGuard[w: SpliceWitness] {
  -- E0505: If ReplaceNode or DeleteNode mutates/removes any subtree declaring &anchor,
  -- and that &anchor is referenced (or declared), refuse unless allowAliasRebind = AllowRebindTrue.
  (w.opKind in OpReplaceNode + OpDeleteNode and some (Subtree[w.pre, w.targetPre]).(w.pre.declaresAnchor))
    => w.allowAliasRebind = AllowRebindTrue
  -- Also forbid smuggling a brand-new colliding/rebound &anchor inside holePost without consent:
  (w.opKind in OpReplaceNode + OpInsertChild and some (Subtree[w.post, w.holePost]).(w.post.declaresAnchor))
    => w.allowAliasRebind = AllowRebindTrue
}

pred TreeContextPreserved[w: SpliceWitness] {
  ValidOpTyping[w]
  YamlAnchorGuard[w]

  let preCtx = PreContextNodes[w], postCtx = PostContextNodes[w] | {
    -- Bijection between pre-context C_G(B) and post-context C_G(B'):
    w.ctxIso.AstNode = preCtx
    AstNode.(w.ctxIso) = postCtx
    all n: preCtx | one w.ctxIso[n]
    all disj n1, n2: preCtx | w.ctxIso[n1] != w.ctxIso[n2]

    -- Root preservation:
    w.ctxIso[w.pre.root] = w.post.root

    -- Node-by-node structural & complement conservation across C_G[.]:
    all n: preCtx | let m = w.ctxIso[n] | {
      w.pre.kind[n] = w.post.kind[m]
      w.pre.keyName[n] = w.post.keyName[m]
      w.pre.heredocDelim[n] = w.post.heredocDelim[m]
      w.pre.rawSlice[n] = w.post.rawSlice[m]
      w.pre.declaresAnchor[n] = w.post.declaresAnchor[m]
      w.pre.aliasesAnchor[n] = w.post.aliasesAnchor[m]

      -- Exact slot-level child conservation (with numbered hole □ plugged in place!):
      all s: ChildSlot | {
        -- Case A: ReplaceNode target slot maps to holePost at the exact same parent & slot.
        (w.opKind = OpReplaceNode and w.pre.children[n, s] = w.targetPre)
          => w.post.children[m, s] = w.holePost
        -- Case B: DeleteNode target slot becomes empty in post.
        (w.opKind = OpDeleteNode and w.pre.children[n, s] = w.targetPre)
          => no w.post.children[m, s]
        -- Case C: InsertChild opens insertSlot on insertParentPre for holePost.
        (w.opKind = OpInsertChild and n = w.insertParentPre and s = w.insertSlot)
          => w.post.children[m, s] = w.holePost
        -- Case D: Every other slot across the entire AST must match identically through ctxIso!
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
}

-- Safety Property 1: TreeContextPreserved defeats sibling injection, heredoc escape,
-- and unapproved YAML &anchor alias rebinding simultaneously!
pred PostAstFreeOfInjectionAndSilentRebind[w: SpliceWitness] {
  -- 1. Exact container cardinality accounting (zero injected extra sibling keys or commands!):
  all n: PreContextNodes[w] | let m = w.ctxIso[n] | {
    (w.opKind = OpReplaceNode or (w.opKind = OpInsertChild and n != w.insertParentPre)
     or (w.opKind = OpDeleteNode and w.targetPre not in DirectChildren[w.pre, n]))
      => #DirectChildren[w.post, m] = #DirectChildren[w.pre, n]
    (w.opKind = OpInsertChild and n = w.insertParentPre)
      => #DirectChildren[w.post, m] = add[#DirectChildren[w.pre, n], 1]
    (w.opKind = OpDeleteNode and w.targetPre in DirectChildren[w.pre, n])
      => #DirectChildren[w.pre, n] = add[#DirectChildren[w.post, m], 1]
  }
  -- 2. Every enclosing heredoc ancestor keeps its exact delimiter & child structure (zero heredoc escape!):
  all h: PreContextNodes[w] | (w.pre.kind[h] = KindHeredoc) => {
    let hPost = w.ctxIso[h] |
      w.post.kind[hPost] = KindHeredoc and w.post.heredocDelim[hPost] = w.pre.heredocDelim[h]
  }
  -- 3. When allowAliasRebind = AllowRebindFalse, every *alias in PreContextNodes still resolves
  --    to the exact same unmutated &anchor value slice in post as in pre!
  w.allowAliasRebind = AllowRebindFalse => {
    all u: PreContextNodes[w], a: AnchorSym | (w.pre.aliasesAnchor[u] = a) => {
      all declPre: w.pre.nodes | (w.pre.declaresAnchor[declPre] = a) => {
        declPre in PreContextNodes[w]
        let declPost = w.ctxIso[declPre] |
          w.post.declaresAnchor[declPost] = a and w.post.rawSlice[declPost] = w.pre.rawSlice[declPre]
      }
    }
  }
}

assert TreeContextBlocksSiblingHeredocAndAnchorAttacks {
  all w: SpliceWitness | TreeContextPreserved[w] => PostAstFreeOfInjectionAndSilentRebind[w]
}

-- ============================================================================
-- Part 2: Non-Trivia Token-Stream Equality vs Byte-Class Diff Bug (Axiom K5)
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

pred ContiguousTokens[b: LexedBlob] {
  all i: TokIdx | some b.tokens[i] => (i = tokOrd/first or some b.tokens[tokOrd/prev[i]])
}

fun NonTriviaIndices[b: LexedBlob] : set TokIdx {
  { i: TokIdx | some b.tokens[i] and b.tokens[i].tclass in (CodeOrString + SignificantNlOrIndent) }
}

pred NoLexErrorOrUnknown[b: LexedBlob] {
  no i: TokIdx | some b.tokens[i] and b.tokens[i].tclass = LexErrorOrUnknown
}

-- Repaired K5: Order-preserving bijection over Non-Trivia tokens (retaining INDENT/DEDENT/ASI newlines!).
pred TokenStreamTriviaEquivalent[bOld, bNew: LexedBlob, tokMap: TokIdx -> lone TokIdx] {
  ContiguousTokens[bOld]
  ContiguousTokens[bNew]
  NoLexErrorOrUnknown[bOld]
  NoLexErrorOrUnknown[bNew]

  let ntOld = NonTriviaIndices[bOld], ntNew = NonTriviaIndices[bNew] | {
    tokMap.TokIdx = ntOld
    TokIdx.tokMap = ntNew
    all i: ntOld | one tokMap[i]
    all disj i1, i2: ntOld | tokOrd/lt[i1, i2] => tokOrd/lt[tokMap[i1], tokMap[i2]]
    all i: ntOld | let j = tokMap[i] |
      bOld.tokens[i].tclass = bNew.tokens[j].tclass and bOld.tokens[i].lexeme = bNew.tokens[j].lexeme
  }
}

-- Soundness criterion: Code/String & SignificantNl/Indent token sequences cannot silently change!
pred PreservesCodeAndSignificantBoundaries[bOld, bNew: LexedBlob] {
  #(NonTriviaIndices[bOld]) = #(NonTriviaIndices[bNew])
  #{ i: NonTriviaIndices[bOld] | bOld.tokens[i].tclass = CodeOrString }
    = #{ j: NonTriviaIndices[bNew] | bNew.tokens[j].tclass = CodeOrString }
  #{ i: NonTriviaIndices[bOld] | bOld.tokens[i].tclass = SignificantNlOrIndent }
    = #{ j: NonTriviaIndices[bNew] | bNew.tokens[j].tclass = SignificantNlOrIndent }
}

assert TokenStreamEqualitySoundOnTokenFusionAndAsi {
  all bOld, bNew: LexedBlob, m: TokIdx -> lone TokIdx |
    TokenStreamTriviaEquivalent[bOld, bNew, m] => PreservesCodeAndSignificantBoundaries[bOld, bNew]
}

-- ============================================================================
-- Part 3: Hardened --root + Component-Wise O_NOFOLLOW Host Walk (K3 / H1)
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

-- Direct directory containment edge WITHOUT traversing any symlink!
fun DirChildRel : DirEntry -> FsEntry {
  { d: DirEntry, e: FsEntry | some seg: NormalSeg | d.entries[seg] = e }
}

-- Physical entries strictly contained inside --root WITHOUT traversing any symlink!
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
  -- Steps form a non-empty prefix first .. r.lastStep; entryAt[first] starts at --root.
  r.entryAt[stepOrd/first] = FsWorld.rootDir
  no r.segAt[stepOrd/first]
  r.lastStep != stepOrd/first
  all s: WalkStep | (stepOrd/lte[s, r.lastStep] and s != stepOrd/first) => one r.segAt[s]
  all s: WalkStep | stepOrd/gt[s, r.lastStep] => (no r.segAt[s] and no r.entryAt[s])
  -- Parent pointer consistency on real directories:
  all d1, d2: DirEntry | (some seg: NormalSeg | d1.entries[seg] = d2) => d2.parentDir = d1
}

-- Hardened RFC 4 §4.2 Walk: rejects DotDot escaping --root (E0104) and enforces
-- O_NOFOLLOW | O_DIRECTORY on every intermediate step + O_NOFOLLOW RegularFile on leaf.
pred HardenedNoFollowRootWalk[r: PathResolution] {
  WellFormedWalkInput[r]
  -- host_pure::path_norm rejects any `..` segment escaping or present in normalized rel_segments:
  no s: WalkStep | r.segAt[s] = DotDotSeg

  all s: WalkStep | (stepOrd/lte[s, r.lastStep] and s != stepOrd/first) => {
    let prevEntry = r.entryAt[stepOrd/prev[s]], seg = r.segAt[s] | {
      -- Intermediate parent MUST be an actual DirEntry (O_DIRECTORY | O_NOFOLLOW refuses SymlinkEntry!):
      prevEntry in DirEntry
      seg in NormalSeg
      one prevEntry.entries[seg]
      r.entryAt[s] = prevEntry.entries[seg]
      -- Intermediate steps (< lastStep) must resolve to a real DirEntry; final leaf to RegularFile!
      stepOrd/lt[s, r.lastStep] => r.entryAt[s] in DirEntry
      s = r.lastStep => r.entryAt[s] in RegularFile
    }
  }
}

assert HardenedWalkNeverEscapesRootOrFollowsSymlink {
  all r: PathResolution | HardenedNoFollowRootWalk[r] => {
    let leaf = r.entryAt[r.lastStep] |
      leaf in RegularFile and leaf in InsideRootEntries
  }
}

-- ============================================================================
-- Non-Vacuity Probes (MUST be SAT!)
-- ============================================================================

run ProbeValidReplaceInsertAndDelete {
  some disj wRep, wIns, wDel: SpliceWitness | {
    wRep.opKind = OpReplaceNode and TreeContextPreserved[wRep]
    wIns.opKind = OpInsertChild and TreeContextPreserved[wIns]
    wDel.opKind = OpDeleteNode and TreeContextPreserved[wDel]
  }
} for 4 but 5 AstNode, 4 AstTree, 3 SpliceWitness, 2 ChildSlot, 1 KeySym, 1 DelimSym, 2 ByteSlice, 1 AnchorSym, 0 LexedBlob, 0 LexToken, 1 FsEntry, 0 PathResolution expect 1

run ProbeValidTriviaClassificationAndRootWalk {
  some disj b1, b2: LexedBlob, m: TokIdx -> lone TokIdx, r: PathResolution | {
    b1.tokens != b2.tokens
    some i: TokIdx | some b2.tokens[i] and b2.tokens[i].tclass = CommentTrivia
    TokenStreamTriviaEquivalent[b1, b2, m]
    HardenedNoFollowRootWalk[r]
    r.lastStep != stepOrd/next[stepOrd/first]
  }
} for 4 but 0 AstTree, 0 AstNode, 0 SpliceWitness, 2 LexedBlob, 1 PathResolution expect 1

-- ============================================================================
-- Deliberate Negative-Control Mutants (MUST be SAT / Find Counterexamples!)
-- ============================================================================

-- Mutant 1 (K4 Bug): Omits YamlAnchorGuard (allowing silent &anchor mutation while
-- allowAliasRebind = AllowRebindFalse even when an untouched *alias references it!).
pred WeakTreeContextWithoutAnchorGuard[w: SpliceWitness] {
  ValidOpTyping[w]
  let preCtx = PreContextNodes[w], postCtx = PostContextNodes[w] | {
    w.ctxIso.AstNode = preCtx
    AstNode.(w.ctxIso) = postCtx
    all n: preCtx | one w.ctxIso[n]
    all disj n1, n2: preCtx | w.ctxIso[n1] != w.ctxIso[n2]
    w.ctxIso[w.pre.root] = w.post.root
    all n: preCtx | let m = w.ctxIso[n] | {
      w.pre.kind[n] = w.post.kind[m]
      w.pre.aliasesAnchor[n] = w.post.aliasesAnchor[m]
      w.pre.declaresAnchor[n] = w.post.declaresAnchor[m]
      w.pre.rawSlice[n] = w.post.rawSlice[m]
    }
  }
}

assert Mutant_OmittingAnchorGuardAllowsSilentAliasRebind {
  all w: SpliceWitness | WeakTreeContextWithoutAnchorGuard[w] => PostAstFreeOfInjectionAndSilentRebind[w]
}

-- Mutant 2 (K5 Bug — slash-star token fusion & JS ASI newline):
-- Pretends a change is non-semantic whenever `bOld` merely deleted an `InsignificantWs`
-- token (e.g., the space between `/` and `*p`), even though `*p` fused into `CommentTrivia`!
pred BrokenWhitespaceDeletionDiff[bOld, bNew: LexedBlob] {
  ContiguousTokens[bOld]
  ContiguousTokens[bNew]
  NoLexErrorOrUnknown[bOld]
  NoLexErrorOrUnknown[bNew]
  -- At least one whitespace token existed in bOld (deleted at the byte level),
  -- and bNew contains a comment token (`/*p ...`) that swallowed a former code token!
  some i: TokIdx | some bOld.tokens[i] and bOld.tokens[i].tclass = InsignificantWs
  some j: TokIdx | some bNew.tokens[j] and bNew.tokens[j].tclass = CommentTrivia
}

assert Mutant_ByteClassWhitespaceDeletionPreservesCodeTokens {
  all bOld, bNew: LexedBlob |
    BrokenWhitespaceDeletionDiff[bOld, bNew] => PreservesCodeAndSignificantBoundaries[bOld, bNew]
}

-- Mutant 3 (K3 Host Bug — Leaf-Only O_NOFOLLOW):
-- Checks `RegularFile` (O_NOFOLLOW) ONLY on the final basename while allowing intermediate
-- parent directory components to follow a `SymlinkEntry.linkTarget` outside `--root`!
pred VulnerableLeafOnlyNoFollowWalk[r: PathResolution] {
  WellFormedWalkInput[r]
  no s: WalkStep | r.segAt[s] = DotDotSeg
  all s: WalkStep | (stepOrd/lte[s, r.lastStep] and s != stepOrd/first) => {
    let prevEntry = r.entryAt[stepOrd/prev[s]], seg = r.segAt[s] | {
      seg in NormalSeg
      -- BUG: If prevEntry was a SymlinkEntry pointing to an external DirEntry, follow linkTarget!
      let effDir = (prevEntry in SymlinkEntry => prevEntry.linkTarget else prevEntry) | {
        effDir in DirEntry
        one effDir.entries[seg]
        r.entryAt[s] = effDir.entries[seg]
      }
      s = r.lastStep => r.entryAt[s] in RegularFile
    }
  }
}

assert Mutant_LeafOnlyNoFollowStaysInsideRoot {
  all r: PathResolution | VulnerableLeafOnlyNoFollowWalk[r] => {
    let leaf = r.entryAt[r.lastStep] |
      leaf in RegularFile and leaf in InsideRootEntries
  }
}

-- ============================================================================
-- Execute All 3 Passing Assertions, 2 Probes, and 3 Counterexample Mutants
-- ============================================================================

check TreeContextBlocksSiblingHeredocAndAnchorAttacks
  for 5 but 1 SpliceWitness, 2 AstTree, 3 ChildSlot, 2 KeySym, 2 DelimSym, 2 ByteSlice, 2 AnchorSym, 0 LexedBlob, 0 LexToken, 1 FsEntry, 0 PathResolution expect 0

check TokenStreamEqualitySoundOnTokenFusionAndAsi
  for 5 but 2 LexedBlob, 0 AstTree, 0 AstNode, 0 SpliceWitness, 1 FsEntry, 0 PathResolution expect 0

check HardenedWalkNeverEscapesRootOrFollowsSymlink
  for 5 but 1 PathResolution, 0 AstTree, 0 AstNode, 0 SpliceWitness, 0 LexedBlob, 0 LexToken expect 0

check Mutant_OmittingAnchorGuardAllowsSilentAliasRebind
  for 4 but 1 SpliceWitness, 2 AstTree, 2 ChildSlot, 0 LexedBlob, 0 LexToken, 1 FsEntry, 0 PathResolution expect 1

check Mutant_ByteClassWhitespaceDeletionPreservesCodeTokens
  for 4 but 2 LexedBlob, 0 AstTree, 0 AstNode, 0 SpliceWitness, 1 FsEntry, 0 PathResolution expect 1

check Mutant_LeafOnlyNoFollowStaysInsideRoot
  for 4 but 1 PathResolution, 0 AstTree, 0 AstNode, 0 SpliceWitness, 0 LexedBlob, 0 LexToken expect 1
