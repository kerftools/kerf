# Decision brief: kerf

The world charter written from this brief was accepted by the owner on 1 January 2027; the brief itself has not been signed separately.

Status: draft, unsigned. No section records an answer of the owner.

Sections 1, 2, 3 and 5 are meant to hold the owner's words. Until the owner gives them, they quote this project's documents, and the gaps are questions in section 7. Each question has a proposed answer; a proposal is not an answer.

## 1. The problem

- Who has it: not stated (Q1). The nearest is a list of callers, coding agents and "CI obligation gates" (`docs/rfcs/2026-12-31-model-and-completeness-basis.md:34`).
- How often, and at what cost: not stated (Q1).
- What goes wrong today, in the README's words (`README.md:10-13`): tools "break at one of two physical extremes". Line patterns "match tokens inside fenced code blocks when aiming for Markdown prose". Reading a file into a value tree and writing it back "clobbers inline `# comments`, blank lines, key order, quote styles".
- Evidence against that text: `yq`'s own README says it "Keeps yaml formatting and comments when updating (though there are issues with whitespace)". `[read]`

## 2. Tasks to be served

Chosen by an agent from the project's documents; none has the owner as its source yet (Q2).

| T | Task | Source |
|---|---|---|
| T1 | A person or agent changes one value in a configuration file and keeps every comment and blank line | workflows `T09`, `T12`, `T13`, same file, lines 177-181 |
| T2 | An agent rewords a passage of prose and leaves the code examples alone | `T18`, line 186 |
| T3 | A person reads many edits to many files as one patch before any is applied | `T22`, line 190; `T19` in Haft's `docs/basis/tasks.toml` |
| T4 | A person adds a few settings from one file to another | `T21`, line 189 |
| T5 | A person hands the citation marks found in documents to the project's ledger | `T17`, line 185 |
| T6 | A person in the editor sends selected text through a tool and gets changed text back | Strop `docs/rfcs/2026-12-31-first-principles-model-axioms-and-basis.md:58` |
| T7 | A person learns whether a change touched only formatting and comments | `T15`, `T16`, lines 183-184 |

## 3. Non-goals

Quoted from `README.md:91-94`:

- No "Unstructured Bytes + Output Schema → Values" magic.
- "never makes network calls, never spawns child tools, never reads clocks".
- "NO custom query DSL or interactive TUI".
- "NO backtracking regexes or PEGs".

## 4. What exists already

| Alternative | For T1 to T7 | Where it falls short |
|---|---|---|
| `toml_edit`, a Rust library | T1, T4 for TOML: edits "while preserving comments, spaces and relative order of items" (docs.rs, 0.25.22) `[read]` | TOML only; it does not keep the order of dotted keys or a missing last newline `[read]`. It takes no set of edits tied to a file's hash `[inferred]` |
| `yq` | T1 for YAML (section 1) `[read]` | its README: it "does not handle all scenarios" `[read]` |
| An agent's own text replacement, such as Haft's `patch` | T1, T2: refuses if the old text is gone (Haft `docs/rfcs/2026-12-31-providers-transcript-and-runtime.md:104`) `[read]` | does not know prose from code `[inferred]` |
| `git diff`, `git apply` | T3 `[inferred]` | nothing ties a patch to a whole-file hash `[inferred]` |
| Splicery | T2, T3: previews edits to one file; "never writes to disk" (its `README.md:18`) `[read]` | its own recipe language; one file at a time `[read]` |

Cheapest step that would serve the tasks: try T1 and T2 with these (Q3).

## 5. What would cancel this

Not stated in any document (Q4).

## 6. Effort before looking again

Not stated (Q7).

## 7. Questions to the owner

Questions marked "contested" have evidence against the proposal that deserves its own answer.

**Q1. Who is the first user, and when did the lack of this last cost something?**
(a) The coding agents the owner runs, when they edit files. (b) The owner, at the shell. (c) The sibling tools only.
Proposed: a. The documents name coding agents first among the callers.
Against: no document names a real episode. Only the owner can supply one, and without it the brief has no problem.

**Q2 (contested). Are T1 to T7 the tasks, and which come first?**
(a) All seven, with T1 and T2 first, for TOML, JSON and Markdown. (b) T1 and T2 only. (c) All 24 workflows and all five formats.
Proposed: a. T1 and T2 happen without any sibling; T5, T6 and T7 wait for one.
Against: T1 for TOML is where a maintained library already does the work. T5 and T7 have no reader in Tally today (ledger rows C1 and C3).

**Q3 (contested). Which measurable benefit is this for, and what is the smallest pilot that would show it?**
(a) Fewer damaged or repeated edits. Pilot: 20 past edits from the owner's repositories, each done twice by an agent, once with its usual tools and once through Splicery's existing preview. Count bytes changed that nobody asked for, retries, edits lost to another writer, and minutes. (b) The same pilot with a throwaway script over `toml_edit`. (c) Less time only.
Proposed: a. It needs no new code. No first verb is built before its pilot is named here.
Against: this was tried. Seven pilots of the evidence, check and edit flow, Splicery among them, "found no measurable benefit over ordinary tools with good notes" (Writfold `docs/writfold/mission.md:36-38`), and Writfold removed its Splicery edit command (#54). Splicery's recipe language is also not what Kerf would offer, so a poor result could be the language's fault.

**Q4. What would cancel or shrink this?**
(a) The pilot shows no fewer damaged or repeated edits: stop. If only TOML edits gain, shrink to a wrapper over `toml_edit`. (b) Nothing; build and see. (c) A date.
Proposed: a. It can be seen to have happened.
Against: 20 edits are few. Damage that is rare and costly would not show.

**Q5. What happens to the parts of Writfold and Splicery that this overlaps?**
(a) Kerf runs beside them until its pilot shows the benefit; retiring anything is a separate decision of the owner, made then. (b) Kerf replaces them at its first release.
Proposed: a. No document of this project schedules a retirement.
Against: two copies of one piece of code. The documents give no rule for keeping them in step (inventory H15), and Writfold found that each second copy "was written by someone who did not know of the first" (its RFC `2026-12-26-one-owner-per-concept`).

**Q6. Why a new project and not an extension of Splicery?**
(a) New project, which copies Splicery's core. (b) Add writing to disk to Splicery. (c) No project: a library inside Haft.
Proposed: a. Splicery leaves writing to its host and has its own language; Tally, Haft and the editor would each need what Kerf does once.
Against: the gap between Splicery and T1 to T3 may be one command that writes a file safely.

**Q7. How much effort before the owner looks again?**
(a) The pilot only. (b) The pilot and one verb. (c) The first milestone.
Proposed: a. Everything after it depends on the answer.
Against: Tally and Haft are designed at the same time and name Kerf in their plans; they would wait.

Signed: not signed.

## Log

2027-01-01: first draft, written by an agent from the project's documents.
