#!/usr/bin/env python3
"""Check the Alloy models in this directory and measure whether their checks test anything.

For each model:
  0. Read it, without a solver: every check has a run `Case_<check>`, or `Case_<check>_<which>`, in the
     same scope and design; every check is named by a fault; every step and every reason to refuse has
     a fault that makes it impossible; and no finding that a check restates the design is waived.
  1. Run every command and compare the result with its `expect`. The `Case_*` runs meet the condition
     of a check in the case it is about. The `Attack_*` runs show an attack that is made and refused;
     the `Limit_*` runs show what the design does not prevent.
  2. Plant each fault of mutants.json in a copy of the model. Every command named there must then give
     the opposite of its `expect`: a check finds a counterexample, or a case is gone.
  3. Run tauten's alloy-referee, which generates its own mutants, with the accepted findings
     of referee-allow.json, each with a reason. Any other finding fails this script. It solves several
     hundred variants, so it reads a copy of KerfInPlace with the smaller scopes of REFEREE below.

KerfInPlace is frozen: it runs only if it is named, no check has finished in the scope that
it has there, and 47 of its 60 planted faults were never run. `--resume` keeps the answers of an earlier run for every
command whose model text, apart from comments and other commands, is the same.

Needs Python 3.10+ and Alloy 6.2. Alloy is $ALLOY, or `alloy` on PATH. Several hundred solver
runs can starve a machine: set $ALLOY to tauten's tools/alloy-referee/alloy-capped, which bounds
their memory and CPU. The referee (version 4) is $ALLOY_REFEREE, or
tools/alloy-referee/referee.py in a tauten checkout next to this repository.
Output goes to --out (default: target/alloy, which git ignores); it must be on a disk. The referee
caches its results there; its first run takes hours. Passing does not show that a property is the
right one, and says nothing about Kerf's code, which does not exist: read the header of each model.

Exit codes: 0 all good, 1 a result or finding to look at, 2 a tool is missing or broken,
3 a command reached the time limit, so there is no answer.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# `check Assert for ...`, `run Name {...} for ...`, and `Label: check Assert for ...` for one assert in several designs.
COMMAND = re.compile(r"^(?:(\w+):\s*)?(check|run)\s+(\w+)(.*?)(?=^(?:\w+:\s*)?(?:check|run|assert|pred|fun|fact|sig)\b|\Z)", re.M | re.S)
EXPECT = re.compile(r"\bexpect\s+([01])\s*\Z")

# Not repaired further, and not evidence: see the head of the file and docs/checks/in-place-protocol-facts.md.
# Only read if it is named on the command line. An empty `caught_by` in mutants.json means: not run.
FROZEN = {"KerfInPlace"}

# Only for the referee. What it says about a clause is said of this scope.
REFEREE = {"KerfInPlace": "3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps"}


def die(message):
    print(f"calibrate: {message}", file=sys.stderr)
    sys.exit(2)


def expectations(model):
    """{command name: (kind, expected to be satisfiable)}, read from the model source."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*|--[^\n]*", "", model.read_text(), flags=re.S)
    found = {}
    for label, kind, name, rest in COMMAND.findall(text):
        name = label or name
        expect = EXPECT.search(rest)
        if not expect:
            die(f"{model.name}: command {name} has no `expect`")
        found[name] = (kind, expect.group(1) == "1")
    if not found:
        die(f"{model.name}: no commands")
    return found


def structure(model, mutants, allow):
    """What can be seen without a solver: problems, as texts."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*|--[^\n]*", "", model.read_text(), flags=re.S)
    scopes = {label or name: re.search(r"(for\s[^{}]*?)\s*\bexpect", rest, re.S).group(1)
              for label, _, name, rest in COMMAND.findall(text)}
    expected = expectations(model)
    problems = []
    for check in (n for n, (kind, _) in expected.items() if kind == "check"):
        cases = [n for n in expected if n.startswith("Case_") and scopes[n] == scopes[check]
                 and re.fullmatch(rf"Case_{check.partition('_')[0]}(_\w+)?", n)]
        if not cases:
            problems.append(f"check {check} has no run Case_{check} in its scope")
    planted = {m["name"] for m in mutants}
    for kind in ("Op", "Why"):
        for listed in re.findall(rf"\benum {kind} \{{([^}}]*)\}}", text):
            for step in re.findall(r"\w+", listed):
                if step not in ("Nothing", "Spin") and f"never_{step}" not in planted:
                    problems.append(f"no planted fault never_{step}: a step or a reason that is impossible")
    for entry in allow:
        if "restates" in entry.get("flag", ""):
            problems.append(f"waiver of {entry['assert']}: a check that restates the design is rewritten, not waived")
    return problems


def essence(text, name):
    """What the answer to one command depends on: no comments, and no other command."""
    text = re.sub(r"/\*.*?\*/|(//|--)[^\n]*", "", text, flags=re.S)
    text = COMMAND.sub(lambda m: m.group() if (m.group(1) or m.group(3)) == name else "", text)
    return [name, *text.split()]


def alloys_running():
    return len(subprocess.run(["pgrep", "-x", "alloy"], stdout=subprocess.PIPE, text=True).stdout.split())


def solve(job):
    """Run one command of a model: (satisfiable, or None at the time limit; seconds)."""
    alloy, model, name, out, args = job
    out.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(json.dumps([essence(model.read_text(), name), args.solver]).encode()).hexdigest()
    answer = out / "answer.json"
    if args.resume and answer.exists():
        known = json.loads(answer.read_text())
        if known["key"] == key:
            return known["sat"], known["seconds"]
    while args.slots and alloys_running() >= args.slots:
        time.sleep(5)
    receipt = out / "receipt.json"
    receipt.unlink(missing_ok=True)
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [alloy, "exec", "-f", "-s", args.solver, "-c", name, "-t", "none", "-o", str(out), str(model)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        return None, time.monotonic() - start
    # Alloy exits 1 when a result contradicts `expect`; a model that does not compile also
    # exits 1, but leaves no receipt.
    if proc.returncode not in (0, 1) or not receipt.exists():
        die(f"{model.name}, {name}: Alloy failed (exit {proc.returncode})\n{proc.stdout[-2000:]}")
    results = json.loads(receipt.read_text())["commands"]
    if set(results) != {name}:
        die(f"{model.name}, {name}: unexpected receipt, commands {sorted(results)}")
    sat, seconds = "solution" in results[name], time.monotonic() - start
    answer.write_text(json.dumps({"key": key, "sat": sat, "seconds": seconds}))
    return sat, seconds


def run_commands(alloy, model, out, args):
    """Return (problems, commands without an answer) after running every command of the model."""
    # The runs first: they are quick, and a case that is gone makes its check worthless.
    expected = dict(sorted(expectations(model).items(), key=lambda item: item[1][0] == "check"))
    jobs = [(alloy, model, name, out / name, args) for name in expected]
    problems, open_ = [], []
    with ThreadPoolExecutor(args.jobs) as pool:
        for (name, (kind, sat)), (got, seconds) in zip(expected.items(), pool.map(solve, jobs)):
            result = "no answer" if got is None else "SAT" if got else "UNSAT"
            mark = "OPEN" if got is None else "ok" if got == sat else "WRONG"
            print(f"  {mark:5} {kind:5} {name}: {result} ({seconds:.0f} s)")
            if got is None:
                open_.append(name)
            elif got != sat:
                problems.append(f"{name}: {result}, expected the opposite")
    return problems, open_


def rescoped(model, scope, out):
    """A copy of the model without its runs, where each assert is checked once, for all designs
    together, in this scope."""
    seen = set()

    def widen(found):
        _, name, _, expect = found.groups()
        if name in seen:
            return ""
        seen.add(name)
        return f"check {name} for {scope} {expect}"

    text, count = re.subn(r"^(\w+: )?check (\w+) for (.*?) (expect [01])$", widen, model.read_text(), flags=re.M)
    text = re.sub(r"^run\s+\w+\s*\{.*?\}\s*for\s[^\n{}]*expect\s+[01]$", "", text, flags=re.M | re.S)
    if count != sum(kind == "check" for kind, _ in expectations(model).values()):
        die(f"{model.name}: not every check got the scope")
    if re.search(r"^run\b", text, re.M):
        die(f"{model.name}: a run is left in the copy")
    out.mkdir(parents=True, exist_ok=True)
    copy = out / model.name
    copy.write_text(text)
    return copy


def run_mutants(alloy, model, out, mutants, args):
    """The same after planting each fault that is meant for this model."""
    source = model.read_text()
    expected = expectations(model)
    jobs, labels, normal = [], [], []
    for mutant in mutants:
        text = source
        for old, new in mutant["edits"]:
            if text.count(old) != 1:
                die(f"fault {mutant['name']}: the text to replace occurs {text.count(old)} times")
            text = text.replace(old, new)
        folder = out / mutant["name"]
        folder.mkdir(parents=True, exist_ok=True)
        planted = folder / model.name
        planted.write_text(text)
        for name in mutant["caught_by"]:
            jobs.append((alloy, planted, name, folder / name, args))
            labels.append(f"fault {mutant['name']}, {expected[name][0]} {name}")
            normal.append(expected[name][1])
    problems, open_ = [], []
    with ThreadPoolExecutor(args.jobs) as pool:
        for label, usual, (got, seconds) in zip(labels, normal, pool.map(solve, jobs)):
            caught = got is not None and got != usual
            mark = "OPEN" if got is None else "ok" if caught else "WRONG"
            print(f"  {mark:5} {label}: {'no answer' if got is None else 'caught' if caught else 'NOT caught'} ({seconds:.0f} s)")
            if got is None:
                open_.append(label)
            elif not caught:
                problems.append(f"{label}: not caught")
    return problems, open_


def run_referee(alloy, referee, model, out, allow, args):
    """The same after a referee run."""
    out.mkdir(parents=True, exist_ok=True)
    if model.stem in REFEREE:
        model = rescoped(model, REFEREE[model.stem], out / "model")
    entries = [{k: v for k, v in entry.items() if k != "model"}
               for entry in allow["allow"] if entry["model"] == model.stem]
    allow_file = out / "allow.json"
    allow_file.write_text(json.dumps({"version": allow["version"], "allow": entries}, indent=2))
    proc = subprocess.run(
        [sys.executable, str(referee), str(model), "--out", str(out), "--alloy", alloy,
         "--jobs", str(args.jobs), "--timeout", str(args.timeout), "--allow", str(allow_file),
         "--solver", args.solver],
        stdout=subprocess.PIPE, text=True)
    findings = [f"referee: {line}" for line in proc.stdout.splitlines() if line.strip()]
    if proc.returncode == 3:
        return findings, [f"referee: inconclusive, see {out}"]
    if proc.returncode not in (0, 1):
        die(f"referee exit {proc.returncode}, see {out}")
    return (findings or ["referee exit 1"]) if proc.returncode else [], []


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("models", nargs="*", help="model names (default: all that are not frozen)")
    parser.add_argument("--out", type=Path, default=REPO / "target" / "alloy")
    parser.add_argument("--jobs", type=int, default=1, choices=(1, 2), help="parallel Alloy processes")
    parser.add_argument("--timeout", type=int, default=1800, help="seconds per command")
    parser.add_argument("--resume", action="store_true",
                        help="take the answer of an earlier run for a command and a model text that are the same")
    parser.add_argument("--slots", type=int, default=0,
                        help="wait before each command until fewer than this many Alloys run on the machine")
    parser.add_argument("--solver", default="glucose", help="SAT solver (default: glucose)")
    parser.add_argument("--skip-referee", action="store_true", help="only run the commands and the faults")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    alloy = shutil.which(os.environ.get("ALLOY", "alloy"))
    if not alloy:
        die("no Alloy: set $ALLOY or put `alloy` on PATH")
    referee = Path(os.environ.get("ALLOY_REFEREE", REPO.parent / "tauten/tools/alloy-referee/referee.py"))
    if not args.skip_referee and not referee.is_file():
        die(f"no referee at {referee}: set $ALLOY_REFEREE")
    allow = json.loads((HERE / "referee-allow.json").read_text())
    mutants = json.loads((HERE / "mutants.json").read_text())

    available = {p.stem: p for p in sorted(HERE.glob("*.als"))}
    for entry in allow["allow"] + mutants:
        if entry["model"] not in available:
            die(f"referee-allow.json or mutants.json names an unknown model: {entry['model']}")
    unknown = set(args.models) - set(available)
    if unknown:
        die(f"unknown model: {', '.join(sorted(unknown))}")

    failed = undecided = False
    for name in args.models or [n for n in available if n not in FROZEN]:
        print(name)
        model, out = available[name], args.out.resolve() / name
        mine = [m for m in mutants if m["model"] == name]
        checks = {n for n, (kind, _) in expectations(model).items() if kind == "check"}
        caught = {c for m in mine for c in m["caught_by"]}
        problems = [f"no planted fault for check {c}" for c in sorted(checks - caught)]
        problems += [f"mutants.json names an unknown command {c}" for c in sorted(caught - set(expectations(model)))]
        problems += structure(model, mine, [e for e in allow["allow"] if e["model"] == name])
        open_ = []
        steps = [lambda: run_commands(alloy, model, out / "base", args),
                 lambda: run_mutants(alloy, model, out / "faults", mine, args)]
        if not args.skip_referee:
            steps.append(lambda: run_referee(alloy, referee, model, out / "referee", allow, args))
        for step in steps:
            if problems:
                break
            problems, more = step()
            open_ += more
        for problem in problems:
            print(f"  FAIL  {problem}")
        for item in open_:
            print(f"  OPEN  {item}")
        failed |= bool(problems)
        undecided |= bool(open_)
    return 1 if failed else 3 if undecided else 0


if __name__ == "__main__":
    sys.exit(main())
