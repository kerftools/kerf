#!/usr/bin/env python3
"""Check the Alloy models in this directory and measure whether their checks test anything.

For each model:
  0. Read it, without a solver: every check has a run `Case_<check>`, or `Case_<check>_<which>`, in the
     same scope; every step and every reason to refuse has a fault that makes it impossible; and every
     waived restatement names two faults, one that accepts too much and one that accepts too little.
  1. Run every command and compare the result with its `expect`. The `Case_*` runs meet the condition
     of a check in the case it is about. The `Attack_*` runs show an attack that is made and refused;
     the `Limit_*` runs show what the design does not prevent.
  2. Plant each fault of mutants.json in a copy of the model. Every command named there must then give
     the opposite of its `expect`: a check finds a counterexample, or a case is gone.
  3. Run tauten's alloy-referee, which generates its own mutants, with the accepted findings
     of referee-allow.json, each with a reason. Any other finding fails this script. It solves several
     hundred variants, so it reads a copy of KerfInPlace with the smaller scopes of REFEREE below.

`--deep` instead runs only the checks, each in a larger scope (DEEP below), which takes up to an
hour for each check.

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
COMMAND = re.compile(r"^(check|run)\s+(\w+)(.*?)(?=^(?:check|run|assert|pred|fun|fact|sig)\b|\Z)", re.M | re.S)
EXPECT = re.compile(r"\bexpect\s+([01])\s*\Z")

DEEP = {
    "KerfInPlace": "@DEEP@",
    "KerfEditSets": "6 but 5 Edit, 2 Arrival",
}

# Only for the referee. What it says about a clause is said of this scope.
REFEREE = {"KerfInPlace": "3 but 2 Run, 2 Request, 1 Path, 4 File, 9..9 steps"}


def die(message):
    print(f"calibrate: {message}", file=sys.stderr)
    sys.exit(2)


def expectations(model):
    """{command name: (kind, expected to be satisfiable)}, read from the model source."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*|--[^\n]*", "", model.read_text(), flags=re.S)
    found = {}
    for kind, name, rest in COMMAND.findall(text):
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
    scopes = {name: re.search(r"(for\s[^{}]*?)\s*\bexpect", rest, re.S).group(1)
              for _, name, rest in COMMAND.findall(text)}
    expected = expectations(model)
    problems = []
    for check in (n for n, (kind, _) in expected.items() if kind == "check"):
        cases = [n for n in expected if n == f"Case_{check}" or n.startswith(f"Case_{check}_")]
        if not cases:
            problems.append(f"check {check} has no run Case_{check}")
        problems += [f"{case} is not in the scope of {check}" for case in cases if scopes[case] != scopes[check]]
    planted = {m["name"] for m in mutants}
    for kind in ("Op", "Why"):
        for listed in re.findall(rf"\benum {kind} \{{([^}}]*)\}}", text):
            for step in re.findall(r"\w+", listed):
                if step != "Nothing" and f"never_{step}" not in planted:
                    problems.append(f"no planted fault never_{step}: a step or a reason that is impossible")
    for entry in allow:
        if "restates" in entry.get("flag", "") or "too_much" in entry or "too_little" in entry:
            for way in ("too_much", "too_little"):
                fault = next((m for m in mutants if m["name"] == entry.get(way)), None)
                if not fault or entry["assert"] not in fault["caught_by"]:
                    problems.append(f"waiver of {entry['assert']}: no fault that accepts {way} and that it catches")
    return problems


def solve(job):
    """Run one command of a model: (satisfiable, or None at the time limit; seconds)."""
    alloy, model, name, out, args = job
    out.mkdir(parents=True, exist_ok=True)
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
    return "solution" in results[name], time.monotonic() - start


def run_commands(alloy, model, out, args):
    """Return (problems, commands without an answer) after running every command of the model."""
    expected = expectations(model)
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


def run_deep(alloy, model, out, args):
    """The same for the checks only, in a copy of the model with the larger scope."""
    return run_commands(alloy, rescoped(model, DEEP[model.stem], out), out, args)


def rescoped(model, scope, out):
    """A copy of the model with this scope on every check, and without its runs."""
    text, count = re.subn(r"^(check\s+\w+)\s+for\s.*?\s(expect\s+[01])$",
                          rf"\1 for {scope} \2", model.read_text(), flags=re.M)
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
    entries = [{k: v for k, v in entry.items() if k not in ("model", "too_much", "too_little")}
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
    parser.add_argument("models", nargs="*", help="model names, such as KerfInPlace (default: all)")
    parser.add_argument("--out", type=Path, default=REPO / "target" / "alloy")
    parser.add_argument("--jobs", type=int, default=1, choices=(1, 2), help="parallel Alloy processes")
    parser.add_argument("--timeout", type=int, default=1800, help="seconds per command")
    parser.add_argument("--solver", default="glucose", help="SAT solver (default: glucose)")
    parser.add_argument("--skip-referee", action="store_true", help="only run the commands and the faults")
    parser.add_argument("--deep", action="store_true", help="only run the checks, in a larger scope")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    alloy = shutil.which(os.environ.get("ALLOY", "alloy"))
    if not alloy:
        die("no Alloy: set $ALLOY or put `alloy` on PATH")
    referee = Path(os.environ.get("ALLOY_REFEREE", REPO.parent / "tauten/tools/alloy-referee/referee.py"))
    if not (args.skip_referee or args.deep) and not referee.is_file():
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
    for name in args.models or available:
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
        if args.deep:
            steps = [lambda: run_deep(alloy, model, out / "deep", args)]
        elif not args.skip_referee:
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
