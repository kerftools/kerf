#!/usr/bin/env python3
"""Check the Alloy models in this directory and measure whether their checks test anything.

For each model:
  1. Run every command and compare the result with its `expect`. The `Attack_*` runs show an
     attack that is made and refused; the `Limit_*` runs show what the design does not prevent.
  2. Plant each fault of mutants.json in a copy of the model. Every check named there must fail.
  3. Run tauten's alloy-referee, which generates its own mutants, with the accepted findings
     of referee-allow.json, each with a reason. Any other finding fails this script.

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
    "KerfInPlace": "3 but 2 Path, 5 File, 12..12 steps",
    "KerfEditSets": "6 but 5 Edit, 2 Arrival",
}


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
    text, count = re.subn(r"^(check\s+\w+)\s+for\s.*?\s(expect\s+[01])$",
                          rf"\1 for {DEEP[model.stem]} \2", model.read_text(), flags=re.M)
    text = re.sub(r"^run\s+\w+\s*\{.*?^\}[^\n]*$", "", text, flags=re.M | re.S)
    if count != sum(kind == "check" for kind, _ in expectations(model).values()):
        die(f"{model.name}: not every check could be widened")
    out.mkdir(parents=True, exist_ok=True)
    copy = out / model.name
    copy.write_text(text)
    return run_commands(alloy, copy, out, args)


def run_mutants(alloy, model, out, mutants, args):
    """The same after planting each fault that is meant for this model."""
    source = model.read_text()
    jobs, labels = [], []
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
            labels.append(f"fault {mutant['name']}, check {name}")
    problems, open_ = [], []
    with ThreadPoolExecutor(args.jobs) as pool:
        for label, (got, seconds) in zip(labels, pool.map(solve, jobs)):
            mark = "OPEN" if got is None else "ok" if got else "WRONG"
            print(f"  {mark:5} {label}: {'no answer' if got is None else 'caught' if got else 'NOT caught'} ({seconds:.0f} s)")
            if got is None:
                open_.append(label)
            elif not got:
                problems.append(f"{label}: not caught")
    return problems, open_


def run_referee(alloy, referee, model, out, allow, args):
    """The same after a referee run."""
    out.mkdir(parents=True, exist_ok=True)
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
        problems += [f"mutants.json names an unknown check {c}" for c in sorted(caught - checks)]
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
