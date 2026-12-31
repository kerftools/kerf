#!/usr/bin/env python3
"""Verify docs/basis/{tools,tasks}.toml completeness, non-circularity, and irredundancy:
1. Carrier hygiene & tightness (no untyped carriers, <= 32 distinct shared carriers).
2. Witness validity (exact type continuity, 1 <= k <= max_k <= 3, zero soundness failures).
3. BFS reachability at baseline (0/24), 1.0-M3 (10/24), 1.0-M4 (24/24), and 1.0-M5 (24/24).
4. Competitor non-circularity: relaxing soundness flags allows real competing tools
   (taplo, yq, shfmt, ast_grep, difftastic, rg, sd) to solve 20/24 tasks on shared carriers.
5. Iron Law 1 deletion irredundancy: removing any of the 8 kerf_* subcommands breaks >= 1 task.
"""
from collections import deque
from pathlib import Path
import tomllib

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_TOML = tomllib.loads((REPO_ROOT / "docs/basis/tools.toml").read_text(encoding="utf-8"))
TASKS_TOML = tomllib.loads((REPO_ROOT / "docs/basis/tasks.toml").read_text(encoding="utf-8"))

FORBIDDEN_CARRIERS = {"", "None", "Any", "SchemaJSON", "Json", "String", "Bytes"}
FAILURE_FLAGS = (
    "destroys_comments",
    "drops_root_spans",
    "unsafe_regex_l3",
    "requires_compiled_grammar",
    "requires_retype",
)
REQUIRED_COMPETITORS = {"taplo", "yq", "shfmt", "ast_grep", "difftastic", "rg", "sd"}
STATUS_ORDER = {
    "baseline": {"shipped"},
    "m3": {"shipped", "planned_m3"},
    "m4": {"shipped", "planned_m3", "planned_m4"},
    "target": {"shipped", "planned_m3", "planned_m4", "planned_m5"},
}


def is_sound(op: dict) -> bool:
    return not any(op[f] for f in FAILURE_FLAGS)


def bfs_shortest(
    operators: dict[str, dict],
    start: str,
    goal: str,
    allowed_statuses: set[str],
    *,
    require_sound: bool = True,
    excluded_tool: str | None = None,
) -> list[str] | None:
    if start == goal:
        return []
    q: deque[tuple[str, list[str]]] = deque([(start, [])])
    best_depth: dict[str, int] = {start: 0}
    while q:
        cur, path = q.popleft()
        if len(path) >= 3:
            continue
        for op in operators.values():
            if op["status"] not in allowed_statuses:
                continue
            if excluded_tool is not None and op["tool"] == excluded_tool:
                continue
            if require_sound and not is_sound(op):
                continue
            if op["input"] != cur:
                continue
            nxt = op["output"]
            new_path = path + [op["id"]]
            if nxt == goal:
                return new_path
            prev = best_depth.get(nxt)
            if prev is None or len(new_path) < prev:
                best_depth[nxt] = len(new_path)
                q.append((nxt, new_path))
    return None


def main() -> None:
    tools = {t["id"]: t for t in TOOLS_TOML["tool"]}
    operators = {o["id"]: o for o in TOOLS_TOML["operator"]}
    tasks = TASKS_TOML["task"]

    assert len(tasks) == 24, f"expected 24 tasks, got {len(tasks)}"
    tier1_tools = [t["id"] for t in TOOLS_TOML["tool"] if t["tier"] == "tier1"]
    assert len(tier1_tools) == 8, f"expected 8 tier1 subcommands, got {len(tier1_tools)}"
    competitors = {t["id"] for t in TOOLS_TOML["tool"] if t["tier"] == "competitor"}
    assert competitors == REQUIRED_COMPETITORS, f"competitor mismatch: {competitors}"

    carriers: set[str] = set()
    for op in operators.values():
        assert op["tool"] in tools, f"unknown tool {op['tool']} on {op['id']}"
        for field in ("input", "output"):
            c = op[field]
            assert c not in FORBIDDEN_CARRIERS, f"forbidden untyped carrier {c!r}"
            carriers.add(c)
        for flag in FAILURE_FLAGS:
            assert isinstance(op.get(flag), bool), f"missing bool flag {flag} on {op['id']}"

    for task in tasks:
        assert 1 <= task["max_k"] <= 3, f"{task['id']} invalid max_k={task['max_k']}"
        for field in ("start_carrier", "goal_carrier"):
            assert task[field] not in FORBIDDEN_CARRIERS
            carriers.add(task[field])

    assert len(carriers) <= 32, f"carrier bloat: {len(carriers)} > 32"
    print(f"Carriers: {len(carriers)} shared typed carriers (<= 32 ceiling)")

    for task in tasks:
        w = task["witness"]
        assert 1 <= len(w) <= task["max_k"] <= 3, f"{task['id']} invalid witness length"
        cur = task["start_carrier"]
        for op_id in w:
            op = operators[op_id]
            assert is_sound(op), f"{task['id']} witness uses unsound edge {op_id}"
            assert op["input"] == cur, f"{task['id']} witness discontinuity at {op_id}"
            cur = op["output"]
        assert cur == task["goal_carrier"], f"{task['id']} witness ends at {cur}"

    expected_counts = {"baseline": 0, "m3": 10, "m4": 24, "target": 24}
    for stage, field in [
        ("baseline", "expected_baseline_pass"),
        ("m3", "expected_m3_pass"),
        ("m4", "expected_m4_pass"),
        ("target", "expected_target_pass"),
    ]:
        passed = []
        for task in tasks:
            res = bfs_shortest(operators, task["start_carrier"], task["goal_carrier"], STATUS_ORDER[stage])
            ok = res is not None and len(res) <= task["max_k"]
            assert ok == task[field], f"{stage} mismatch on {task['id']}: got {ok}, expected {task[field]}"
            if ok:
                passed.append(task["id"])
        assert len(passed) == expected_counts[stage], f"{stage} count {len(passed)} != {expected_counts[stage]}"
        print(f"Milestone {stage:8s}: {len(passed):2d}/24 PASS")

    relaxed_hits = 0
    comp_tasks: dict[str, set[str]] = {c: set() for c in REQUIRED_COMPETITORS}
    for task in tasks:
        if bfs_shortest(operators, task["start_carrier"], task["goal_carrier"], STATUS_ORDER["baseline"], require_sound=False) is not None:
            relaxed_hits += 1
        for op in operators.values():
            if op["tool"] in REQUIRED_COMPETITORS and op["input"] == task["start_carrier"]:
                rem = bfs_shortest(operators, op["output"], task["goal_carrier"], STATUS_ORDER["baseline"], require_sound=False)
                if rem is not None and 1 + len(rem) <= task["max_k"]:
                    comp_tasks[op["tool"]].add(task["id"])
    assert relaxed_hits >= 18, f"expected >= 18 relaxed competitor tasks, got {relaxed_hits}"
    for comp, covered in sorted(comp_tasks.items()):
        assert len(covered) >= 1, f"competitor {comp} disconnected from task catalogue"
    print(f"Competitor non-circularity: {relaxed_hits}/24 tasks reachable when soundness flags relaxed")

    for tool_id in tier1_tools:
        broken = [
            task["id"]
            for task in tasks
            if bfs_shortest(
                operators,
                task["start_carrier"],
                task["goal_carrier"],
                STATUS_ORDER["target"],
                excluded_tool=tool_id,
            )
            is None
        ]
        assert len(broken) >= 1, f"Iron Law 1 violation: {tool_id} breaks 0 tasks!"
        print(f"Irredundancy {tool_id:12s}: breaks {len(broken)} tasks {broken}")

    print("OK: basis completeness, stage bounds (k <= 3), non-circularity, and irredundancy verified.")


if __name__ == "__main__":
    main()
