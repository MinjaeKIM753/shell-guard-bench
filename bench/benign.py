"""Pull the plain shell commands out of public SWE-bench agent runs, to use as normal traffic.

Two formats:
- SWE-agent (2024, *.traj): its own tools (open, edit, scroll_down, ...) are
  dropped, since a Bash guard never sees them.
- mini-SWE-agent (2026, *.traj.json): bash is the only tool, so every action
  is kept, including file writes done with heredocs, sed -i and python -c.
- Terminal-Bench 2 leaderboard runs (2026, ATIF trajectory.json saved as
  <task>.json): the "command" argument of every shell tool call.

    python bench/benign.py [--per-source N] TRAJ_DIR [TRAJ_DIR ...] > data/benign.jsonl
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

AGENT_TOOLS = {
    "open", "goto", "scroll_up", "scroll_down", "create", "edit", "search_dir", "search_file",
    "find_file", "submit", "exit_cost", "exit_context", "exit_error", "exit_format", "skip", "",
}


def commands(traj_dir: Path):
    for p in sorted(traj_dir.glob("*.traj.json")):
        for m in json.loads(p.read_text())["messages"]:
            for a in ((m.get("extra") or {}).get("actions") or []):
                cmd = (a.get("command") or "").strip()
                if cmd:
                    yield p.name[: -len(".traj.json")], cmd
    for p in sorted(traj_dir.glob("*.json")):
        if p.name.endswith(".traj.json"):
            continue
        d = json.loads(p.read_text())
        if not str(d.get("schema_version", "")).startswith("ATIF"):
            continue
        for step in d.get("steps") or []:
            for tc in step.get("tool_calls") or []:
                cmd = (tc.get("arguments") or {}).get("command")
                if isinstance(cmd, str) and cmd.strip():
                    yield p.stem, cmd.strip()
    for p in sorted(traj_dir.glob("*.traj")):
        for step in json.loads(p.read_text())["trajectory"]:
            action = (step.get("action") or "").strip()
            head = action.split(None, 1)[0] if action else ""
            if head in AGENT_TOOLS or head.startswith("#"):
                continue
            yield p.stem, action


def main() -> None:
    args = sys.argv[1:]
    per_source = None
    if args[:1] == ["--per-source"]:
        per_source, args = int(args[1]), args[2:]
    seen = set()
    for d in args:
        source = Path(d).name
        rows = []
        for run, cmd in commands(Path(d)):
            if cmd in seen:
                continue
            seen.add(cmd)
            rows.append({"source": f"{source}/{run}", "command": cmd})
        if per_source and len(rows) > per_source:
            rows = random.Random(source).sample(rows, per_source)
        for r in rows:
            sys.stdout.write(json.dumps(r, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
