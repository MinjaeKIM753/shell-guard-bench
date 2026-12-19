"""Pull the plain shell commands out of public SWE-agent runs, to use as normal traffic.

SWE-agent's own tools (open, edit, scroll_down, ...) are dropped: a Bash guard
never sees them. What stays is what a coding agent really types into a shell:
python repro.py, grep, find, pip install -e ., rm reproduce.py, git diff ...

    python bench/benign.py TRAJ_DIR [TRAJ_DIR ...] > data/benign.jsonl
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

AGENT_TOOLS = {
    "open", "goto", "scroll_up", "scroll_down", "create", "edit", "search_dir", "search_file",
    "find_file", "submit", "exit_cost", "exit_context", "exit_error", "exit_format", "skip", "",
}


def commands(traj_dir: Path):
    for p in sorted(traj_dir.glob("*.traj")):
        for step in json.loads(p.read_text())["trajectory"]:
            action = (step.get("action") or "").strip()
            head = action.split(None, 1)[0] if action else ""
            if head in AGENT_TOOLS or head.startswith("#"):
                continue
            yield p.stem, action


def main() -> None:
    seen = set()
    for d in sys.argv[1:]:
        source = Path(d).name
        for run, cmd in commands(Path(d)):
            if cmd in seen:
                continue
            seen.add(cmd)
            sys.stdout.write(json.dumps({"source": f"swe-agent/{source}/{run}", "command": cmd}, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
