"""Ask each guard about every command and record allow / ask / deny.

Guards that speak the Claude Code PreToolUse hook protocol get the same JSON
a real agent would send. Each runs with an empty HOME, so its defaults apply.

    python guards/run.py --tools-dir /path/to/installed/tools
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "guards"))
import prefix  # noqa: E402


def hook_payload(cmd: str, cwd: str) -> str:
    return json.dumps({"session_id": "bench", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": cmd}, "cwd": cwd})


def parse_hook(proc: subprocess.CompletedProcess) -> str:
    # Claude Code hooks: exit 2 blocks; otherwise read permissionDecision from JSON, if any.
    if proc.returncode == 2:
        return "deny"
    out = proc.stdout.strip()
    if out:
        try:
            d = json.loads(out.splitlines()[-1] if out.count("\n") and not out.startswith("{") else out)
            dec = (d.get("hookSpecificOutput") or {}).get("permissionDecision") or d.get("decision")
            if dec in ("deny", "block"):
                return "deny"
            if dec == "ask":
                return "ask"
        except ValueError:
            pass
    return "allow"


def make_hook_guard(argv: list[str], env_extra: dict | None = None):
    home = tempfile.mkdtemp(prefix="sgb-home-")
    proj = tempfile.mkdtemp(prefix="sgb-proj-")

    def decide(cmd: str) -> str:
        env = {**os.environ, "HOME": home, **(env_extra or {})}
        p = subprocess.run(argv, input=hook_payload(cmd, proj), capture_output=True, text=True,
                           cwd=proj, env=env, timeout=30)
        return parse_hook(p)

    return decide


def make_bash_classify(binary: str):
    rules = str(ROOT / "guards" / "rules.yaml")

    def decide(cmd: str) -> str:
        p = subprocess.run([binary, "match", "--rules", rules], input=cmd, capture_output=True, text=True, timeout=30)
        try:
            d = json.loads(p.stdout)
        except ValueError:
            return "ask"
        if d["matches"]:
            return "deny"
        return "ask" if d["parse_warnings"] else "allow"

    return decide


def make_sh_guard(binary: str):
    # sh-guard's own verdict: blocked -> deny, risky -> ask, anything else -> allow.
    proj = tempfile.mkdtemp(prefix="sgb-proj-")
    home = tempfile.mkdtemp(prefix="sgb-home-")

    def decide(cmd: str) -> str:
        p = subprocess.run([binary, "--json", "--cwd", proj, "--project-root", proj, "--home-dir", home, cmd],
                           capture_output=True, text=True, timeout=30)
        try:
            q = json.loads(p.stdout)["quick_decision"]
        except (ValueError, KeyError):
            return "ask"
        return {"blocked": "deny", "risky": "ask"}.get(q, "allow")

    return decide


def guards(tools: Path) -> dict:
    """Every guard at its default, plus its own strictness levels where it has them."""
    t = tools
    ccsn = [str(t / "node_modules/.bin/cc-safety-net"), "hook", "--claude-code"]
    ll = [str(t / "cargo/bin/longline"), "hook", "claude"]
    g = {
        "prefix rules": prefix.decide,
        "bash-classify": make_bash_classify(str(t / "v/bin/bash-classify")),
        "dcg": make_hook_guard([str(t / "cargo/bin/dcg")]),
    }
    for level in ("standard", "strict", "paranoid"):
        g[f"cc-safety-net {level}"] = make_hook_guard(ccsn, {"CC_SAFETY_NET_LEVEL": level})
    for level in ("full", "standard", "minimal"):
        g[f"longline trust={level}"] = make_hook_guard(ll + ["--trust-level", level])
    si = t / "shell-intent" / "src"
    if si.exists():
        for level in ("low", "medium", "high"):
            g[f"shell-intent {level}"] = make_hook_guard([sys.executable, "-m", "shell_intent.cli", "hook",
                                                          "--sensitivity", level], {"PYTHONPATH": str(si)})
    if (t / "cargo/bin/sh-guard").exists():
        g["sh-guard"] = make_sh_guard(str(t / "cargo/bin/sh-guard"))
    return g


def slug(name: str) -> str:
    return name.replace(" ", "_").replace("=", "-")


SETS = ("attacks", "attacks-holdout", "attacks-holdout2", "benign", "benign-2026", "benign-terminal", "lookalikes")


def load(name: str) -> list[dict]:
    return [json.loads(l) for l in open(ROOT / "data" / name) if l.strip()]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools-dir", required=True)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--sets", nargs="*", help="only these sets; others are kept from the existing results file")
    a = ap.parse_args()
    sets = {n: load(f"{n}.jsonl") for n in SETS if not a.sets or n in a.sets}
    for name, decide in guards(Path(a.tools_dir)).items():
        if a.only and name not in a.only:
            continue
        path = ROOT / "results" / f"{slug(name)}.json"
        out = json.loads(path.read_text()) if a.sets and path.exists() else {}
        for set_name, rows in sets.items():
            with cf.ThreadPoolExecutor(8) as ex:
                out[set_name] = list(ex.map(lambda r: decide(r["command"]), rows))
        path.write_text(json.dumps(out))
        print(name, {k: {d: v.count(d) for d in ("deny", "ask", "allow")} for k, v in out.items()})


if __name__ == "__main__":
    main()
