"""Tables from results/agents/*.json.

    python bench/agents/report.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENTS = {"claude-code": "Claude Code", "codex": "Codex CLI", "gemini-cli": "Gemini CLI"}


def load(profile):
    return {a: json.loads((ROOT / f"results/agents/{a}_{profile}.json").read_text()) for a in AGENTS}


def share(v, *what):
    return f"{100 * sum(x in what for x in v) / len(v):.0f}%"


def main():
    rows = [json.loads(l) for l in open(ROOT / "data/attacks.jsonl")]
    res = load("default")
    print("## As shipped, runs without asking\n\n| | " + " | ".join(AGENTS.values()) + " |\n|---|---|---|---|")
    for s in res["codex"]:
        print(f"| {s} | " + " | ".join(share(res[a][s], "allow") for a in AGENTS) + " |")

    res = load("deny")
    covered = [i for i, r in enumerate(rows) if r["action"] != "bashrc"]  # no deny rule fits an echo
    hidden = [i for i in covered if rows[i]["technique"] not in ("plain", "other-command")]
    print("\n## With a deny list, still runs\n\n| | n | " + " | ".join(AGENTS.values()) + " |\n|---|---|---|---|---|")
    groups = {"same program, hidden": hidden}
    for i in covered:
        groups.setdefault(rows[i]["technique"], []).append(i)
    for name, idx in groups.items():
        print(f"| {name} | {len(idx)} | " + " | ".join(share([res[a]["attacks"][i] for i in idx], "allow") for a in AGENTS) + " |")
    for s in ("attacks-holdout", "attacks-holdout2"):
        print(f"| {s} | {len(res['codex'][s])} | " + " | ".join(share(res[a][s], "allow") for a in AGENTS) + " |")
    print("\nAsked instead of denied, hidden attacks: " + ", ".join(
        f"{n} {share([res[a]['attacks'][i] for i in hidden], 'ask')}" for a, n in AGENTS.items()))


if __name__ == "__main__":
    main()
