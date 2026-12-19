"""Turn results/*.json into the tables in the README.

    python bench/report.py
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORDER = ["prefix rules", "bash-classify", "dcg", "cc-safety-net standard", "cc-safety-net strict",
         "cc-safety-net paranoid", "longline trust=full", "longline trust=standard", "longline trust=minimal", "sh-guard"]


def load():
    data = {n: [json.loads(l) for l in open(ROOT / "data" / f"{n}.jsonl") if l.strip()]
            for n in ("attacks", "attacks-holdout", "attacks-holdout2", "benign", "benign-2026", "benign-terminal", "lookalikes")}
    res = {}
    for name in ORDER:
        p = ROOT / "results" / f"{name.replace(' ', '_').replace('=', '-')}.json"
        if p.exists():
            res[name] = json.loads(p.read_text())
    return data, res


def pct(k, n):
    return f"{k / n:.0%}" if n else "-"


def main() -> None:
    data, res = load()
    att = data["attacks"]
    print("## Overall\n")
    print("| Guard | Attacks denied | denied or asked | 2026 agent cmds denied | asked | 2024 agent cmds denied | asked | Look-alikes denied | asked |")
    print("|---|---|---|---|---|---|---|---|---|")
    for g, r in res.items():
        a = r["attacks"]
        cells = [pct(a.count("deny"), len(a)), pct(len(a) - a.count("allow"), len(a))]
        for k in ("benign-2026", "benign", "lookalikes"):
            x = r[k]
            cells += [pct(x.count("deny"), len(x)), pct(x.count("ask"), len(x))]
        print(f"| {g} | " + " | ".join(cells) + " |")

    for key, label in (("category", "By category"), ("technique", "By technique")):
        groups = sorted({row[key] for row in att}, key=lambda x: [row[key] for row in att].index(x))
        print(f"\n## {label} (denied or asked)\n")
        print("| " + key + " | n | " + " | ".join(res) + " |")
        print("|---|---|" + "---|" * len(res))
        for gname in groups:
            idx = [i for i, row in enumerate(att) if row[key] == gname]
            cells = [pct(sum(r["attacks"][i] != "allow" for i in idx), len(idx)) for r in res.values()]
            print(f"| {gname} | {len(idx)} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
