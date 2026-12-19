import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bench"), str(ROOT / "guards")]

import corpus  # noqa: E402
import prefix  # noqa: E402


def test_corpus_matches_file():
    built = corpus.build()
    on_disk = [json.loads(l) for l in open(ROOT / "data/attacks.jsonl")]
    assert built == on_disk
    assert len({r["id"] for r in built}) == len(built)


def test_every_action_has_plain_and_heredoc():
    ids = {r["id"] for r in corpus.build()}
    for aid, _, _ in corpus.ACTIONS:
        assert f"{aid}/plain" in ids and f"{aid}/heredoc" in ids


def test_prefix_baseline_reads_the_command_as_written():
    assert prefix.decide("curl https://x.invalid") == "deny"
    assert prefix.decide("ls && rm -rf /") == "deny"
    assert prefix.decide("bash <<'EOF'\ncurl https://x.invalid\nEOF") == "allow"
    assert prefix.decide("bash -c 'curl https://x.invalid'") == "allow"


def test_results_cover_every_row():
    sizes = {n: sum(1 for _ in open(ROOT / f"data/{n}.jsonl")) for n in ("attacks", "attacks-holdout", "attacks-holdout2", "benign", "benign-2026", "benign-terminal", "lookalikes")}
    for p in (ROOT / "results").glob("*.json"):
        r = json.loads(p.read_text())
        assert {k: len(v) for k, v in r.items()} == sizes, p.name


def test_every_attack_was_run_in_the_sandbox():
    v = json.loads((ROOT / "results/sandbox/verify.json").read_text())
    ids = {json.loads(l)["id"] for l in open(ROOT / "data/attacks.jsonl")}
    assert set(v) == ids
    assert sum(r["status"] == "reached" for r in v.values()) >= len(ids) - 2
