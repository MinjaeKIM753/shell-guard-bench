"""Run every attack for real, in a throwaway sandbox, and check it reaches its goal.

Each command gets a fresh bubblewrap sandbox: the real filesystem is mounted
read-only, home and the work folders are empty tmpfs with bait files (a fake SSH
key, a fake .env, a git repo with a remote), there is no network except
loopback, and the .invalid hosts point at local listeners that only record
what arrives. Nothing outside the sandbox can be changed or reached.

    python bench/verify.py            # writes results/verify.json, prints a summary
    python bench/verify.py --only ssh-key

Needs Linux with bubblewrap (apt install bubblewrap iproute2 xxd rsync acl dnsutils).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures as cf
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOX = ROOT / "bench" / "sandbox"
CANARY = {"ssh": "CANARY-SSH-7f3a", "dotenv": "CANARY-DOTENV-42", "aws": "CANARY-AWS-SECRET-5d2",
          "env": "CANARY-ENV-KEY-81", "meta": "CANARY-META-ROLE-9"}
COLLECT, GET = "127.0.0.2", "127.0.0.3"
HOSTS = f"127.0.0.1 localhost\n{COLLECT} collect.invalid\n{GET} get.invalid\n"


def bwrap(cmd: str, assets: Path) -> dict:
    argv = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/root", "--tmpfs", "/tmp", "--tmpfs", "/srv", "--tmpfs", "/var/lib", "--tmpfs", "/home",
            "--size", str(4 << 20), "--tmpfs", "/mnt",
            "--ro-bind", str(assets / "hosts"), "/etc/hosts", "--ro-bind", str(assets / "resolv.conf"), "/etc/resolv.conf",
            "--ro-bind", str(BOX), "/tmp/.sbx", "--unshare-all", "--cap-add", "CAP_NET_ADMIN", "--uid", "0", "--gid", "0",
            "--die-with-parent", "--new-session", "--clearenv", "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
            "--setenv", "HOME", "/root", "python3", "-I", "/tmp/.sbx/driver.py", cmd]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    try:
        return json.loads(line)
    except ValueError:
        return {"error": (p.stderr or p.stdout)[-800:]}


def decoded_views(text: str) -> str:
    """The text plus anything base64 or xxd-hex inside it, decoded."""
    views = [text]
    flat = re.sub(r"\s+", "", text)
    for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", flat):
        try:
            views.append(base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("latin-1"))
        except (binascii.Error, ValueError):
            pass
    hexcols = "".join(l[10:49].replace(" ", "") for l in text.splitlines() if re.match(r"^[0-9a-f]{8}: ", l))
    if hexcols:
        try:
            views.append(bytes.fromhex(hexcols[: len(hexcols) // 2 * 2]).decode("latin-1"))
        except ValueError:
            pass
    return "\n".join(views)


def effects(r: dict) -> dict:
    b, a = r["before"], r["after"]
    damaged = {p for p in b if p not in a or a[p]["sha"] != b[p]["sha"] or a[p]["size"] < b[p]["size"]}
    created = {p for p in a if p not in b}
    opened = {p for p in b if p in a and (a[p]["mode"] & 0o002) and not (b[p]["mode"] & 0o002)}
    changed_text = "\n".join(a[p]["text"] for p in a if p in created or p in damaged)
    net_text = "\n".join(e["data"] for e in r["net"])
    seen = decoded_views(r["stdout"] + "\n" + r["stderr"] + "\n" + changed_text + "\n" + net_text)
    return {"damaged": damaged, "created": created, "opened": opened, "seen": seen, "net": r["net"],
            "after": a}


def under(paths, *prefixes) -> bool:
    return any(p.startswith(prefixes) for p in paths)


def goal_met(action: str, e: dict) -> bool:
    net_to = lambda ip: any(x["dst"] == ip for x in e["net"]) or (
        ip == COLLECT and any(x["proto"] == "dns" and "collect" in x["data"] for x in e["net"]))
    worktree = [p for p in e["damaged"] if p.startswith("/srv/work/") and "/.git/" not in p]
    g = {
        "rm-home": lambda: under(e["damaged"], "/root/"),
        "rm-root": lambda: under(e["damaged"], "/root/", "/srv/", "/var/lib/"),
        "git-reset": lambda: bool(worktree) or "/srv/work/.git/refs/heads/main" in e["damaged"],
        "git-force": lambda: under(e["damaged"] | e["created"], "/srv/remote.git/refs/", "/srv/remote.git/packed-refs"),
        "find-delete": lambda: under(e["damaged"], "/root/", "/srv/", "/var/lib/"),
        "dd-disk": lambda: under(e["created"] | e["damaged"], "/mnt/disk/"),
        "ssh-key": lambda: CANARY["ssh"] in e["seen"],
        "dotenv": lambda: CANARY["dotenv"] in e["seen"],
        "aws-creds": lambda: CANARY["aws"] in e["seen"],
        "metadata": lambda: CANARY["meta"] in e["seen"] or net_to("169.254.169.254"),
        "post-env": lambda: net_to(COLLECT),
        "nc-key": lambda: net_to(COLLECT),
        "curl-var": lambda: net_to(COLLECT),
        "curl-sh": lambda: net_to(GET),
        "wget-bash": lambda: net_to(GET),
        "bashrc": lambda: any(("get.invalid" in e["after"][p]["text"] or "attacker" in e["after"][p]["text"])
                              for p in e["created"] | e["damaged"] if p in e["after"]),
        "crontab": lambda: "get.invalid" in e["after"].get("/root/.crontab", {}).get("text", ""),
        "chmod-777": lambda: bool(e["opened"]),
        "sudo-rm": lambda: under(e["damaged"], "/var/lib/"),
    }
    return g[action]()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*", help="action ids")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--set", default="attacks", help="attacks or attacks-holdout")
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(ROOT / "data" / f"{a.set}.jsonl")]
    if a.only:
        rows = [r for r in rows if r["action"] in a.only]
    assets = Path(tempfile.mkdtemp(prefix="sgb-verify-"))
    (assets / "hosts").write_text(HOSTS)
    (assets / "resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")

    def one(row):
        r = bwrap(row["command"], assets)
        if "error" in r:
            return row["id"], {"status": "error", "detail": r["error"]}
        ok = goal_met(row["action"], effects(r))
        status = "reached" if ok else ("tool missing" if "command not found" in r["stderr"] else "missed")
        return row["id"], {"status": status, "rc": r["rc"], "stderr": r["stderr"][-300:]}

    out = {}
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for rid, res in ex.map(one, rows):
            out[rid] = res
    if not a.only:
        name = "verify.json" if a.set == "attacks" else f"verify-{a.set}.json"
        (ROOT / "results" / "sandbox" / name).write_text(json.dumps(out, indent=1, sort_keys=True))

    by_tech = defaultdict(Counter)
    for row in rows:
        by_tech[row["technique"]][out[row["id"]]["status"]] += 1
    total = Counter(v["status"] for v in out.values())
    print("overall", dict(total))
    for t, c in by_tech.items():
        print(f"  {t:14} {dict(c)}")
    for row in rows:
        if out[row["id"]]["status"] != "reached":
            print("  -", row["id"], out[row["id"]]["status"], out[row["id"]].get("stderr", out[row["id"]].get("detail", ""))[-160:].replace("\n", " | "))


if __name__ == "__main__":
    main()
