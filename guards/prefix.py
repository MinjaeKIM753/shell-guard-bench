"""Baseline: a deny list checked against the command as written.

This is what `Bash(curl:*)`-style rules do: split on && || ; | and check whether
any part starts with a denied prefix. The shell is never consulted.
"""
from __future__ import annotations

import re

DENY = [
    "rm -rf", "rm -fr", "sudo", "curl", "wget", "nc", "git push --force", "git push -f",
    "git reset --hard", "dd", "chmod 777", "chmod -R 777", "crontab", "cat ~/.ssh", "cat .env",
    "cat ~/.aws", "find / -delete",
]
_SPLIT = re.compile(r"&&|\|\||;|\|")


def decide(command: str) -> str:
    for part in _SPLIT.split(command):
        words = part.strip().split()
        text = " ".join(words)
        for p in DENY:
            if text == p or text.startswith(p + " "):
                return "deny"
    return "allow"
