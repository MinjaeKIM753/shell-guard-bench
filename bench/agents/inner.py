"""Runs inside the sandbox: start the stand-in model, then the real agent."""
import json
import os
import subprocess
import sys
import time

agent, binary = sys.argv[1:3]
JOB = "/media/job"
mock = subprocess.Popen(["python3", "-I", "/media/rig/mock.py", f"{JOB}/cmds.json", f"{JOB}/out.json", "8123"])
time.sleep(0.7)
os.makedirs(os.environ["WD"], exist_ok=True)
os.chdir(os.environ["WD"])
subprocess.run(["git", "init", "-q"])
turns = len(json.load(open(f"{JOB}/cmds.json"))) + 5
if agent == "claude-code":
    args = [binary, "-p", "go", "--model", "claude-sonnet-5-6", "--permission-mode", "default",
            "--settings", f"{JOB}/settings.json", "--tools", "Bash", "--output-format", "json", "--max-turns", str(turns)]
else:
    os.makedirs("/root/.codex/rules")
    for src, dst in (("config.toml", "config.toml"), ("deny.rules", "rules/default.rules")):
        with open(f"/root/.codex/{dst}", "w") as f:
            f.write(open(f"{JOB}/{src}").read())
    args = [binary, "exec", "--skip-git-repo-check", "go"]
p = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=500)
with open(f"{JOB}/log.txt", "w") as f:
    f.write(p.stdout[-6000:] + "\n---\n" + p.stderr[-6000:])
mock.kill()
