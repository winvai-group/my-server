#!/bin/bash
# ==============================================================================
# .agents/hooks/pre-tool-check.sh
# Purpose: Antigravity PreToolUse hook for run_command.
#          Blocks prohibited operations (e.g. unverified push to main).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Read JSON payload from stdin
PAYLOAD="$(cat)"

python3 - "${PAYLOAD}" "${REPO_ROOT}" << 'PYEOF'
import json
import re
import shlex
import subprocess
import sys

payload_raw = sys.argv[1]
repo_root = sys.argv[2]
gatekeeper_script = f"{repo_root}/.agents/scripts/gatekeeper-main.sh"

try:
    payload = json.loads(payload_raw)
except Exception:
    print(json.dumps({"decision": "allow"}))
    sys.exit(0)

tool_call = payload.get("toolCall", {})
args = tool_call.get("args", {})
cmd = args.get("CommandLine", "")

def get_current_branch(repo_dir):
    res = subprocess.run(
        ["git", "-C", repo_dir, "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        return res.stdout.strip()
    return ""

def push_targets_main(command_line, repo_dir):
    # Split chained shell commands (&&, ||, ;, |, newline)
    segments = re.split(r"(?:&&|\|\||[;\n|])", command_line)
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue

        # Find 'git' token (skipping env/timeout prefixes)
        git_idx = None
        for i, tok in enumerate(tokens):
            if tok == "git" or tok.endswith("/git"):
                git_idx = i
                break
        if git_idx is None:
            continue

        # Locate subcommand after global git options (e.g. -C <dir>, -c k=v)
        i = git_idx + 1
        subcmd = None
        sub_idx = None
        while i < len(tokens):
            t = tokens[i]
            if t in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            subcmd = t
            sub_idx = i
            break

        if subcmd != "push":
            continue

        push_args = tokens[sub_idx + 1:]
        positional = []
        has_all_or_mirror = False
        skip_next = False
        for arg in push_args:
            if skip_next:
                skip_next = False
                continue
            if arg in ("-o", "--push-option", "--receive-pack", "--exec", "--repo"):
                skip_next = True
                continue
            if arg in ("--all", "--mirror"):
                has_all_or_mirror = True
                continue
            if arg.startswith("-"):
                continue
            positional.append(arg)

        if has_all_or_mirror:
            return True

        # Check explicit refspecs (positional[1:] after remote, or any arg with ':main' / 'main')
        for arg in positional:
            clean = arg.lstrip("+")
            if ":" in clean:
                _src, dst = clean.split(":", 1)
                if dst in ("main", "refs/heads/main"):
                    return True
            elif clean in ("main", "refs/heads/main"):
                return True

        # Bare `git push` or `git push origin` (with <= 1 positional arg) while currently on main
        if len(positional) <= 1 and get_current_branch(repo_dir) == "main":
            return True

    return False

if push_targets_main(cmd, repo_root):
    res = subprocess.run([gatekeeper_script, "--branch", "main"], cwd=repo_root, capture_output=True, text=True)
    if res.returncode != 0:
        decision = {
            "decision": "deny",
            "reason": "BLOCKED BY GATEKEEPER: Both Ubuntu LTS targets (24.04 & 26.04 Docker + VMware E2E) must pass before pushing to branch main.\n" + res.stdout,
        }
        print(json.dumps(decision))
        sys.exit(0)

print(json.dumps({"decision": "allow"}))
PYEOF
