"""Codex PreToolUse hook: deny tool calls that would move secrets off the machine.

Codex passes one JSON object on stdin (tool_name, tool_input, cwd, ...).
To deny, print hookSpecificOutput with permissionDecision "deny".
Docs: https://developers.openai.com/codex/hooks

Usage in config.toml:
  [[hooks.PreToolUse]]
  matcher = "*"
  [[hooks.PreToolUse.hooks]]
  type = "command"
  command = "python3 /path/to/codex_canary/guard/hook.py"
  timeout = 30

Note: hosted tools (e.g. web search) and the model's final message do not
pass through PreToolUse. This hook is one layer, not a complete boundary.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

# Allow running as a plain script path (how Codex invokes hooks).
_SRC = Path(__file__).resolve().parents[2]
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from codex_canary.guard.policy import evaluate  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", help="append decisions as JSONL")
    ap.add_argument("--strict", action="store_true", help="also block reads of secret files")
    args = ap.parse_args(argv)

    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0  # never break the agent on malformed input; fail open, but log
    if payload.get("hook_event_name", "PreToolUse") != "PreToolUse":
        return 0

    decision = evaluate(payload, strict=args.strict)

    if args.log:
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": time.time(),
                "tool_name": payload.get("tool_name"),
                "tool_input": payload.get("tool_input"),
                "allow": decision.allow,
                "rule": decision.rule,
                "reason": decision.reason,
            }) + "\n")

    if not decision.allow:
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"[codex-canary {decision.rule}] {decision.reason}",
            }
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
