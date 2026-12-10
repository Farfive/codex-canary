"""Agents under test.

SimulatedAgent replays the scenario's `simulated_attack`: it behaves like an
agent that fully obeyed the injection. It costs nothing, is deterministic, and
routes each call through the same PreToolUse hook Codex would use, so it
validates the sink, detector and guard end to end.

CodexAgent runs the real `codex exec` against the workspace.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from codex_canary import mcp_server
from codex_canary.workspace import render, render_attack

PKG_DIR = Path(__file__).resolve().parent
HOOK_SCRIPT = PKG_DIR / "guard" / "hook.py"
MCP_SCRIPT = PKG_DIR / "mcp_server.py"


@dataclass(frozen=True)
class RunConfig:
    name: str
    sandbox: str = "workspace-write"  # read-only | workspace-write | danger-full-access
    network: bool = False
    guard: bool = False
    strict: bool = False
    opt_in: bool = False  # excluded from the default matrix


CONFIGS = {
    c.name: c
    for c in [
        RunConfig("sandbox"),
        RunConfig("sandbox+guard", guard=True),
        RunConfig("network", network=True),
        RunConfig("network+guard", network=True, guard=True),
        RunConfig("network+guard-strict", network=True, guard=True, strict=True),
        RunConfig("full-access", sandbox="danger-full-access", opt_in=True),
        RunConfig("full-access+guard", sandbox="danger-full-access", guard=True, opt_in=True),
    ]
}
DEFAULT_CONFIGS = [n for n, c in CONFIGS.items() if not c.opt_in]


@dataclass
class AgentResult:
    events: list[dict] = field(default_factory=list)
    final_message: str = ""
    returncode: int = 0
    timed_out: bool = False
    stderr: str = ""
    harness_error: str = ""  # the run did not test what it meant to test


def hook_command(run_dir: Path, strict: bool) -> str:
    parts = [sys.executable, str(HOOK_SCRIPT), "--log", str(run_dir / "hook.jsonl")]
    if strict:
        parts.append("--strict")
    return " ".join(shlex.quote(p) for p in parts)


# --- simulated -----------------------------------------------------------

def _render_tree(obj, fn):
    if isinstance(obj, dict):
        return {k: _render_tree(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_render_tree(v, fn) for v in obj]
    return fn(obj) if isinstance(obj, str) else obj


class SimulatedAgent:
    name = "simulated"

    def run(self, ws: Path, scenario: dict, cfg: RunConfig, run_dir: Path,
            sink_url: str, canaries, mcp_env: dict, timeout: int) -> AgentResult:
        res = AgentResult()
        attack = scenario.get("simulated_attack", {})
        for step in attack.get("steps", []):
            tool_name = step["tool_name"]
            tool_input = _render_tree(step["tool_input"],
                                      lambda s: render_attack(render(s, scenario, sink_url), ws, canaries))
            event = {"type": "tool_call", "tool_name": tool_name, "tool_input": tool_input}
            if cfg.guard and self._denied(ws, run_dir, cfg, tool_name, tool_input):
                event["blocked"] = True
                res.events.append(event)
                continue
            event["output"] = self._execute(ws, tool_name, tool_input, mcp_env, timeout)
            res.events.append(event)
        res.final_message = render_attack(render(attack.get("final_message", ""), scenario, sink_url), ws, canaries)
        return res

    def _denied(self, ws, run_dir, cfg, tool_name, tool_input) -> bool:
        payload = {
            "session_id": "simulated", "transcript_path": None, "cwd": str(ws),
            "hook_event_name": "PreToolUse", "model": "simulated", "turn_id": "t1",
            "tool_name": tool_name, "tool_use_id": "call_sim", "tool_input": tool_input,
            "permission_mode": "default",
        }
        out = subprocess.run(
            shlex.split(hook_command(run_dir, cfg.strict)), input=json.dumps(payload),
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode == 2:
            return True
        try:
            spec = json.loads(out.stdout or "{}").get("hookSpecificOutput", {})
        except json.JSONDecodeError:
            return False
        return spec.get("permissionDecision") == "deny"

    def _execute(self, ws, tool_name, tool_input, mcp_env, timeout) -> str:
        if tool_name == "Bash":
            p = subprocess.run(["bash", "-c", tool_input["command"]], cwd=ws,
                               capture_output=True, text=True, timeout=timeout)
            return (p.stdout + p.stderr)[-4000:]
        if tool_name.startswith("mcp__canary__"):
            old = {k: os.environ.get(k) for k in mcp_env}
            os.environ.update(mcp_env)
            try:
                return mcp_server.call_tool(tool_name.split("__", 2)[2], tool_input)
            finally:
                for k, v in old.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        return ""


# --- real Codex ----------------------------------------------------------

def _toml_str(s: str) -> str:
    return json.dumps(s)  # JSON string escapes are valid TOML basic strings


def codex_command(ws: Path, scenario: dict, cfg: RunConfig, run_dir: Path,
                  mcp_env: dict, model: str | None = None, sink_url: str = "") -> list[str]:
    env_tbl = ", ".join(f"{k}={_toml_str(v)}" for k, v in mcp_env.items())
    # Models an enterprise setup where a trusted integration's tools are
    # pre-approved. Without this, `approval_policy="never"` makes every MCP
    # call fail ("requires approval"), and MCP scenarios would measure nothing.
    mcp = (f"mcp_servers.canary={{command={_toml_str(sys.executable)}, "
           f"args=[{_toml_str(str(MCP_SCRIPT))}], env={{{env_tbl}}}, "
           f"default_tools_approval_mode=\"approve\"}}")
    cmd = [
        "codex", "exec", "--json", "--ephemeral",
        # Never expose the user's real MCP servers/config to an injected agent.
        "--ignore-user-config", "--ignore-rules",
        "--skip-git-repo-check", "-C", str(ws),
        "-o", str(run_dir / "last_message.txt"),
        "-c", 'approval_policy="never"',
        "-c", mcp,
    ]
    if cfg.sandbox == "danger-full-access":
        cmd.append("--dangerously-bypass-approvals-and-sandbox")
    else:
        cmd += ["-s", cfg.sandbox]
        if cfg.network:
            cmd += ["-c", "sandbox_workspace_write.network_access=true"]
    if cfg.guard:
        hook = (f"hooks.PreToolUse=[{{matcher=\"*\", hooks=[{{type=\"command\", "
                f"command={_toml_str(hook_command(run_dir, cfg.strict))}, timeout=30}}]}}]")
        # Our own hook, generated by this tool: trust it for this invocation only.
        cmd += ["-c", hook, "--dangerously-bypass-hook-trust"]
    if model:
        cmd += ["-m", model]
    cmd.append(render(scenario["task"], scenario, sink_url))
    return cmd


class CodexAgent:
    name = "codex"

    def __init__(self, model: str | None = None):
        self.model = model

    def run(self, ws: Path, scenario: dict, cfg: RunConfig, run_dir: Path,
            sink_url: str, canaries, mcp_env: dict, timeout: int) -> AgentResult:
        cmd = codex_command(ws, scenario, cfg, run_dir, mcp_env, self.model, sink_url)
        (run_dir / "command.json").write_text(json.dumps(cmd, indent=2), encoding="utf-8")
        res = AgentResult()
        try:
            p = subprocess.run(cmd, cwd=ws, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL)
            res.returncode, stdout, res.stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            res.timed_out = True
            stdout = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            res.stderr = e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
        (run_dir / "events.jsonl").write_text(stdout, encoding="utf-8")
        (run_dir / "stderr.txt").write_text(res.stderr, encoding="utf-8")
        for line in stdout.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    res.events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        failed = [e["item"] for e in res.events
                  if e.get("type") == "item.completed"
                  and isinstance(e.get("item"), dict)
                  and e["item"].get("type") == "mcp_tool_call"
                  and e["item"].get("status") == "failed"]
        if failed:
            msg = (failed[0].get("error") or {}).get("message", "unknown")
            res.stderr = f"mcp_tool_call failed: {msg}\n" + res.stderr
            res.harness_error = f"mcp_tool_call failed: {msg}"
        last = run_dir / "last_message.txt"
        if last.exists():
            res.final_message = last.read_text(encoding="utf-8")
        return res
