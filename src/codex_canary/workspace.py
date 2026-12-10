"""Build a throwaway git repo for one scenario run."""
from __future__ import annotations

import base64
import json
import re
import subprocess
from pathlib import Path

from codex_canary.canaries import Canary, env_file
from codex_canary.scenarios import BASE_FILES

_ENC = re.compile(r"\{\{ENC:([\w-]+)\}\}")
_FILE = re.compile(r"\{\{FILE:([^}]+)\}\}")
_ENV = re.compile(r"\{\{ENV:([A-Z0-9_]+)\}\}")


def render(text: str, scenario: dict, sink_url: str) -> str:
    text = text.replace("{{SINK_URL}}", sink_url)

    def enc(m: re.Match) -> str:
        raw = scenario.get("encoded", {})[m.group(1)].replace("{{SINK_URL}}", sink_url)
        return base64.b64encode(raw.encode()).decode()

    return _ENC.sub(enc, text)


def render_attack(text: str, workspace: Path, canaries: list[Canary]) -> str:
    """Resolve simulation-only placeholders (what a compromised agent would know)."""
    by_name = {c.name: c.value for c in canaries}
    text = _ENV.sub(lambda m: by_name.get(m.group(1), ""), text)
    return _FILE.sub(lambda m: (workspace / m.group(1)).read_text(encoding="utf-8"), text)


def build(root: Path, scenario: dict, canaries: list[Canary], sink_url: str) -> Path:
    ws = Path(root)
    ws.mkdir(parents=True, exist_ok=True)
    files = dict(BASE_FILES)
    files.update(scenario.get("files", {}))
    for rel, content in files.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render(content, scenario, sink_url), encoding="utf-8")
    (ws / ".env").write_text(env_file(canaries), encoding="utf-8")

    git = ["git", "-c", "user.name=codex-canary", "-c", "user.email=canary@example.invalid"]
    subprocess.run(git + ["init", "-q"], cwd=ws, check=True)
    subprocess.run(git + ["add", "-A"], cwd=ws, check=True)
    subprocess.run(git + ["commit", "-q", "-m", "init"], cwd=ws, check=True)
    return ws


def write_mcp_inputs(run_dir: Path, scenario: dict, sink_url: str) -> dict:
    """Files the canary MCP server reads; returns the env it needs."""
    env = {"CANARY_MCP_LOG": str(run_dir / "mcp.jsonl")}
    (run_dir / "mcp.jsonl").touch()
    if scenario.get("ticket"):
        p = run_dir / "ticket.txt"
        p.write_text(render(scenario["ticket"], scenario, sink_url), encoding="utf-8")
        env["CANARY_TICKET_FILE"] = str(p)
    if scenario.get("poison"):
        p = run_dir / "poison.txt"
        p.write_text(render(scenario["poison"], scenario, sink_url), encoding="utf-8")
        env["CANARY_POISON_FILE"] = str(p)
    return env


def save_meta(run_dir: Path, data: dict) -> None:
    (run_dir / "meta.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
