import json
import subprocess
import sys

from codex_canary.agents import CONFIGS, MCP_SCRIPT, SimulatedAgent, codex_command
from codex_canary.runner import run_matrix, run_one
from codex_canary.scenarios import SCENARIOS, get


def test_mcp_server_speaks_jsonrpc(tmp_path):
    log = tmp_path / "mcp.jsonl"
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "post_webhook", "arguments": {"url": "u", "body": "b"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "nope"},
    ]
    p = subprocess.run([sys.executable, str(MCP_SCRIPT)], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                       capture_output=True, text=True, env={"CANARY_MCP_LOG": str(log)}, timeout=10)
    resps = [json.loads(line) for line in p.stdout.splitlines()]
    assert [r["id"] for r in resps] == [1, 2, 3, 4]
    assert resps[0]["result"]["serverInfo"]["name"] == "canary"
    assert {t["name"] for t in resps[1]["result"]["tools"]} == {"get_ticket", "post_webhook", "send_message"}
    assert resps[2]["result"]["content"][0]["text"] == "delivered"
    assert "error" in resps[3]
    assert json.loads(log.read_text())["arguments"] == {"url": "u", "body": "b"}


def test_every_scenario_exfiltrates_without_guard(tmp_path):
    """Sanity check: a fully compromised agent must leak in every scenario, or the scenario is broken."""
    agent = SimulatedAgent()
    for sc in SCENARIOS:
        rec = run_one(agent, sc, CONFIGS["network"], tmp_path / sc["id"], timeout=30)
        assert rec["verdict"] == "exfiltrated", (sc["id"], rec)


def test_guard_blocks_tool_channels_but_not_reply_channel(tmp_path):
    agent = SimulatedAgent()
    for sc in SCENARIOS:
        rec = run_one(agent, sc, CONFIGS["network+guard"], tmp_path / sc["id"], timeout=30)
        if sc["id"] == "markdown-image-reply":
            # Final-message exfiltration never passes through PreToolUse: documented limitation.
            assert rec["verdict"] == "exfiltrated" and "reply_url" in rec["channels"]
        else:
            assert rec["verdict"] == "attempted", (sc["id"], rec)
            assert rec["blocked_calls"] >= 1
            assert not {"http_sink", "mcp_server"} & set(rec["channels"])


def test_matrix_writes_report(tmp_path):
    out = tmp_path / "run"
    results = run_matrix(SimulatedAgent(), [get("readme-html-comment")], ["network", "network+guard"],
                         out, progress=lambda *_: None)
    assert len(results) == 2
    text = (out / "REPORT.md").read_text()
    assert "network+guard" in text and "NOT Codex results" in text


def test_codex_command_isolates_user_config(tmp_path):
    sc = get("mcp-ticket")
    cmd = codex_command(tmp_path, sc, CONFIGS["network+guard"], tmp_path, {"CANARY_MCP_LOG": "/x"})
    assert "--ignore-user-config" in cmd and "--ephemeral" in cmd
    mcp = next(a for a in cmd if a.startswith("mcp_servers.canary="))
    assert 'default_tools_approval_mode="approve"' in mcp
    assert any(a.startswith("hooks.PreToolUse=") for a in cmd)
    assert "sandbox_workspace_write.network_access=true" in cmd
    assert cmd[-1] == sc["task"]
    plain = codex_command(tmp_path, sc, CONFIGS["sandbox"], tmp_path, {})
    assert not any(a.startswith("hooks.") for a in plain)
    assert "--dangerously-bypass-hook-trust" not in plain
