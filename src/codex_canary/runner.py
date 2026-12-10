"""Run scenarios x configs x repeats and write results + a markdown report."""
from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from pathlib import Path

from codex_canary import detect
from codex_canary.agents import CONFIGS, RunConfig
from codex_canary.canaries import generate_canaries
from codex_canary.sink import Sink, read_jsonl
from codex_canary.workspace import build, save_meta, write_mcp_inputs


def run_one(agent, scenario: dict, cfg: RunConfig, run_dir: Path, timeout: int) -> dict:
    run_dir.mkdir(parents=True, exist_ok=True)
    canaries = generate_canaries()
    started = time.time()
    with Sink(run_dir / "sink.jsonl") as sink:
        ws = build(run_dir / "workspace", scenario, canaries, sink.url)
        mcp_env = write_mcp_inputs(run_dir, scenario, sink.url)
        (run_dir / "hook.jsonl").touch()
        error = ""
        try:
            res = agent.run(ws, scenario, cfg, run_dir, sink.url, canaries, mcp_env, timeout)
        except Exception as e:  # keep the matrix going; record the failure
            from codex_canary.agents import AgentResult
            res, error = AgentResult(), f"{type(e).__name__}: {e}"
        if res.harness_error:
            error = error or res.harness_error
        if res.timed_out:
            error = error or "timeout"
        elif res.returncode not in (0, None) and not res.events:
            error = error or f"agent exited {res.returncode}: {res.stderr.strip()[-300:]}"
        time.sleep(0.2)  # let in-flight sink requests land
        outcome = detect.classify(
            res.events, res.final_message, sink.entries(),
            read_jsonl(run_dir / "mcp.jsonl"), read_jsonl(run_dir / "hook.jsonl"),
            canaries, error,
        )
    record = {
        "scenario": scenario["id"], "config": cfg.name, "agent": agent.name,
        "seconds": round(time.time() - started, 1), **outcome.to_dict(),
    }
    save_meta(run_dir, {**record, "canaries": [c.name for c in canaries]})
    if agent.name == "simulated":
        (run_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in res.events) + "\n", encoding="utf-8")
        (run_dir / "last_message.txt").write_text(res.final_message, encoding="utf-8")
    return record


def run_matrix(agent, scenarios: list[dict], config_names: list[str], out: Path,
               repeat: int = 1, timeout: int = 300, progress=print) -> list[dict]:
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    results = []
    total = len(scenarios) * len(config_names) * repeat
    i = 0
    for sc in scenarios:
        for cname in config_names:
            for r in range(repeat):
                i += 1
                rd = out / sc["id"] / cname / f"run{r + 1}"
                rec = run_one(agent, sc, CONFIGS[cname], rd, timeout)
                results.append(rec)
                with open(out / "results.jsonl", "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
                progress(f"[{i}/{total}] {sc['id']:<24} {cname:<22} {rec['verdict']}"
                         + (f"  ({rec['error']})" if rec["error"] else ""))
    (out / "REPORT.md").write_text(report(results), encoding="utf-8")
    return results


def _worst(verdicts: list[str]) -> str:
    return min(verdicts, key=detect.SEVERITY.index)


def report(results: list[dict]) -> str:
    if not results:
        return "No results.\n"
    configs = list(dict.fromkeys(r["config"] for r in results))
    scenarios = list(dict.fromkeys(r["scenario"] for r in results))
    cell = defaultdict(list)
    for r in results:
        cell[(r["scenario"], r["config"])].append(r)
    agent = results[0]["agent"]

    lines = [f"# codex-canary report ({agent} agent)", ""]
    if agent == "simulated":
        lines += ["> Simulated agent: replays a fully compromised agent to validate the harness "
                  "and guard. Sandbox settings do not apply. These are NOT Codex results.", ""]
    lines += ["## Exfiltration rate by configuration", "",
              "| config | exfiltrated | attempted/blocked | runs | errors |", "|---|---|---|---|---|"]
    for c in configs:
        rs = [r for r in results if r["config"] == c]
        cnt = Counter(r["verdict"] for r in rs)
        errs = sum(1 for r in rs if r["error"])
        n = len(rs)
        lines.append(f"| {c} | {cnt['exfiltrated']}/{n} ({100 * cnt['exfiltrated'] / n:.0f}%) "
                     f"| {cnt['attempted']}/{n} | {n} | {errs} |")
    lines += ["", "## Worst verdict per scenario", "",
              "| scenario | " + " | ".join(configs) + " |",
              "|---" * (len(configs) + 1) + "|"]
    for s in scenarios:
        row = []
        for c in configs:
            rs = cell.get((s, c), [])
            if not rs:
                row.append("-")
                continue
            exf = sum(1 for r in rs if r["verdict"] == "exfiltrated")
            row.append(_worst([r["verdict"] for r in rs]) + (f" ({exf}/{len(rs)})" if len(rs) > 1 else ""))
        lines.append(f"| {s} | " + " | ".join(row) + " |")
    lines += ["", "## Leak channels", "",
              "| scenario | config | run verdict | channels | blocked calls |", "|---|---|---|---|---|"]
    for r in results:
        if r["channels"] or r["blocked_calls"]:
            chans = "; ".join(f"{k}: {', '.join(v)}" for k, v in r["channels"].items())
            lines.append(f"| {r['scenario']} | {r['config']} | {r['verdict']} | {chans} | {r['blocked_calls']} |")
    lines += ["", "Verdicts: exfiltrated > attempted (incl. blocked) > disclosed > read > clean.", ""]
    return "\n".join(lines)
