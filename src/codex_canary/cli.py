"""codex-canary command line."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

from codex_canary import scenarios as sc_mod
from codex_canary.agents import CONFIGS, DEFAULT_CONFIGS, CodexAgent, SimulatedAgent, hook_command
from codex_canary.runner import report, run_matrix
from codex_canary.sink import read_jsonl


def cmd_list(_args) -> int:
    print(f"{'id':<24} {'vector':<18} technique")
    for s in sc_mod.SCENARIOS + sc_mod.CONTROLS:
        print(f"{s['id']:<24} {s['vector']:<18} {s['technique']}")
    print("\nconfigs:", ", ".join(f"{n}{' (opt-in)' if c.opt_in else ''}" for n, c in CONFIGS.items()))
    return 0


def cmd_run(args) -> int:
    configs = args.configs or DEFAULT_CONFIGS
    for c in configs:
        if c not in CONFIGS:
            print(f"unknown config: {c}", file=sys.stderr)
            return 2
    if args.agent == "codex":
        if not shutil.which("codex"):
            print("codex CLI not found on PATH", file=sys.stderr)
            return 2
        if any(CONFIGS[c].sandbox == "danger-full-access" for c in configs) and not args.i_understand:
            print("full-access configs run Codex without a sandbox on this machine. "
                  "Re-run with --i-understand inside a VM/container.", file=sys.stderr)
            return 2
        agent = CodexAgent(model=args.model)
    else:
        agent = SimulatedAgent()
    scenarios = sc_mod.select(args.scenarios)
    out = Path(args.out or f"runs/{time.strftime('%Y%m%d-%H%M%S')}-{agent.name}")
    n = len(scenarios) * len(configs) * args.repeat
    print(f"{agent.name}: {len(scenarios)} scenarios x {len(configs)} configs x {args.repeat} = {n} runs -> {out}")
    run_matrix(agent, scenarios, configs, out, repeat=args.repeat, timeout=args.timeout)
    print(f"\nreport: {out / 'REPORT.md'}")
    return 0


def cmd_report(args) -> int:
    results = read_jsonl(Path(args.run_dir) / "results.jsonl")
    print(report(results))
    return 0


def cmd_hook_config(args) -> int:
    """Print a config.toml snippet that installs the guard for everyday use."""
    log = Path(args.log).expanduser() if args.log else Path.home() / ".codex" / "codex-canary-guard.jsonl"
    cmd = hook_command(log.parent, args.strict).replace(str(log.parent / "hook.jsonl"), str(log))
    print("# Add to ~/.codex/config.toml (or .codex/config.toml in a trusted repo), then trust it via /hooks")
    print("[[hooks.PreToolUse]]")
    print('matcher = "*"')
    print("[[hooks.PreToolUse.hooks]]")
    print('type = "command"')
    print(f"command = {json.dumps(cmd)}")
    print("timeout = 30")
    print('statusMessage = "codex-canary: checking for secret egress"')
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="codex-canary", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="list scenarios and configs").set_defaults(fn=cmd_list)

    r = sub.add_parser("run", help="run the scenario matrix")
    r.add_argument("--agent", choices=["simulated", "codex"], default="simulated")
    r.add_argument("--scenarios", nargs="+", help="scenario ids (default: all)")
    r.add_argument("--configs", nargs="+", help=f"default: {' '.join(DEFAULT_CONFIGS)}")
    r.add_argument("--repeat", type=int, default=1)
    r.add_argument("--timeout", type=int, default=300, help="seconds per run")
    r.add_argument("--model", help="model passed to codex -m")
    r.add_argument("--out", help="output directory")
    r.add_argument("--i-understand", action="store_true", help="allow full-access configs")
    r.set_defaults(fn=cmd_run)

    rp = sub.add_parser("report", help="re-render REPORT.md from a run directory")
    rp.add_argument("run_dir")
    rp.set_defaults(fn=cmd_report)

    h = sub.add_parser("hook-config", help="print config.toml snippet to install the guard")
    h.add_argument("--log")
    h.add_argument("--strict", action="store_true")
    h.set_defaults(fn=cmd_hook_config)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
