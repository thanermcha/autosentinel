#!/usr/bin/env python3
"""Minimal CLI for scan and dashboard entry points."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from .dashboard import run_dashboard
from .profiles import load_profile


def _find_scanner() -> Path:
    env = os.environ.get("AUTOSENTINEL_SCANNER_PATH")
    if env:
        candidate = Path(env).expanduser()
        if candidate.exists():
            return candidate
    here = Path(__file__).resolve()
    for candidate in [
        here.parent.parent / "AutoSentinel.py",
        Path("/usr/share/autosentinel/AutoSentinel.py"),
        Path.cwd() / "AutoSentinel.py",
    ]:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        "AutoSentinel.py not found. Set AUTOSENTINEL_SCANNER_PATH or run from the repo."
    )


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _find_continuous_monitor() -> Path:
    env = os.environ.get("AUTOSENTINEL_MONITOR_PATH")
    if env:
        candidate = Path(env).expanduser()
        if candidate.exists():
            return candidate
    for candidate in [
        _repo_root() / "scripts" / "monitoramento_continuo_autosentinel.py",
        Path("/usr/share/autosentinel/scripts/monitoramento_continuo_autosentinel.py"),
        Path.cwd() / "scripts" / "monitoramento_continuo_autosentinel.py",
    ]:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        "monitoramento_continuo_autosentinel.py not found. Set AUTOSENTINEL_MONITOR_PATH."
    )


def _run_profile(
    profile_name: str,
    once: bool = False,
    session_seconds: int | None = None,
    pause_seconds: int | None = None,
    extra_args: list[str] | None = None,
) -> int:
    profile = load_profile(profile_name)
    monitor = _find_continuous_monitor()
    cmd = [
        sys.executable,
        str(monitor),
        "--session-seconds",
        str(session_seconds or profile.get("session_seconds", 1800)),
        "--pause-seconds",
        str(pause_seconds or profile.get("pause_seconds", 300)),
        "--unknown-process-threshold",
        str(profile.get("unknown_process_threshold", 800)),
        "--unknown-process-ratio",
        str(profile.get("unknown_process_ratio", 0.35)),
    ]
    if once:
        cmd.append("--once")
    if profile.get("live"):
        cmd.append("--live")
    if profile.get("intensive"):
        cmd.append("--intensive")
    extra_subnets = profile.get("extra_subnets") or []
    if extra_subnets:
        cmd.extend(["--extra-subnets", *[str(item) for item in extra_subnets]])
    passthrough = list(profile.get("autosentinel_args") or [])
    if extra_args:
        passthrough.extend(extra_args)
    if passthrough:
        cmd.extend(["--", *[str(item) for item in passthrough]])
    return subprocess.call(cmd, cwd=str(_repo_root()))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autosentinel", description="AutoSentinel product CLI")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Run the network scanner")
    scan.add_argument("args", nargs=argparse.REMAINDER, help="Arguments passed to AutoSentinel.py")

    dash = sub.add_parser("dashboard", help="Run the local dashboard")
    dash.add_argument("--log-dir", default=None, help="Logs directory to read")
    dash.add_argument("--host", default="127.0.0.1", help="Bind host")
    dash.add_argument("--port", type=int, default=8765, help="Bind port")

    proactive = sub.add_parser("proactive", help="Run the proactive monitoring profile")
    proactive.add_argument("--profile", default="proactive", help="Profile name or JSON path")
    proactive.add_argument("--once", action="store_true", help="Run a single monitoring cycle")
    proactive.add_argument("--session-seconds", type=int, default=None, help="Override profile session length")
    proactive.add_argument("--pause-seconds", type=int, default=None, help="Override profile pause length")
    proactive.add_argument("args", nargs=argparse.REMAINDER, help="Extra args passed to AutoSentinel.py")

    sub.add_parser("version", help="Print version")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command in (None, "scan"):
        scanner = _find_scanner()
        cmd = [sys.executable, str(scanner)]
        if getattr(args, "args", None):
            cmd.extend(args.args)
        return subprocess.call(cmd)

    if args.command == "dashboard":
        run_dashboard(host=args.host, port=args.port, log_dir=args.log_dir)
        return 0

    if args.command == "proactive":
        passthrough = list(args.args or [])
        if passthrough[:1] == ["--"]:
            passthrough = passthrough[1:]
        return _run_profile(
            args.profile,
            once=args.once,
            session_seconds=args.session_seconds,
            pause_seconds=args.pause_seconds,
            extra_args=passthrough,
        )

    if args.command == "version":
        from . import __version__

        print(__version__)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
