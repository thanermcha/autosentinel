#!/usr/bin/env python3
"""Analyze historical PCAPs and write a compact archive of findings.

Outputs are intended to live on the Moore/Laptop-63 side of the handoff.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable


DEFAULT_SOURCE = Path(__file__).resolve().parents[1] / "logs"
DEFAULT_DEST_ROOT = Path(os.environ.get("MOORE_ROOT", "/home/moore/laptop-63"))


def human_size(num_bytes: int) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def run_command(cmd: list[str], timeout: int = 120) -> dict[str, object]:
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": 124,
            "stdout": exc.stdout or "",
            "stderr": (exc.stderr or "") + "\nTIMEOUT",
            "timeout": True,
        }


def parse_capinfos(text: str) -> dict[str, str]:
    wanted = {
        "file_name": r"^File name:\s+(.*)$",
        "file_type": r"^File type:\s+(.*)$",
        "file_encapsulation": r"^File encapsulation:\s+(.*)$",
        "packet_count": r"^Number of packets:\s+(.*)$",
        "file_size": r"^File size:\s+(.*)$",
        "data_size": r"^Data size:\s+(.*)$",
        "duration": r"^Duration:\s+(.*)$",
        "start_time": r"^First packet time:\s+(.*)$",
        "end_time": r"^Last packet time:\s+(.*)$",
    }
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        for key, pattern in wanted.items():
            if key in parsed:
                continue
            match = re.match(pattern, line)
            if match:
                parsed[key] = match.group(1).strip()
    return parsed


def top_counts(lines: Iterable[str], limit: int = 20) -> list[dict[str, object]]:
    counter = Counter(x.strip() for x in lines if x.strip())
    return [
        {"value": value, "count": count}
        for value, count in counter.most_common(limit)
    ]


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def format_table(rows: list[dict[str, object]]) -> str:
    if not rows:
        return "_No data_"
    headers = list(rows[0].keys())
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(h, "")) for h in headers) + " |")
    return "\n".join(lines)


def gather_tshark_lines(pcap: Path, filter_expr: str, fields: list[str], timeout: int = 300) -> list[str]:
    cmd = ["tshark", "-r", str(pcap), "-Y", filter_expr]
    for field in fields:
        cmd.extend(["-T", "fields", "-e", field])
    result = run_command(cmd, timeout=timeout)
    stdout = str(result["stdout"])
    return [line.strip() for line in stdout.splitlines() if line.strip()]


def summarize_pcap(pcap: Path, dest_dir: Path) -> dict[str, object]:
    out: dict[str, object] = {
        "path": str(pcap),
        "name": pcap.name,
        "size_bytes": pcap.stat().st_size,
        "size_human": human_size(pcap.stat().st_size),
    }

    capinfos_res = run_command(["capinfos", str(pcap)], timeout=180)
    capinfos_text = str(capinfos_res["stdout"])
    capinfos_data = parse_capinfos(capinfos_text)
    out["capinfos"] = capinfos_data
    out["capinfos_returncode"] = capinfos_res["returncode"]
    write_text(dest_dir / "capinfos.txt", capinfos_text + ("\n" + str(capinfos_res["stderr"]) if capinfos_res["stderr"] else ""))

    io_phs = run_command(["tshark", "-r", str(pcap), "-q", "-z", "io,phs"], timeout=1800)
    write_text(dest_dir / "io_phs.txt", str(io_phs["stdout"]) + ("\n" + str(io_phs["stderr"]) if io_phs["stderr"] else ""))

    conv_ip = run_command(["tshark", "-r", str(pcap), "-q", "-z", "conv,ip"], timeout=1800)
    write_text(dest_dir / "conv_ip.txt", str(conv_ip["stdout"]) + ("\n" + str(conv_ip["stderr"]) if conv_ip["stderr"] else ""))

    conv_tcp = run_command(["tshark", "-r", str(pcap), "-q", "-z", "conv,tcp"], timeout=1800)
    write_text(dest_dir / "conv_tcp.txt", str(conv_tcp["stdout"]) + ("\n" + str(conv_tcp["stderr"]) if conv_tcp["stderr"] else ""))

    conv_udp = run_command(["tshark", "-r", str(pcap), "-q", "-z", "conv,udp"], timeout=1800)
    write_text(dest_dir / "conv_udp.txt", str(conv_udp["stdout"]) + ("\n" + str(conv_udp["stderr"]) if conv_udp["stderr"] else ""))

    dns_queries = gather_tshark_lines(pcap, "dns", ["dns.qry.name"], timeout=1200)
    http_hosts = gather_tshark_lines(pcap, "http.request", ["http.host", "http.request.uri"], timeout=1200)
    tls_sni = gather_tshark_lines(pcap, "tls.handshake.extensions_server_name", ["tls.handshake.extensions_server_name"], timeout=1200)
    syns = gather_tshark_lines(
        pcap,
        "tcp.flags.syn == 1 and tcp.flags.ack == 0",
        ["ip.src", "ip.dst", "tcp.dstport"],
        timeout=1200,
    )

    dns_freq = top_counts(dns_queries, limit=30)
    http_freq = top_counts(http_hosts, limit=30)
    tls_freq = top_counts(tls_sni, limit=30)
    syn_freq = top_counts(syns, limit=30)

    write_text(dest_dir / "dns_queries.txt", "\n".join(dns_queries))
    write_text(dest_dir / "http_hosts.txt", "\n".join(http_hosts))
    write_text(dest_dir / "tls_sni.txt", "\n".join(tls_sni))
    write_text(dest_dir / "syn_attempts.txt", "\n".join(syns))
    write_text(dest_dir / "dns_top.json", json.dumps(dns_freq, indent=2, ensure_ascii=False))
    write_text(dest_dir / "http_top.json", json.dumps(http_freq, indent=2, ensure_ascii=False))
    write_text(dest_dir / "tls_top.json", json.dumps(tls_freq, indent=2, ensure_ascii=False))
    write_text(dest_dir / "syn_top.json", json.dumps(syn_freq, indent=2, ensure_ascii=False))

    out["dns_top"] = dns_freq[:10]
    out["http_top"] = http_freq[:10]
    out["tls_top"] = tls_freq[:10]
    out["syn_top"] = syn_freq[:10]
    out["dns_count"] = len(dns_queries)
    out["http_count"] = len(http_hosts)
    out["tls_count"] = len(tls_sni)
    out["syn_count"] = len(syns)
    return out


def find_pcaps(source: Path) -> list[Path]:
    return sorted(
        [
            p
            for p in source.rglob("*")
            if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng"}
        ],
        key=lambda p: p.stat().st_size,
        reverse=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze historical PCAPs and build a preservation archive.")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE, help="Source directory containing PCAPs")
    parser.add_argument("--dest-root", type=Path, default=DEFAULT_DEST_ROOT, help="Destination root on Moore/Laptop-63")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of PCAPs to analyze (0 = all)")
    args = parser.parse_args()

    source = args.source
    if not source.exists():
        print(f"Source not found: {source}", file=sys.stderr)
        return 1

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_root = args.dest_root / f"_pcap_analysis_{ts}"
    out_root.mkdir(parents=True, exist_ok=True)

    pcaps = find_pcaps(source)
    if args.limit > 0:
        pcaps = pcaps[: args.limit]

    index: list[dict[str, object]] = []
    for pcap in pcaps:
        rel = pcap.relative_to(source)
        dest_dir = out_root / rel.as_posix().replace("/", "_")
        dest_dir.mkdir(parents=True, exist_ok=True)
        print(f"[pcap] analyzing {pcap} -> {dest_dir}")
        summary = summarize_pcap(pcap, dest_dir)
        summary["dest_dir"] = str(dest_dir)
        index.append(summary)
        write_text(dest_dir / "summary.json", json.dumps(summary, indent=2, ensure_ascii=False))

    write_text(out_root / "index.json", json.dumps(index, indent=2, ensure_ascii=False))

    markdown_rows = []
    for item in index:
        cap = item.get("capinfos", {})
        markdown_rows.append(
            {
                "pcap": item["name"],
                "size": item["size_human"],
                "packets": cap.get("packet_count", ""),
                "duration": cap.get("duration", ""),
                "dns": item.get("dns_count", 0),
                "http": item.get("http_count", 0),
                "tls": item.get("tls_count", 0),
                "syn": item.get("syn_count", 0),
            }
        )

    md = [
        "# PCAP Archive Analysis",
        "",
        f"- Source: `{source}`",
        f"- Destination: `{out_root}`",
        f"- Files analyzed: {len(index)}",
        "",
        "## Summary",
        "",
        format_table(markdown_rows[:200]),
        "",
        "## Next actions",
        "",
        "- Review the largest captures first.",
        "- Keep the generated archive on Moore before deleting raw captures.",
        "- Use the per-file subdirectories for deeper inspection.",
    ]
    write_text(out_root / "index.md", "\n".join(md) + "\n")

    print(f"[pcap] archive written to {out_root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
