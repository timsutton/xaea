#!/usr/bin/env python3
"""Summarize and enforce time budgets for the CI Perf workflow.

Subcommands:
  summarize   Print the Markdown step summary table from hyperfine JSONs.
  enforce     Fail if gated benchmark means exceed the per-CPU budget.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

# Single source of truth for CI regression budgets (seconds), keyed on runner
# CPU because macos-latest assigns both 3-core Apple M1 and 5-core Apple M2 Pro
# VMs (~2.2–2.4x apart on identical code). Derived from Dec 9–20 RC-fixture CI
# history; see doc/PERFORMANCE-NOTES.md, "The CI time limit".
BUDGET_S: dict[str, dict[str, float]] = {
    "Apple M1": {"dry_run": 45, "full": 100},
    "Apple M2 Pro": {"dry_run": 24, "full": 50},
}

DRY_RUN_BENCH = "extract --dry-run"
FULL_EXTRACT_BENCH = "extract (on disk, compressed: the macOS default)"


def detect_raw_cpu() -> str:
    res = subprocess.run(
        ["sysctl", "-n", "machdep.cpu.brand_string"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip()


def normalize_cpu(raw: str) -> str:
    """Strip trailing virtualisation suffix (e.g. 'Apple M1 (Virtual)' -> 'Apple M1')."""
    return re.sub(r"\s*\(.*\)\s*$", "", raw).strip()


def resolve_budgets(
    raw_cpu: str, max_seconds_override: str = ""
) -> tuple[str, float, str, float, str, str | None]:
    """Return (cpu_label, dry_limit, dry_why, full_limit, full_why, warning)."""
    cpu = normalize_cpu(raw_cpu)
    cpu_label = cpu or raw_cpu or "unknown CPU"
    warning: str | None = None

    if cpu in BUDGET_S:
        dry_limit = float(BUDGET_S[cpu]["dry_run"])
        full_limit = float(BUDGET_S[cpu]["full"])
        dry_why = full_why = f"budget for {cpu}"
    else:
        dry_limit = float(max(b["dry_run"] for b in BUDGET_S.values()))
        full_limit = float(max(b["full"] for b in BUDGET_S.values()))
        dry_why = full_why = f"unrecognised runner CPU {raw_cpu!r}, loosest known budget applied"
        warning = (
            f"::warning title=Unknown runner CPU::{dry_why} — add {cpu!r} to "
            "BUDGET_S in scripts/perf_ci.py so this class is actually gated"
        )

    override = max_seconds_override.strip()
    if override:
        try:
            val = float(override)
            if not math.isfinite(val) or val <= 0:
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"max_seconds {override!r} must be a positive number") from exc
        dry_limit, dry_why = val, "workflow_dispatch override"

    return cpu_label, dry_limit, dry_why, full_limit, full_why, warning


def cmd_summarize(summary_json: str, perf_dir: Path) -> int:
    info = json.loads(summary_json)
    nbytes = info["bytes"]
    cpu = detect_raw_cpu() or "unknown CPU"

    print(f"## xaea perf: {cpu}, {os.cpu_count()} cores, {nbytes / 2**30:.2f} GiB payload")
    print(
        f"\nThreads: {info['decoders']} decoders, {info['writers']} writers "
        "(defaults; decoders = cores-1, min 2)\n"
    )
    print("| benchmark | mean | ± σ | min | MiB/s (mean) |")
    print("|---|---:|---:|---:|---:|")

    for path in sorted(perf_dir.glob("*.json")):
        with path.open() as f:
            results = json.load(f)["results"]
        for r in results:
            t = r["summary"]["time_wall_clock"]
            mibs = nbytes / 2**20 / t["mean"]
            print(
                f"| {r['name']} | {t['mean']:.2f} s | {t['stddev'] or 0:.2f} | "
                f"{t['min']:.2f} | {mibs:,.0f} |"
            )
    return 0


def cmd_enforce(perf_dir: Path, max_seconds_override: str) -> int:
    raw_cpu = detect_raw_cpu()
    try:
        cpu_label, dry_limit, dry_why, full_limit, full_why, warning = resolve_budgets(
            raw_cpu, max_seconds_override
        )
    except ValueError as err:
        print(f"::error title=Bad input::{err}")
        return 1

    if warning:
        print(warning)

    failed = False

    def check(path: Path, bench: str, limit: float, why: str) -> None:
        nonlocal failed
        with path.open() as f:
            rs = {r["name"]: r for r in json.load(f)["results"]}
        mean = rs[bench]["summary"]["time_wall_clock"]["mean"]
        print(f"{bench} mean {mean:.2f}s on {cpu_label} (limit {limit:g}s — {why})")
        if mean > limit:
            print(
                f"::error title=Perf regression::{bench} took {mean:.1f}s on average "
                f"on {cpu_label}, over the {limit:g}s budget"
            )
            failed = True

    check(perf_dir / "readonly.json", DRY_RUN_BENCH, dry_limit, dry_why)
    full_path = perf_dir / "full.json"
    if full_path.exists():
        check(full_path, FULL_EXTRACT_BENCH, full_limit, full_why)

    return 1 if failed else 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("summarize", help="print GitHub step summary Markdown")
    p_sum.add_argument("--summary-json", required=True, help="JSON output from xaea extract --dry-run --json")
    p_sum.add_argument("--perf-dir", type=Path, default=Path("perf"), help="directory containing hyperfine JSONs")

    p_enf = sub.add_parser("enforce", help="check benchmark means against per-CPU budgets")
    p_enf.add_argument("--perf-dir", type=Path, default=Path("perf"), help="directory containing hyperfine JSONs")
    p_enf.add_argument("--max-seconds", default="", help="optional workflow_dispatch override for extract --dry-run")

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "summarize":
        return cmd_summarize(args.summary_json, args.perf_dir)
    if args.command == "enforce":
        return cmd_enforce(args.perf_dir, args.max_seconds)
    raise AssertionError(f"unexpected command: {args.command}")


if __name__ == "__main__":
    sys.exit(main())
