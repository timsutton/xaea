#!/usr/bin/env python3
"""Interleaved paired A/B driver for `xaea extract`.

Rotates variant order every round, wipes + settles the output dir before
each timed run, and reports per-round paired differences vs the first
variant, with mean, SE, t, and sign agreement. Decision rule used by
PERFORMANCE-NOTES.md: adopt at paired mean >= 0.15 s, >= 3 SE, >= 6/8
rounds favoring.

Usage: scripts/paired_ab.py [-r ROUNDS] [-b BIN] [--settle SEC] ARCHIVE \
       variant[=EXTRA_ARGS] ...
A variant is `name` (no extra args) or `name=--flag --flag2`.
Prints one line per run, then the paired table.

Requires /usr/bin/time -l (macOS). Wall/CPU/RSS are process-wide.
"""
import argparse
import math
import re
import subprocess
import sys
import time
from pathlib import Path
from random import Random

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target/bench-out"
TIME_RE = re.compile(
    r"^\s+(?P<wall>[\d.]+)\s+real\s+(?P<user>[\d.]+)\s+user\s+(?P<sys>[\d.]+)\s+sys",
    re.M,
)
RSS_RE = re.compile(r"(?P<rss>\d+)\s+maximum resident set size")


def run(bin_: str, archive: str, extra: list[str], settle: float) -> tuple[float, float, float, float]:
    import os

    env = dict(os.environ)
    env_over, args = {}, []
    for a in extra:
        if a.startswith("env:"):
            k, _, v = a[4:].partition("=")
            env_over[k] = v
        else:
            args.append(a)
    env.update(env_over)
    subprocess.run(["rm", "-rf", str(OUT)], check=False)
    time.sleep(settle)  # let fseventsd/APFS settle after wiping the tree
    cmd = ["caffeinate", "-i", "/usr/bin/time", "-l", bin_, "extract", archive, str(OUT), *args]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        Path("/tmp/paired_ab_fail.log").write_text(p.stderr)
        sys.exit(f"run failed ({p.returncode}): {p.stderr.strip()[:400]}")
    m = TIME_RE.search(p.stderr)
    r = RSS_RE.search(p.stderr)
    if not m:
        sys.exit(f"time output unmatched:\n{p.stderr[-500:]}")
    rss = int(r["rss"]) / (1 << 30) if r else float("nan")
    return float(m["wall"]), float(m["user"]), float(m["sys"]), rss


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("archive")
    ap.add_argument("variants", nargs="+", metavar="VARIANT")
    ap.add_argument("-r", "--rounds", type=int, default=8)
    ap.add_argument("-b", "--bin", default=str(ROOT / "target/release/xaea"))
    ap.add_argument("--settle", type=float, default=2.0)
    ap.add_argument("--seed", type=int, default=0xC0FFEE)
    args = ap.parse_args()

    variants = []
    for v in args.variants:
        name, _, extra = v.partition("=")
        variants.append((name, extra.split()))
    base = variants[0][0]
    rng = Random(args.seed)

    # name -> round -> (wall,user,sys,rss)
    data: dict[str, dict[int, tuple[float, float, float, float]]] = {n: {} for n, _ in variants}
    for rnd in range(1, args.rounds + 1):
        order = list(variants)
        rng.shuffle(order)  # rotating order kills machine-state drift bias
        for name, extra in order:
            wall, user, sys_, rss = run(args.bin, args.archive, extra, args.settle)
            data[name][rnd] = (wall, user, sys_, rss)
            print(f"round {rnd:>2} {name:<12} wall={wall:6.3f} cpu={user+sys_:6.1f} rss={rss:4.2f}", flush=True)

    print(f"\npaired vs '{base}' (positive = variant faster), {args.rounds} rounds")
    print(f"{'variant':<12} {'mean':>7} {'dmean':>8} {'dse':>6} {'t':>6} {'fav':>5} {'dcpu':>6} {'drss':>6}")
    for name, _ in variants:
        rounds = sorted(data[name])
        walls = [data[name][r][0] for r in rounds]
        d = [data[base][r][0] - data[name][r][0] for r in rounds]  # positive = variant faster
        n = len(d)
        mean = sum(d) / n
        sd = math.sqrt(sum((x - mean) ** 2 for x in d) / max(n - 1, 1))
        se = sd / math.sqrt(n)
        t = mean / se if se else float("nan")
        fav = sum(1 for x in d if x > 0)
        dcpu = sum(sum(data[name][r][1:3]) - sum(data[base][r][1:3]) for r in rounds) / n
        drss = sum(data[name][r][3] - data[base][r][3] for r in rounds) / n
        print(f"{name:<12} {sum(walls)/n:>6.3f}s {mean:>+7.3f}s {se:>6.3f} {t:>6.1f} {fav:>2}/{n:<2} {dcpu:>+6.1f} {drss:>+6.2f}")


if __name__ == "__main__":
    main()
