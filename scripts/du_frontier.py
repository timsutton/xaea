#!/usr/bin/env python3
"""Quantify the "du-neutral LZ4" frontier for `--compress-algo mixed`.

Extract the same archive twice, once `--compress-algo lzbitmap` and once
`--compress-algo lz4`, then join per-file APFS block usage (st_blocks,
512 B units, which for decmpfs files counts compressed extents).

For a ladder of LZBITMAP-advantage thresholds T, report the payload MiB in
files >= --min-bytes whose LZBITMAP du advantage is <= T% (and which could
therefore be stored as LZ4 for <= T% more du), plus the modeled encode-CPU
saving from switching them. T=0 is the exactly-du-neutral frontier.

Usage: du_frontier.py LZBITMAP_TREE LZ4_TREE [--min-bytes N]
"""
import argparse
import os
import sys
from pathlib import Path


def walk(root: str) -> dict[str, tuple[int, int]]:
    """rel path -> (size, st_blocks) for every regular file."""
    out = {}
    base = Path(root)
    for dirpath, _dirnames, filenames in os.walk(base):
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            if not os.path.isfile(p):
                continue
            out[str(p.relative_to(base))] = (st.st_size, st.st_blocks)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("lb_tree")
    ap.add_argument("l4_tree")
    ap.add_argument("--min-bytes", type=int, default=8192)
    ap.add_argument("--lzbit-mibs-per-s", type=float, default=350.0)
    ap.add_argument("--lz4-mibs-per-s", type=float, default=1000.0)
    args = ap.parse_args()

    lb = walk(args.lb_tree)
    l4 = walk(args.l4_tree)
    only_lb, only_l4 = lb.keys() - l4.keys(), l4.keys() - lb.keys()
    if only_lb or only_l4:
        print(f"warning: tree mismatch {len(only_lb)}/{len(only_l4)} files", file=sys.stderr)
    total_lb = sum(v[1] for v in lb.values())
    total_l4 = sum(v[1] for v in l4.values())
    print(f"files: {len(lb)} {len(l4)}   total du: lzbitmap {total_lb*512/2**30:.2f} GiB   "
          f"lz4 {total_l4*512/2**30:.2f} GiB   delta {(total_l4-total_lb)*512/2**30:+.2f} GiB")

    band = [(s, a, l4[k][1]) for k, (s, a) in lb.items() if k in l4 and s >= args.min_bytes]
    print(f"candidates (>= {args.min_bytes} B): {len(band)} files, "
          f"{sum(s for s, _, _ in band)/2**30:.2f} GiB payload\n")

    print(f"{'adv<=':>6} {'files':>7} {'payload':>9} {'du add':>8} {'enc save':>9}")
    for t in (0, 1, 2, 3, 4, 5, 7, 10, 15, 20, 30, 50):
        n = 0
        du_add = 0
        payload = 0
        for s, a, b in band:
            if a == 0:
                continue
            if (b - a) / a * 100 <= t:
                n += 1
                du_add += max(b - a, 0) * 512
                payload += s
        enc_save = payload / 2**20 * (1 / args.lzbit_mibs_per_s - 1 / args.lz4_mibs_per_s)
        print(f"{t:>5}% {n:>7} {payload/2**30:>8.2f}G {du_add/2**20:>+7.0f}M {enc_save:>8.2f}s")
    print(f"\n(enc save = core-seconds at {args.lzbit_mibs_per_s:.0f} MiB/s LZBITMAP vs "
          f"{args.lz4_mibs_per_s:.0f} MiB/s LZ4; ~14 cores available)")


if __name__ == "__main__":
    main()
