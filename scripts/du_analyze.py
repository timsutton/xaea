#!/usr/bin/env python3
"""Frontier analysis for a ratio-predictive mixed policy.

Joins two extraction trees of the same archive (LZBITMAP and LZ4) by
per-file APFS block usage, emulates the current `mixed` policy (LZ4 for
<= 4 KiB or >= 95% ASCII text) to isolate the payload a new decision could
actually switch, and reports for a ladder of du-gap thresholds T and probe
floors S_min: switched payload MiB, added du, and modeled encode saving.

Also prints the adv-vs-LZBITMAP-ratio confusion grid, i.e. how well the
achievable LZBITMAP ratio predicts the du gap (the policy only gets the
ratio, measured on a 2 MiB prefix probe, so prediction quality bounds the
policy).

Usage: du_analyze.py LB_TREE L4_TREE
"""
import argparse
import os
from pathlib import Path

CHUNK = 4096
BLOCK = 4096


def walk(root: str) -> dict[str, tuple[int, int]]:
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
            out[str(p.relative_to(base))] = (st.st_size, st.st_blocks * 512)
    return out


def is_text(p: str) -> bool:
    """Emulate src/decmpfs.rs prepare_into_arena text heuristic (4 KiB sample)."""
    try:
        with open(p, "rb") as f:
            sample = f.read(4096)
    except OSError:
        return False
    if not sample:
        return False
    ok = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    return ok * 20 >= len(sample) * 19


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("lb_tree")
    ap.add_argument("l4_tree")
    args = ap.parse_args()

    lb = walk(args.lb_tree)
    l4 = walk(args.l4_tree)
    common = [k for k in lb if k in l4]
    print(f"files: {len(lb)}/{len(l4)} common {len(common)}")
    t_lb = sum(v[1] for v in lb.values())
    t_l4 = sum(v[1] for v in l4.values())
    print(f"total du: lb {t_lb/2**30:.2f} GiB  l4 {t_l4/2**30:.2f} GiB  "
          f"delta {(t_l4-t_lb)/2**20:+.0f} MiB")

    # Classify: what would `mixed` already store as LZ4?
    band = []  # (size, lb_du, adv%) for files mixed currently LZBITMAPs
    for k in common:
        size, dub = lb[k]
        du4 = l4[k][1]
        if size <= 4096:
            continue
        if is_text(os.path.join(args.lb_tree, k)):
            continue
        if dub == 0:
            continue
        band.append((size, dub, (du4 - dub) / dub * 100))
    band_mib = sum(s for s, _, _ in band) / 2**20
    print(f"mixed-LZBITMAP band: {len(band)} files, {band_mib/1024:.2f} GiB payload\n")

    LNZB, LN4 = 350.0, 1000.0  # MiB/s encode rates (measured: A/B slope)
    print(f"{'S_min':>8} {'adv<=':>6} {'files':>6} {'payload':>8} {'du add':>8} {'enc save':>8} {'wall':>6}")
    for s_min in (2 << 20, 4 << 20, 8 << 20, 16 << 20):
        for t in (0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 7.0, 10.0):
            n = payload = du_add = 0
            for size, dub, adv in band:
                if size < s_min or adv > t:
                    continue
                n += 1
                payload += size
                du_add += max(0, dub * adv // 100)
            mib = payload / 2**20
            enc = mib * (1 / LNZB - 1 / LN4)
            print(f"{s_min>>20:>6}M {t:>5.0f}% {n:>6} {mib/1024:>7.2f}G "
                  f"{du_add/2**20:>+7.0f}M {enc:>7.2f}s {enc*0.089:>5.2f}s")
        print()

    # Prediction quality: adv% bands vs LZBITMAP compression ratio (blocks/size).
    print("adv% distribution by LZBITMAP ratio band (payload MiB):")
    bands = [(0.0, 0.10), (0.10, 0.25), (0.25, 0.40), (0.40, 0.55),
             (0.55, 0.70), (0.70, 0.85), (0.85, 0.95), (0.95, 1.05), (1.05, 9.9)]
    adv_bins = [(-99, -5), (-5, 0), (0, 1), (1, 2), (2, 4), (4, 8), (8, 16), (16, 99)]
    grid = {b: [0] * len(adv_bins) for b in range(len(bands))}
    for size, dub, adv in band:
        if size < 2 << 20:
            continue
        r = dub / max(size, 1)
        for i, (lo, hi) in enumerate(bands):
            if lo <= r < hi:
                for j, (lo2, hi2) in enumerate(adv_bins):
                    if lo2 <= adv < hi2:
                        grid[i][j] += size // 2**20
                break
    hdr = "ratio\\adv  " + "".join(f"{lo2:>4}..{hi2:<3}" for lo2, hi2 in adv_bins)
    print(hdr)
    for i, (lo, hi) in enumerate(bands):
        print(f"{lo:>4.2f}-{hi:<4.2f} " + "".join(f"{x:>7}" for x in grid[i])
              + f"  | {sum(grid[i]):>6}")


if __name__ == "__main__":
    main()
