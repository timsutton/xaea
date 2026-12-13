#!/usr/bin/env python3
"""Ceiling probe: how much wall time would removing mkdir from the
critical path save? Extracts into a pre-created directory skeleton
(directories pre-made with plain mkdir, timed separately and NOT counted,
since a real implementation would overlap them with the gate phase) vs a
stock extraction. Interleaved, rotating order, settled output dir.

Usage: mkdir_ceiling.py ARCHIVE [--rounds N]
"""
import argparse
import subprocess
import time
from pathlib import Path
from random import Random

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target/bench-out"
SKEL_SRC = ROOT / "target/du-lb"  # any full tree gives the dir list


def dirs_list() -> list[str]:
    out = []
    for dirpath, dirnames, _ in os_walk():
        rel = str(Path(dirpath).relative_to(SKEL_SRC))
        if rel != ".":
            out.append(rel)
    return out


def os_walk():
    import os

    yield from os.walk(SKEL_SRC)


def wipe():
    subprocess.run(["rm", "-rf", str(OUT)], check=False)
    time.sleep(2.0)


def mk_skeleton(dirs: list[str]) -> float:
    t0 = time.perf_counter()
    for d in dirs:
        (OUT / d).mkdir(parents=True, exist_ok=True)
    return time.perf_counter() - t0


def run(bin_: str, archive: str, skeleton: bool = False) -> float:
    import os

    env = dict(os.environ)
    if skeleton:
        env["XAEA_PROBE_SKELETON"] = "1"
    cmd = ["caffeinate", "-i", "/usr/bin/time", bin_, "extract", archive, str(OUT)]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise SystemExit(f"run failed: {p.stderr.strip()[-400:]}")
    # /usr/bin/time prints "\t8.34 real"
    last = p.stderr.strip().splitlines()[-1].split()
    return float(last[0])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("archive")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--bin", default=str(ROOT / "target/release/xaea"))
    args = ap.parse_args()
    dirs = dirs_list()
    print(f"skeleton: {len(dirs)} dirs")
    rng = Random(42)
    bare, skel, skel_costs = [], [], []
    for rnd in range(args.rounds):
        order = ["bare", "skel"]
        rng.shuffle(order)
        res = {}
        for kind in order:
            wipe()
            if kind == "skel":
                c = mk_skeleton(dirs)
                skel_costs.append(c)
            else:
                c = 0.0
                time.sleep(2.0)  # symmetry with the skeleton's prep pause
            w = run(args.bin, args.archive, skeleton=(kind == "skel"))
            res[kind] = w
            print(f"round {rnd+1} {kind:<5} wall={w:6.3f}"
                  + (f"  (skeleton prep {c:.2f})" if kind == "skel" else ""))
        bare.append(res["bare"])
        skel.append(res["skel"])
    mb, ms = sum(bare) / len(bare), sum(skel) / len(skel)
    d = [b - s for b, s in zip(bare, skel)]
    fav = sum(1 for x in d if x > 0)
    print(f"\nbare {mb:.3f}  skeleton {ms:.3f}  delta {sum(d)/len(d):+.3f}s "
          f"({fav}/{len(d)} favor skeleton)  skeleton prep mean {sum(skel_costs)/len(skel_costs):.2f}s")


if __name__ == "__main__":
    main()
