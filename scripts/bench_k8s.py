#!/usr/bin/env python3
"""Run xaea performance benchmarks on local Linux hardware in Kubernetes.

Cross-compiles xaea for the runner pod's Linux architecture (via
`cargo zigbuild`), caches .aea fixtures on the pod's persistent volume, verifies
the node is quiet, and runs `scripts/bench.py` (or a one-shot `XAEA_STATS=1`
profile run) inside the cluster's `bench/runner` pod with full CPU access and
post-run background-interference accounting.

See ~/git/homelab/k8s/bench/ for the Kubernetes manifests.

Needs: kubectl (with access to the cluster) and cargo-zigbuild + zig (unless
passing a prebuilt Linux binary with -b).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FS_ROOTS = {
    "xfs": "/bench/scratch",
    "ext4": "/scratch/ext4",
    "tmpfs": "/scratch/tmpfs",
}

ARCH_TARGETS = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
}

EXAMPLES = """\
examples:
  scripts/bench_k8s.py --status
  scripts/bench_k8s.py fixtures/Xcode_27.3_beta_2.aea
  scripts/bench_k8s.py -d Xcode_27.3_beta_2.aea 'lzma-turbo=--decoder lzma-turbo' 'liblzma=--decoder liblzma'
  scripts/bench_k8s.py --fs ext4 -r 5 Xcode_27.3_beta_2.aea 'w4=-w 4' 'w8=-w 8' 'w12=-w 12'
  scripts/bench_k8s.py --fs tmpfs -r 5 Xcode_27.3_beta_2.aea
  scripts/bench_k8s.py --stats Xcode_27.3_beta_2.aea
  scripts/bench_k8s.py --sync-only /path/to/Xcode.aea
"""

# Remote Python snippet that receives raw bytes on stdin, hashes on the fly,
# verifies SHA-256, and atomically moves into place.
REMOTE_RECV_SCRIPT = r"""
import hashlib, os, sys
from pathlib import Path

dest = Path(sys.argv[1])
expected_sha = sys.argv[2]
mode = int(sys.argv[3], 8)
write_sidecar = sys.argv[4] == "1"

dest.parent.mkdir(parents=True, exist_ok=True)
tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}"
h = hashlib.sha256()
try:
    with open(tmp, "wb") as out:
        while True:
            chunk = sys.stdin.buffer.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            h.update(chunk)
        out.flush()
        os.fsync(out.fileno())
    actual = h.hexdigest()
    if actual != expected_sha:
        raise SystemExit(f"upload sha256 mismatch for {dest}: got {actual}, expected {expected_sha}")
    os.chmod(tmp, mode)
    os.replace(tmp, dest)
    if write_sidecar:
        sidecar = Path(f"{dest}.sha256")
        sidecar_tmp = dest.parent / f".{dest.name}.sha256.tmp.{os.getpid()}"
        sidecar_tmp.write_text(f"{actual}\n")
        os.replace(sidecar_tmp, sidecar)
finally:
    if tmp.exists():
        tmp.unlink(missing_ok=True)
"""

# Remote Python snippet that acquires the exclusive bench lock, runs the
# benchmark in its own process group with a stdin-EOF watchdog (so local Ctrl-C
# cleanly terminates remote processes and wipes scratch), and measures host vs.
# pod CPU to detect background interference on the node.
REMOTE_EXEC_SCRIPT = r"""
import fcntl, json, os, select, shutil, signal, subprocess, sys, threading, time
from pathlib import Path

cfg = json.loads(sys.argv[1])
run_dir = Path(cfg["run_dir"])
scratch_dir = Path(cfg["scratch_dir"])
lock_path = Path("/bench/runs/.lock")
lock_path.parent.mkdir(parents=True, exist_ok=True)

CLK_TCK = os.sysconf("SC_CLK_TCK")


def read_host_cpu_secs() -> tuple[float, float]:
    with open("/proc/stat") as f:
        fields = f.readline().split()
    # cpu user nice system idle iowait irq softirq steal ...
    vals = [int(x) for x in fields[1:9]]
    user_secs = (vals[0] + vals[1]) / CLK_TCK
    sys_secs = (vals[2] + vals[5] + vals[6] + (vals[7] if len(vals) > 7 else 0)) / CLK_TCK
    return user_secs, sys_secs


def read_pod_cpu_secs() -> tuple[float, float]:
    user_s = 0.0
    sys_s = 0.0
    try:
        with open("/sys/fs/cgroup/cpu.stat") as f:
            for line in f:
                if line.startswith("user_usec "):
                    user_s = int(line.split()[1]) / 1e6
                elif line.startswith("system_usec "):
                    sys_s = int(line.split()[1]) / 1e6
    except OSError:
        pass
    return user_s, sys_s


def fs_type_of(path: Path) -> str:
    p = subprocess.run(
        ["findmnt", "-no", "FSTYPE", "--target", str(path)],
        capture_output=True,
        text=True,
    )
    return p.stdout.strip() or "unknown"


def kill_pg(proc: subprocess.Popen) -> None:
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


lock_fd = open(lock_path, "w")
try:
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("bench-k8s: waiting for another benchmark run on this node to finish...", file=sys.stderr, flush=True)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)

disconnected = threading.Event()
stop_watcher = threading.Event()
active_proc: list[subprocess.Popen | None] = [None]


def watch_stdin() -> None:
    try:
        while not stop_watcher.is_set():
            ready, _, _ = select.select([0], [], [], 0.2)
            if not ready:
                continue
            data = os.read(0, 64)
            if not data:
                break
        else:
            return
    except OSError:
        pass
    disconnected.set()
    proc = active_proc[0]
    if proc is not None and proc.poll() is None:
        kill_pg(proc)


watcher = threading.Thread(target=watch_stdin, daemon=True)
watcher.start()

env = os.environ.copy()
env.update(cfg["env"])

rc = 0
try:
    if not cfg["dry"]:
        scratch_dir.parent.mkdir(parents=True, exist_ok=True)
        print(f"fs:      {fs_type_of(scratch_dir.parent)} ({scratch_dir.parent})", flush=True)

    t0 = time.monotonic()
    hu0, hs0 = read_host_cpu_secs()
    pu0, ps0 = read_pod_cpu_secs()

    for step in cfg["commands"]:
        if disconnected.is_set():
            rc = 130
            break
        if step.get("banner"):
            print(step["banner"], flush=True)
        if step.get("wipe_scratch"):
            shutil.rmtree(scratch_dir, ignore_errors=True)
        step_env = env
        if step.get("env"):
            step_env = env.copy()
            step_env.update(step["env"])
        proc = subprocess.Popen(
            step["argv"],
            env=step_env,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        active_proc[0] = proc
        rc = proc.wait()
        active_proc[0] = None
        if rc != 0:
            break

    wall = max(time.monotonic() - t0, 1e-6)
    hu1, hs1 = read_host_cpu_secs()
    pu1, ps1 = read_pod_cpu_secs()
    # Compare user-space CPU separately from kernel/sys CPU: filesystem
    # writeback threads (xfsaild, flush kworkers) triggered by our own writes
    # run in the root cgroup and show up in host sys time, not pod cpu.stat.
    other_user = max(0.0, (hu1 - hu0) - (pu1 - pu0))
    other_sys = max(0.0, (hs1 - hs0) - (ps1 - ps0))
    ncpu = os.cpu_count() or 1
    other_user_cores = other_user / wall
    other_user_pct = (other_user / (wall * ncpu)) * 100.0

    if not disconnected.is_set():
        status = "quiet" if other_user_pct < 5.0 else "NOISY"
        print(
            f"\nnoise:   other user CPU {other_user:.2f}s (~{other_user_cores:.2f} cores, "
            f"{other_user_pct:.2f}% of node), kernel/kthreads {other_sys:.2f}s over {wall:.1f}s [{status}]",
            flush=True,
        )
        if status == "NOISY":
            print(
                "WARNING: significant competing user-space CPU activity occurred on the node during this run; "
                "treat results with caution.",
                file=sys.stderr,
                flush=True,
            )
finally:
    stop_watcher.set()
    watcher.join(timeout=1.0)
    shutil.rmtree(scratch_dir, ignore_errors=True)
    if disconnected.is_set():
        shutil.rmtree(run_dir, ignore_errors=True)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        lock_fd.close()

sys.exit(rc)
"""


class KubeRunner:
    def __init__(self, context: str, namespace: str, deployment: str) -> None:
        self.context = context
        self.namespace = namespace
        self.deployment = deployment
        self._pod: str | None = None
        self._node: str | None = None

    def _base(self) -> list[str]:
        return ["kubectl", "--context", self.context, "-n", self.namespace]

    def resolve_pod(self) -> tuple[str, str]:
        if self._pod and self._node:
            return self._pod, self._node
        dep = subprocess.run(
            [*self._base(), "get", "deployment", self.deployment, "-o", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if dep.returncode == 0:
            match_labels = json.loads(dep.stdout).get("spec", {}).get("selector", {}).get("matchLabels", {})
            selector = ",".join(f"{k}={v}" for k, v in sorted(match_labels.items())) or "app=bench-runner"
        else:
            selector = "app=bench-runner"
        p = subprocess.run(
            [
                *self._base(),
                "get",
                "pods",
                "-l",
                selector,
                "-o",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if p.returncode != 0:
            sys.exit(
                f"bench-k8s: failed to query runner pod in {self.context}/{self.namespace}:\n"
                f"{p.stderr.strip()}"
            )
        items = json.loads(p.stdout).get("items", [])
        ready = [
            pod
            for pod in items
            if pod.get("status", {}).get("phase") == "Running"
            and any(
                c.get("type") == "Ready" and c.get("status") == "True"
                for c in pod.get("status", {}).get("conditions", [])
            )
        ]
        if not ready:
            sys.exit(
                f"bench-k8s: no Ready bench-runner pod in {self.context}/{self.namespace}.\n"
                f"Deploy k8s/bench from ~/git/homelab first:\n"
                f"  kubectl --context {self.context} create namespace {self.namespace}\n"
                f"  kubectl --context {self.context} -n {self.namespace} apply -k ~/git/homelab/k8s/bench"
            )
        pod = ready[0]
        self._pod = pod["metadata"]["name"]
        self._node = pod["spec"].get("nodeName", "unknown")
        return self._pod, self._node

    def exec_cmd(
        self,
        argv: list[str],
        *,
        capture: bool = True,
        check: bool = True,
        stdin_bytes: bytes | None = None,
    ) -> subprocess.CompletedProcess:
        pod, _ = self.resolve_pod()
        cmd = [*self._base(), "exec", *(["-i"] if stdin_bytes is not None else []), pod, "-c", "runner", "--", *argv]
        return subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=capture,
            text=stdin_bytes is None and capture,
            check=check,
        )

    def exec_python(self, script: str, *args: str) -> str:
        res = self.exec_cmd(["python3", "-c", script, *args], capture=True, check=True)
        return res.stdout

    def upload_file(self, local: Path, remote: str, *, mode: int = 0o644, sidecar: bool = False, show_progress: bool = False) -> str:
        size = local.stat().st_size
        with open(local, "rb") as f:
            sha = hashlib.file_digest(f, "sha256").hexdigest()
        self._stream_file(local, remote, sha, size, mode=mode, sidecar=sidecar, show_progress=show_progress)
        return sha

    def _stream_file(
        self,
        local: Path,
        remote: str,
        sha: str,
        size: int,
        *,
        mode: int,
        sidecar: bool,
        show_progress: bool,
    ) -> None:
        pod, _ = self.resolve_pod()
        cmd = [
            *self._base(),
            "exec",
            "-i",
            pod,
            "-c",
            "runner",
            "--",
            "python3",
            "-c",
            REMOTE_RECV_SCRIPT,
            remote,
            sha,
            f"{mode:o}",
            "1" if sidecar else "0",
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdin is not None
        sent = 0
        t0 = time.monotonic()
        last_report = t0
        is_tty = sys.stderr.isatty()
        try:
            with open(local, "rb") as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    proc.stdin.write(chunk)
                    sent += len(chunk)
                    if show_progress:
                        now = time.monotonic()
                        if now - last_report >= 0.5 or sent == size:
                            elapsed = max(now - t0, 1e-6)
                            rate = (sent / (1 << 20)) / elapsed
                            pct = (sent / size * 100.0) if size else 100.0
                            msg = (
                                f"uploading {local.name}: "
                                f"{sent / (1 << 20):.0f}/{size / (1 << 20):.0f} MiB "
                                f"({pct:5.1f}%, {rate:.1f} MiB/s)"
                            )
                            if is_tty:
                                print(f"\r{msg}   ", end="", file=sys.stderr, flush=True)
                            else:
                                print(msg, file=sys.stderr, flush=True)
                            last_report = now
            proc.stdin.close()
        except BrokenPipeError:
            pass
        stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        rc = proc.wait()
        if show_progress and is_tty:
            print(file=sys.stderr)
        if rc != 0:
            sys.exit(f"bench-k8s: upload to {remote} failed (rc={rc}): {stderr.strip()}")


def local_revision() -> str:
    rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    clean = (
        subprocess.run(
            ["git", "diff", "--quiet", "HEAD", "--", "src", "Cargo.toml", "Cargo.lock"],
            cwd=ROOT,
            check=False,
        ).returncode
        == 0
    )
    return rev if clean else rev + "+dirty"


def sha256_file(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_elf_binary(path: Path) -> None:
    if not path.is_file():
        sys.exit(f"bench-k8s: binary not found: {path}")
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic != b"\x7fELF":
        sys.exit(
            f"bench-k8s: {path} is not a Linux ELF binary (got magic {magic!r}). "
            f"Build with `cargo zigbuild --release --target x86_64-unknown-linux-gnu` or omit -b."
        )


def build_linux_binary(target: str, features: str | None, rustflags: str | None, locked: bool) -> Path:
    if not shutil.which("cargo-zigbuild"):
        sys.exit(
            "bench-k8s: cargo-zigbuild not found on PATH. Install with `cargo install cargo-zigbuild` "
            "(and `brew install zig`), or pass a prebuilt Linux ELF binary with -b."
        )
    if not shutil.which("zig"):
        sys.exit("bench-k8s: zig not found on PATH (`brew install zig`), or pass a prebuilt binary with -b.")

    cmd = ["cargo", "zigbuild", "--release", "--target", target]
    if locked:
        cmd.append("--locked")
    if features:
        cmd += ["--features", features]
    env = os.environ.copy()
    if rustflags:
        env["RUSTFLAGS"] = f"{env.get('RUSTFLAGS', '')} {rustflags}".strip()

    print(f"build:   {' '.join(cmd)}", flush=True)
    t0 = time.monotonic()
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)
    bin_path = ROOT / "target" / target / "release" / "xaea"
    print(f"built:   {bin_path.relative_to(ROOT)} ({bin_path.stat().st_size / (1 << 20):.1f} MiB in {time.monotonic() - t0:.1f}s)", flush=True)
    return bin_path


def probe_node(kube: KubeRunner) -> dict:
    script = r"""
import fcntl, json, os, platform, shutil, time
from pathlib import Path

def read_stat():
    with open("/proc/stat") as f:
        vals = [int(x) for x in f.readline().split()[1:9]]
    total = sum(vals)
    idle = vals[3] + vals[4]
    return total, idle

t0, i0 = read_stat()
time.sleep(0.5)
t1, i1 = read_stat()
dt = max(t1 - t0, 1)
cpu_pct = (1.0 - (i1 - i0) / dt) * 100.0

with open("/proc/loadavg") as f:
    load1, load5, load15 = f.read().split()[:3]

with open("/proc/cpuinfo") as f:
    model = next((l.split(":", 1)[1].strip() for l in f if l.startswith("model name")), "?")

mem_gib = 0
with open("/proc/meminfo") as f:
    for line in f:
        if line.startswith("MemTotal:"):
            mem_gib = int(line.split()[1]) >> 20
            break

cpu_max = Path("/sys/fs/cgroup/cpu.max").read_text().strip() if Path("/sys/fs/cgroup/cpu.max").exists() else "?"
mem_max = Path("/sys/fs/cgroup/memory.max").read_text().strip() if Path("/sys/fs/cgroup/memory.max").exists() else "?"

fixtures = []
fdir = Path("/bench/fixtures")
if fdir.is_dir():
    for p in sorted(fdir.iterdir()):
        if not p.is_file() or p.name.endswith(".sha256") or p.name.startswith("."):
            continue
        sidecar = Path(f"{p}.sha256")
        sha = sidecar.read_text().strip() if sidecar.is_file() else ""
        fixtures.append({"name": p.name, "size": p.stat().st_size, "sha256": sha})

fs_info = {}
for label, path in (("xfs", "/bench"), ("ext4", "/scratch/ext4"), ("tmpfs", "/scratch/tmpfs")):
    if Path(path).exists():
        u = shutil.disk_usage(path)
        fs_info[label] = {"path": path, "total": u.total, "free": u.free}

locked = False
lock_path = Path("/bench/runs/.lock")
if lock_path.exists():
    with open(lock_path, "r+") as lf:
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lf, fcntl.LOCK_UN)
        except BlockingIOError:
            locked = True

print(json.dumps({
    "arch": platform.machine(),
    "kernel": platform.release(),
    "cpu_model": model,
    "ncpu": os.cpu_count(),
    "mem_gib": mem_gib,
    "cpu_pct": round(cpu_pct, 2),
    "loadavg": [load1, load5, load15],
    "cpu_max": cpu_max,
    "mem_max": mem_max,
    "fixtures": fixtures,
    "fs": fs_info,
    "locked": locked,
}))
"""
    return json.loads(kube.exec_python(script))


def check_quiet(kube: KubeRunner, info: dict, max_idle_cpu: float, force: bool) -> None:
    # Gate on live host CPU% rather than 1-minute loadavg, which decays slowly
    # after our own 24-thread benchmark finishes and would block back-to-back runs.
    cpu_pct = info["cpu_pct"]
    if cpu_pct <= max_idle_cpu:
        return

    top = subprocess.run(
        ["kubectl", "--context", kube.context, "top", "pods", "-A", "--sort-by=cpu"],
        capture_output=True,
        text=True,
        check=False,
    )
    top_lines = "\n".join(top.stdout.splitlines()[:8]) if top.returncode == 0 else "(kubectl top unavailable)"
    msg = (
        f"node appears busy: host CPU {cpu_pct:.1f}% (limit {max_idle_cpu:.1f}%), "
        f"loadavg {' '.join(info['loadavg'])}\n"
        f"Top pods:\n{top_lines}"
    )
    if force:
        print(f"WARNING: {msg}\nContinuing anyway because --force was set.\n", file=sys.stderr, flush=True)
    else:
        sys.exit(f"bench-k8s: refusing to benchmark while {msg}\nPass --force to override.")


def sync_fixture(kube: KubeRunner, archive_arg: str, info: dict, *, verify_remote: bool) -> str:
    local = Path(archive_arg)
    cached = {f["name"]: f for f in info["fixtures"]}

    if not local.is_file():
        # Allow referencing an already-cached fixture by basename (handy from worktrees).
        name = local.name
        if name in cached:
            size_gib = cached[name]["size"] / (1 << 30)
            print(f"fixture: {name} (cached on PVC, {size_gib:.2f} GiB)", flush=True)
            return f"/bench/fixtures/{name}"
        avail = ", ".join(sorted(cached)) or "(none)"
        sys.exit(
            f"bench-k8s: local file not found: {archive_arg}\n"
            f"Cached fixtures on cluster: {avail}"
        )

    local = local.resolve()
    name = local.name
    remote_path = f"/bench/fixtures/{name}"
    local_size = local.stat().st_size
    local_sha = sha256_file(local)

    existing = cached.get(name)
    if existing and existing["size"] == local_size and existing["sha256"] == local_sha:
        if verify_remote:
            actual = kube.exec_cmd(["sha256sum", remote_path]).stdout.split()[0]
            if actual != local_sha:
                print(f"fixture: {name} remote checksum mismatch; re-uploading...", file=sys.stderr, flush=True)
            else:
                print(f"fixture: {name} (verified on PVC, {local_size / (1 << 30):.2f} GiB)", flush=True)
                return remote_path
        else:
            print(f"fixture: {name} (cached on PVC, {local_size / (1 << 30):.2f} GiB)", flush=True)
            return remote_path

    print(f"fixture: uploading {local} ({local_size / (1 << 30):.2f} GiB) -> {remote_path}", flush=True)
    kube._stream_file(
        local,
        remote_path,
        local_sha,
        local_size,
        mode=0o644,
        sidecar=True,
        show_progress=True,
    )
    print(f"fixture: {name} synced and verified (sha256 {local_sha[:12]})", flush=True)
    return remote_path


def print_status(kube: KubeRunner) -> None:
    pod, node = kube.resolve_pod()
    info = probe_node(kube)
    print(f"context:  {kube.context}  namespace: {kube.namespace}  pod: {pod}  node: {node}")
    print(f"machine:  {info['cpu_model']} ({info['ncpu']} cpus, {info['mem_gib']} GiB)")
    print(f"kernel:   {info['kernel']} ({info['arch']})")
    print(f"cgroup:   cpu.max={info['cpu_max']}  memory.max={info['mem_max']}")
    print(f"activity: host CPU {info['cpu_pct']:.1f}%, loadavg {' '.join(info['loadavg'])}, bench lock={'HELD' if info['locked'] else 'free'}")
    print("\nfilesystems:")
    for label, fs in info["fs"].items():
        print(f"  {label:<6} {fs['path']:<15} {fs['free'] / (1 << 30):6.1f} GiB free / {fs['total'] / (1 << 30):6.1f} GiB total")
    print("\ncached fixtures (/bench/fixtures):")
    if not info["fixtures"]:
        print("  (none)")
    for f in info["fixtures"]:
        sha = f["sha256"][:12] if f["sha256"] else "unverified"
        print(f"  {f['name']:<40} {f['size'] / (1 << 30):6.2f} GiB  sha256:{sha}")

    top = subprocess.run(
        ["kubectl", "--context", kube.context, "top", "pods", "-A", "--sort-by=cpu"],
        capture_output=True,
        text=True,
        check=False,
    )
    if top.returncode == 0:
        print("\ntop pods by CPU:")
        for line in top.stdout.splitlines()[:8]:
            print(f"  {line}")


def clean_remote(kube: KubeRunner) -> None:
    script = r"""
import fcntl, shutil
from pathlib import Path

lock_path = Path("/bench/runs/.lock")
lock_path.parent.mkdir(parents=True, exist_ok=True)
with open(lock_path, "w") as lf:
    try:
        fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("bench lock is held by an active run; refusing to clean")
    removed = 0
    for root in ("/bench/runs", "/bench/scratch", "/scratch/ext4", "/scratch/tmpfs"):
        p = Path(root)
        if not p.is_dir():
            continue
        for child in p.iterdir():
            if child == lock_path:
                continue
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
            removed += 1
    print(f"cleaned {removed} stale entries")
"""
    print(kube.exec_python(script).strip())


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__,
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("archive", nargs="?", help="local .aea path or cached fixture filename on PVC")
    p.add_argument(
        "variants",
        nargs="*",
        metavar="VARIANT",
        help="name=extra xaea args (default: 'default=')",
    )
    p.add_argument("--status", action="store_true", help="show cluster runner status, fixtures, and node load")
    p.add_argument("--sync-only", action="store_true", help="upload/verify archive fixture on PVC and exit")
    p.add_argument("--clean", action="store_true", help="remove stale run and scratch directories on the runner")

    p.add_argument("-b", dest="bin", type=Path, help="prebuilt Linux ELF xaea binary (skip cargo zigbuild)")
    p.add_argument(
        "-B",
        dest="variant_bins",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="per-variant prebuilt Linux ELF binary (repeatable); when given without VARIANTs, "
        "benchmarks each named binary with default args",
    )
    p.add_argument("--target", help="Rust target triple (default: auto from runner arch, e.g. x86_64-unknown-linux-gnu)")
    p.add_argument("--features", help="Cargo features to pass to cargo zigbuild (e.g. profile)")
    p.add_argument("--rustflags", help="extra RUSTFLAGS for cargo zigbuild")
    p.add_argument("--no-locked", action="store_true", help="omit --locked when invoking cargo zigbuild")

    p.add_argument("-r", "--runs", type=int, default=5, help="timed runs per variant (default: 5)")
    p.add_argument("-w", "--warmup", type=int, default=1, help="warmup runs per variant (default: 1)")
    p.add_argument("-d", "--dry", action="store_true", help="--dry-run: decode+parse only, no filesystem writes")
    p.add_argument(
        "--fs",
        choices=tuple(FS_ROOTS),
        default="xfs",
        help="scratch filesystem for on-disk extraction (default: xfs)",
    )
    p.add_argument("-j", "--json", type=Path, help="write hyperfine JSON export to this local path")
    p.add_argument(
        "-e",
        "--env",
        action="append",
        default=[],
        metavar="KEY=VAL",
        help="extra environment variable for the remote benchmark process (repeatable)",
    )
    p.add_argument(
        "--stats",
        action="store_true",
        help="one-shot XAEA_STATS=1 profile run instead of hyperfine (implies --features profile unless -b is set)",
    )
    p.add_argument(
        "--verify-fixture",
        action="store_true",
        help="re-hash cached remote fixture on disk even if size and sidecar match",
    )

    p.add_argument(
        "--context",
        default=os.environ.get("XAEA_K8S_CONTEXT", "trashcan"),
        help="kubectl context (default: $XAEA_K8S_CONTEXT or trashcan)",
    )
    p.add_argument(
        "--namespace",
        default=os.environ.get("XAEA_K8S_NAMESPACE", "bench"),
        help="Kubernetes namespace (default: $XAEA_K8S_NAMESPACE or bench)",
    )
    p.add_argument("--deployment", default="runner", help="runner Deployment name (default: runner)")
    p.add_argument("--force", action="store_true", help="run even if the node appears busy")
    p.add_argument(
        "--max-idle-cpu",
        type=float,
        default=10.0,
        help="pre-flight max host CPU%% before refusing (default: 10.0)",
    )

    args = p.parse_intermixed_args()
    if not (args.status or args.clean) and not args.archive:
        p.error("archive is required (or pass --status / --clean)")
    if args.stats and args.json:
        p.error("--json is only supported with hyperfine mode (not --stats)")
    for item in args.env:
        if "=" not in item:
            p.error(f"--env must be KEY=VAL, got {item!r}")
    parsed_vbins: dict[str, Path] = {}
    for item in args.variant_bins:
        if "=" not in item:
            p.error(f"-B must be name=path, got {item!r}")
        name, _, path = item.partition("=")
        parsed_vbins[name] = Path(path).resolve()
    args.variant_bins = parsed_vbins
    if not args.variants:
        args.variants = [f"{name}=" for name in parsed_vbins] if parsed_vbins else ["default="]
    for v in args.variants:
        if "=" not in v:
            p.error(f"variant must be name=args, got {v!r}")
    if args.bin:
        args.bin = args.bin.resolve()
    if args.json:
        args.json = args.json.resolve()
    return args


def main() -> None:
    args = parse_args()

    if not shutil.which("kubectl"):
        sys.exit("bench-k8s: kubectl not found on PATH")

    kube = KubeRunner(args.context, args.namespace, args.deployment)

    if args.status:
        print_status(kube)
        return
    if args.clean:
        clean_remote(kube)
        return

    pod, node = kube.resolve_pod()
    info = probe_node(kube)

    if args.sync_only:
        sync_fixture(kube, args.archive, info, verify_remote=args.verify_fixture)
        return

    check_quiet(kube, info, args.max_idle_cpu, args.force)

    target = args.target or ARCH_TARGETS.get(info["arch"])
    if not target:
        sys.exit(f"bench-k8s: unsupported runner architecture {info['arch']!r}; pass --target explicitly")

    features = args.features
    if args.stats and not args.bin:
        feat_list = [f.strip() for f in (features or "").split(",") if f.strip()]
        if "profile" not in feat_list:
            feat_list.append("profile")
        features = ",".join(feat_list)

    need_default_bin = any(v.partition("=")[0] not in args.variant_bins for v in args.variants)
    local_bin: Path | None = None
    if args.bin:
        verify_elf_binary(args.bin)
        local_bin = args.bin
        rev_label = f"{local_revision()} (prebuilt {local_bin.name})"
    elif need_default_bin:
        local_bin = build_linux_binary(target, features, args.rustflags, locked=not args.no_locked)
        suffix = f"{target}" + (f", +{features}" if features else "")
        rev_label = f"{local_revision()} ({suffix})"
    else:
        rev_label = f"{local_revision()} (prebuilt: {', '.join(args.variant_bins)})"

    for vpath in args.variant_bins.values():
        verify_elf_binary(vpath)

    remote_fixture = sync_fixture(kube, args.archive, info, verify_remote=args.verify_fixture)

    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
    run_dir = f"/bench/runs/{run_id}"
    scratch_dir = f"{FS_ROOTS[args.fs]}/{run_id}"
    remote_bin = f"{run_dir}/xaea"
    remote_bench_py = f"{run_dir}/bench.py"
    remote_json = f"{run_dir}/result.json"

    print(f"target:  {kube.context}/{kube.namespace}/{pod} on node {node} ({info['kernel']})", flush=True)
    if local_bin is not None:
        kube.upload_file(local_bin, remote_bin, mode=0o755)

    remote_vbins: dict[str, str] = {}
    for i, (vname, vpath) in enumerate(args.variant_bins.items()):
        rpath = f"{run_dir}/xaea-v{i}"
        kube.upload_file(vpath, rpath, mode=0o755)
        remote_vbins[vname] = rpath

    remote_env = {"XAEA_BENCH_REV": rev_label}
    for item in args.env:
        k, _, v = item.partition("=")
        remote_env[k] = v

    commands: list[dict] = []
    if args.stats:
        for i, v in enumerate(args.variants):
            name, _, extra = v.partition("=")
            extra_args = shlex.split(extra)
            vbin = remote_vbins.get(name, remote_bin)
            base_cmd = [
                vbin,
                "extract",
                remote_fixture,
                scratch_dir,
                *(["--dry-run"] if args.dry else []),
                *extra_args,
            ]
            for w in range(args.warmup):
                commands.append(
                    {
                        "banner": f"\n--- [{name}] warmup {w + 1}/{args.warmup} ---",
                        "wipe_scratch": not args.dry,
                        "argv": base_cmd,
                    }
                )
            commands.append(
                {
                    "banner": f"\n=== [{name}] XAEA_STATS=1 ===",
                    "wipe_scratch": not args.dry,
                    "env": {"XAEA_STATS": "1"},
                    "argv": base_cmd,
                }
            )
    else:
        kube.upload_file(ROOT / "scripts/bench.py", remote_bench_py, mode=0o755)
        vbin_flags = [arg for vname, rpath in remote_vbins.items() for arg in ("-B", f"{vname}={rpath}")]
        bench_argv = [
            "python3",
            remote_bench_py,
            *(["-b", remote_bin] if local_bin is not None else []),
            *vbin_flags,
            "-o",
            scratch_dir,
            "-r",
            str(args.runs),
            "-w",
            str(args.warmup),
            *(["-d"] if args.dry else []),
            *(["-j", remote_json] if args.json else []),
            remote_fixture,
            *args.variants,
        ]
        commands.append({"argv": bench_argv})

    cfg = {
        "run_dir": run_dir,
        "scratch_dir": scratch_dir,
        "dry": args.dry,
        "env": remote_env,
        "commands": commands,
    }

    exec_cmd = [
        *kube._base(),
        "exec",
        "-i",
        pod,
        "-c",
        "runner",
        "--",
        "python3",
        "-c",
        REMOTE_EXEC_SCRIPT,
        json.dumps(cfg),
    ]

    # Keep stdin open as a heartbeat pipe: if the user hits Ctrl-C locally,
    # kubectl exits, closing the pipe and triggering the remote EOF watchdog.
    proc = subprocess.Popen(exec_cmd, stdin=subprocess.PIPE)
    rc = 1
    try:
        rc = proc.wait()
        if rc == 0 and args.json:
            res = kube.exec_cmd(["cat", remote_json], capture=True, check=True)
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(res.stdout)
            print(f"json:    wrote {args.json}", flush=True)
    except KeyboardInterrupt:
        print("\nbench-k8s: interrupted — stopping remote benchmark and cleaning up...", file=sys.stderr, flush=True)
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        sys.exit(130)
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        # Best-effort remote staging cleanup (scratch was already wiped remotely).
        subprocess.run(
            [*kube._base(), "exec", pod, "-c", "runner", "--", "rm", "-rf", run_dir, scratch_dir],
            capture_output=True,
            check=False,
        )

    sys.exit(rc)


if __name__ == "__main__":
    main()
