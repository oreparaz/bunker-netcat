"""Run independent randomized comparisons on spare logical CPUs."""
import argparse
from collections import Counter
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import tempfile
import time


TESTS = {"TestOQS", "TestOQS/ml_kem_1024", "TestOQS/classic_mceliece_8192128",
         "TestOQS/frodokem_1344_shake", "TestGcrypt", "TestReferenceRecords"}


def child_seconds():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path, help="new directory for logs and measurements")
    parser.add_argument("--workers", type=int, help="default: all available logical CPUs except one")
    parser.add_argument("--rounds", type=int, default=8, help="comparisons per worker")
    args = parser.parse_args()
    pin = hasattr(os, "sched_setaffinity")
    cpus = sorted(os.sched_getaffinity(0)) if pin else list(range(os.cpu_count() or 1))
    count = max(1, len(cpus) - 1) if args.workers is None else args.workers
    if not 1 <= count <= len(cpus) or args.rounds < 1:
        parser.error("invalid worker count or rounds")
    for var in ("BNC_LIBOQS", "BNC_LIBGCRYPT"):
        if not os.environ.get(var):
            parser.error(f"set {var} for independent comparisons")
    out = args.results.resolve()
    out.mkdir(parents=True, mode=0o700)
    src = Path(__file__).resolve().parent
    env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", CGO_ENABLED="0")
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "compare.test"
        subprocess.run(["go", "test", "-c", "-mod=vendor", "-trimpath", "-o", exe, "."],
                       cwd=src, env=env, check=True)
        env["GOMAXPROCS"] = "1"
        command = [exe, "-test.v", "-test.shuffle=on", "-test.timeout=30m",
                   f"-test.count={args.rounds}", "-test.run=^Test(OQS|Gcrypt|ReferenceRecords)$"]

        def worker(cpu):
            # Linux affinity is per thread. Each child inherits its launching
            # thread's affinity, including the external reference processes.
            if pin:
                os.sched_setaffinity(0, {cpu})
            try:
                path = out / f"worker-{cpu}.log"
                with path.open("xb") as log:
                    run = subprocess.run(command, cwd=src, env=env, stdout=log,
                                         stderr=subprocess.STDOUT)
                data = path.read_bytes()
                passed = Counter(re.findall(rb"^\s*--- PASS: (\S+)", data, re.MULTILINE))
                expected = {name.encode(): args.rounds for name in TESTS}
                success = run.returncode == 0 and passed == expected and data.endswith(b"PASS\n")
                return dict(worker=cpu, exit=run.returncode, success=success,
                            sha256=hashlib.sha256(data).hexdigest())
            finally:
                if pin:
                    os.sched_setaffinity(0, cpus)

        print(f"Running {count} workers, {args.rounds} rounds each, pinned={pin}", flush=True)
        before = child_seconds()
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(worker, cpus[:count]))
        elapsed = time.monotonic() - start
        seconds = child_seconds() - before
        summary = dict(workers=count, pinned=pin, rounds_per_worker=args.rounds,
                       failed_workers=sum(not r["success"] for r in results),
                       wall_seconds=elapsed, cpu_seconds=seconds, average_cpus=seconds/elapsed,
                       executable_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
        (out / "summary.json").write_text(json.dumps(dict(**summary, results=results), indent=2) + "\n")
        print(json.dumps(summary, indent=2))
        if summary["failed_workers"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
