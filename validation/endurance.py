"""Run uncached local conformance checks against a fixed Git archive.

Capture both the raw results and a chronological index. Only completed
subprocess durations count toward the requested number of seconds.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_go(log, item):
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    tests = [x for x in rows if "Test" in x]
    passed = {x["Test"] for x in tests if x["Action"] == "pass"}
    mandatory = {"TestIndependentPeer", "TestOQS", "TestGcrypt", "TestReferenceRecords",
                 "TestProtocol/vector", "TestLongStream", "TestListenerLifecycle",
                 "TestDeliveryPrefixes", "TestOrderedDelivery", "TestReferenceKAT"}
    missing = mandatory - passed
    item["passed"] = sum(x["Action"] == "pass" for x in tests)
    item["skipped"] = [x["Test"] for x in tests if x["Action"] == "skip"]
    item["missing"] = sorted(missing)
    item["cuts"] = sum(name.startswith("TestProtocol/transport/cut-") for name in passed)
    item["identities"] = sum(name.startswith("TestProtocol/identity/") for name in passed)
    # Older bnc/1 archives have no client readiness step.
    cuts = 60 if "TestProtocol/transport/timeout-ready" in passed else 59
    return not missing and not item["skipped"] and item["cuts"] == cuts and item["identities"] == 10


def run(src, results, seconds, rev, toolchain):
    base = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", CGO_ENABLED="0")
    for key in ["BNC_LIBOQS", "BNC_LIBGCRYPT", "BNC_REFERENCE_PYTHON"]:
        if not base.get(key):
            raise SystemExit(f"required variable is absent: {key}")
    base.pop("BNC_TEST_VECTOR", None)
    base.pop("PYTHONOPTIMIZE", None)
    base.pop("GOFLAGS", None)
    exe = results / "bnc"
    subprocess.run(["go", "build", "-mod=vendor", "-trimpath", "-buildvcs=false",
                    "-o", exe, "./cmd/bnc"], cwd=src, env=base, check=True)
    meta = dict(start=now(), revision=rev, toolchain=toolchain, seconds=seconds,
                archive_sha256=sha(results / "source.tar"), binary_sha256=sha(exe))
    (results / "start.json").write_text(json.dumps(meta, indent=2) + "\n")
    # Limit concurrency independently of the number of available cores.
    modes = [
        ("standard", {"GOMAXPROCS": "4"}, []),
        ("portable", {"GOMAXPROCS": "2"}, ["-tags=purego", "-gcflags=all=-d=checkptr=2"]),
        ("race", {"GOMAXPROCS": "4", "CGO_ENABLED": "1"}, ["-race"]),
        ("single", {"GOMAXPROCS": "1", "GOMEMLIMIT": "128MiB"}, []),
        ("gc", {"GOMAXPROCS": "3", "GOGC": "35", "GOMEMLIMIT": "96MiB"}, []),
    ]
    spent = 0.0
    failures = 0
    index = 0
    with (results / "events.jsonl").open("x", buffering=1) as events:
        while spent < seconds:
            i = index // 2
            mode, env, flags = modes[i % len(modes)]
            if index % 2:
                mode = "soak" if i % 2 else "cli"
                env = {"GOMAXPROCS": str(1 + i % 4)}
                cmd = ["python3", f"validation/{mode}.py", str(exe)]
            else:
                cmd = ["go", "test", "-mod=vendor", "-count=1", "-json", "-shuffle=on",
                       "-timeout=20m", "-p=3", *flags, "./..."]
            index += 1
            log = results / f"{index:04d}-{mode}.log"
            item = dict(index=index, mode=mode, start=now(), flags=flags if cmd[0]=="go" else [],
                        environment=env, log=log.name)
            print(json.dumps(item), file=events)
            start = time.monotonic()
            with log.open("xb") as out:
                p = subprocess.run(cmd, env=base | env, cwd=src, stdout=out, stderr=subprocess.STDOUT)
            duration = time.monotonic() - start
            spent += duration
            item.update(end=now(), elapsed=duration, cumulative=spent, exit=p.returncode,
                        log_sha256=sha(log))
            ok = p.returncode == 0
            if ok:
                if cmd[0] == "go":
                    ok = check_go(log, item)
                else:
                    ok = "PASS:" in log.read_text()
            item["success"] = ok
            print(json.dumps(item), file=events)
            print(item["end"], index, mode, ok, round(spent, 1), flush=True)
            if not ok:
                failures += 1
                # Retain failing evidence and stop a broken environment promptly.
                if duration < 3 or failures >= 3:
                    break
    summary = dict(end=now(), runs=index, failures=failures, subprocess_seconds=spent)
    (results / "end.json").write_text(json.dumps(summary, indent=2) + "\n")
    return int(failures != 0 or spent < seconds)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path, help="new output directory outside the source snapshot")
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--seconds", type=int, default=7200)
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("duration must be positive")
    rev = subprocess.check_output(["git", "rev-parse", "--verify", args.revision + "^{commit}"],
                                  text=True).strip()
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=False, mode=0o700)
    archive = results / "source.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", archive, rev], check=True)
    toolchain = subprocess.check_output(["go", "version"], text=True).strip()
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["tar", "-xf", archive, "-C", folder], check=True)
        return run(Path(folder), results, args.seconds, rev, toolchain)


if __name__ == "__main__":
    sys.exit(main())
