"""Reconcile a completed local endurance run with its raw logs."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_tests(lines, item):
    tests, roles, packages, skipped = set(), set(), set(), set()
    for line in lines:
        event = json.loads(line)
        action, pkg = event["Action"], event["Package"]
        require(action not in ("fail", "build-fail"), line)
        if action == "skip":
            require("Test" not in event, line)
            skipped.add(pkg)
        if action == "pass":
            if "Test" in event:
                name = (pkg, event["Test"])
                require(name not in tests, f"duplicate pass: {name}")
                tests.add(name)
            else:
                packages.add(pkg)
        if event.get("Test") == "TestIndependentPeer":
            roles.update(re.findall(r"go-role-(\d+)-psk-(\d+)", event.get("Output", "")))
    helper = "bunker-netcat/internal/mceliece/internal"
    require(skipped == {helper, helper + "/gf2e13"}, "unexpected skipped packages")
    require(roles == {("0", "0"), ("0", "65"), ("1", "0"), ("1", "65")}, "reference roles")
    require(packages == {p for p, _ in tests} and len(packages) == 13, "incomplete packages")
    require(len(tests) == item["passed"] and not item["skipped"] and not item["missing"],
            "test count or skip mismatch")
    names = {name for _, name in tests}
    required = {
        "TestProtocol/vector", "TestIndependentPeer", "TestReferenceRecords", "TestGcrypt",
        "TestOQS/frodokem_1344_shake", "TestOQS/classic_mceliece_8192128", "TestOQS/ml_kem_1024",
        "TestDeliveryPrefixes", "TestOrderedDelivery", "TestListenerLifecycle", "TestLongStream",
        "TestAllPayloadLengths", "TestChainLifetime", "TestOfficialKATs", "TestReferenceKAT",
        "TestNESSIE", "TestMLKEMACVP", "TestX448RFC7748", "TestOAEPWycheproof", "TestKMAC",
        "TestStandards", "TestAES256CTR",
    }
    require(required <= names, f"missing tests: {required - names}")
    # Archived bnc/1 runs predate the readiness message.
    ready = "TestProtocol/transport/timeout-ready" in names
    for prefix, count in [("transport/cut-", 60 if ready else 59), ("transport/short-write-", 9 if ready else 8), ("identity/", 10)]:
        require(sum(t.startswith("TestProtocol/" + prefix) for t in names) == count, prefix)
    return tests


def check_soak(lines):
    sizes = [0, 1, 123, 124, 125, 379, 380, 381, 65403, 65404, 65405,
             131072, 1048577, 4 << 20, 16 << 20, 64 << 20]
    expected = [f"matched {n} and {n+i} bytes, PSK={bool(i%2)}" for i, n in enumerate(sizes)]
    total = sum(2*n + i for i, n in enumerate(sizes))
    expected.append(f"PASS: {len(sizes)} duplex transfers, {total} bytes")
    require(expected == lines, "transfer results or totals differ")
    return len(sizes), total


def verify(root):
    start = json.loads((root / "start.json").read_text())
    end = json.loads((root / "end.json").read_text())
    index = root / "events.jsonl"
    events = [json.loads(line) for line in index.read_text().splitlines()]
    require(digest(root / "source.tar") == start["archive_sha256"], "source hash")
    require(digest(root / "bnc") == start["binary_sha256"], "binary hash")
    require(len(events) == 2 * end["runs"] and end["failures"] == 0, "incomplete run")
    profiles = [
        ("standard", {"GOMAXPROCS": "4"}, []),
        ("portable", {"GOMAXPROCS": "2"}, ["-tags=purego", "-gcflags=all=-d=checkptr=2"]),
        ("race", {"GOMAXPROCS": "4", "CGO_ENABLED": "1"}, ["-race"]),
        ("single", {"GOMAXPROCS": "1", "GOMEMLIMIT": "128MiB"}, []),
        ("gc", {"GOMAXPROCS": "3", "GOGC": "35", "GOMEMLIMIT": "96MiB"}, []),
    ]
    modes = Counter()
    elapsed, transfers, payload = 0.0, 0, 0
    tests = None
    begin = previous = datetime.fromisoformat(start["start"])
    for i, (opened, closed) in enumerate(zip(events[::2], events[1::2]), 1):
        mode = closed["mode"]
        slot = (i - 1) // 2
        expected = profiles[slot % len(profiles)]
        if i % 2 == 0:
            expected = ("soak" if slot % 2 else "cli", {"GOMAXPROCS": str(1 + slot % 4)}, [])
        require((mode, closed["environment"], closed["flags"]) == expected, f"profile {i}")
        filename = f"{i:04d}-{mode}.log"
        require(closed["index"] == i and opened.items() <= closed.items(), filename)
        require(closed["success"] and closed["exit"] == 0, filename)
        require(closed["log"] == filename and digest(root / filename) == closed["log_sha256"],
                f"log hash: {filename}")
        t0, t1 = map(datetime.fromisoformat, (closed["start"], closed["end"]))
        seconds = closed["elapsed"]
        require(previous <= t0 <= t1 and seconds > 0, f"time order: {filename}")
        require(abs((t1-t0).total_seconds() - seconds) <= 1, f"clock mismatch: {filename}")
        elapsed += seconds
        previous = t1
        require(math.isclose(closed["cumulative"], elapsed), f"elapsed sum: {filename}")
        lines = (root / filename).read_text().splitlines()
        if mode == "cli":
            require(lines == ["PASS: CLI, failed handshakes, PSK, binary duplex, both half-closes"],
                    filename)
        elif mode == "soak":
            count, size = check_soak(lines)
            transfers += count
            payload += size
        else:
            passed = check_tests(lines, closed)
            require(tests is None or tests == passed, f"test inventory changed: {filename}")
            tests = passed
        modes[mode] += 1
    finish = datetime.fromisoformat(end["end"])
    wall = (finish - begin).total_seconds()
    require(finish >= previous and wall + 1 >= elapsed, "total wall clock")
    require(math.isclose(elapsed, end["subprocess_seconds"]) and elapsed >= start["seconds"] > 0,
            "duration target")
    require(tests, "missing Go runs")
    go_runs = sum(modes.values()) - modes["cli"] - modes["soak"]
    return dict(**start, **end, wall_seconds=wall, profiles=dict(modes), go_runs=go_runs,
                tests_per_go_run=len(tests), independent_handshakes=4*go_runs,
                soak_transfers=transfers, soak_payload_bytes=payload, events_sha256=digest(index))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path)
    print(json.dumps(verify(parser.parse_args().results), indent=2))
