"""Match a local bnc executable to trusted source and a completed test run."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from verify_endurance import digest, require, verify


def rebuild(summary, executable):
    revision = summary["revision"]
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "expected a full Git revision")
    require(digest(executable) == summary["binary_sha256"], "different release binary")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "src"
        src.mkdir()
        # Recreate the tree from the trusted local repository. Never build
        # from a source tree supplied in a results directory.
        tar = root / "source.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", tar, revision], check=True)
        require(digest(tar) == summary["archive_sha256"], "Git archive mismatch")
        subprocess.run(["tar", "-xf", tar, "-C", src], check=True)

        env = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN="local",
                   GOPROXY="off", CGO_ENABLED="0", GOCACHE=str(root / "build"),
                   GOMODCACHE=str(root / "modules"))
        for name in ("GOFLAGS", "GOEXPERIMENT", "GOARCH", "GOOS", "GOAMD64"):
            env.pop(name, None)

        def go(*args):
            return subprocess.check_output(["go", *args], cwd=src, env=env, text=True)

        require(go("version").strip() == summary["toolchain"], "toolchain or host mismatch")
        packages = set(go("list", "-mod=vendor", "-deps", "./cmd/bnc").splitlines())
        excluded = {"runtime/cgo", "testing", "testing/cryptotest", "crypto/mlkem/mlkemtest",
                    "bunker-netcat/internal/nistdrbg", "bunker-netcat/validation"}
        require(not packages & excluded, f"unexpected release dependencies: {packages & excluded}")
        out = root / "bnc"
        go("build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-o", out, "./cmd/bnc")
        require(digest(out) == summary["binary_sha256"], "rebuild mismatch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path, help="completed endurance directory")
    parser.add_argument("summary", type=Path, help="trusted JSON summary from the reviewed checkout")
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    expected = json.loads(args.summary.read_text())
    require(verify(args.results) == expected, "evidence differs from the expected summary")
    rebuild(expected, args.executable)
    print("PASS: run evidence, Git archive, dependency exclusions and rebuilt executable")


if __name__ == "__main__":
    main()
