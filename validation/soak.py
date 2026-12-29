"""Run bounded local CLI transfers with file-backed input/output."""
import concurrent.futures
import hashlib
import os
import socket
import subprocess
import tempfile

from cli import BNC, identity, invoke, listener


def digest(f):
    f.seek(0)
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
    return h.digest()


def fill(f, size):
    while size:
        n = min(65536, size)
        f.write(os.urandom(n))
        size -= n
    f.seek(0)


def run_one(client_fp, server_fp, size, psk, index):
    with socket.socket() as temp:
        temp.bind(("127.0.0.1", 0))
        port = str(temp.getsockname()[1])
    server = ["--key", "server", "--peer", client_fp, *psk]
    client = [BNC, "127.0.0.1", port, "--key", "client", "--peer", server_fp, *psk]
    with (tempfile.TemporaryFile() as a, tempfile.TemporaryFile() as b,
          tempfile.TemporaryFile() as left, tempfile.TemporaryFile() as right):
        fill(a, size)
        fill(b, size + index)
        with listener(port, server, b, right) as peer:
            run = subprocess.run(client, stdin=a, stdout=left, stderr=subprocess.PIPE,
                                 timeout=180, check=True)
            if run.stderr or peer.wait(timeout=60):
                raise RuntimeError(f"transfer {index} failed")
            if digest(a) != digest(right) or digest(b) != digest(left):
                raise ValueError(f"transfer {index} output mismatch")
            print(f"matched {size} and {size + index} bytes, PSK={bool(psk)}", flush=True)
        return 2 * size + index


def main():
    invoke("keygen", "--psk", "-o", "psk")
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        a, b = pool.map(identity, ["client", "server"])
    sizes = [0, 1, 123, 124, 125, 379, 380, 381, 65403, 65404, 65405,
             131072, 1048577, 4 << 20, 16 << 20, 64 << 20]
    total = 0
    for i, size in enumerate(sizes):
        total += run_one(a, b, size, ["--psk", "psk"] if i % 2 else [], i)
    print(f"PASS: {len(sizes)} duplex transfers, {total} bytes")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        main()
