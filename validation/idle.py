"""Check real listener timeouts and post-handshake idle behavior on loopback."""
import concurrent.futures
import os
import select
import socket
import subprocess
import tempfile
import time

from cli import BNC, identity, invoke, listener


def deliver(sender, receiver, text):
    sender.stdin.write(text)
    sender.stdin.flush()
    ready, _, _ = select.select([receiver.stdout], [], [], 30)
    if not ready or os.read(receiver.stdout.fileno(), len(text)) != text:
        raise RuntimeError("missing interactive output")


def idle(a, b, ipv6):
    host = "::1" if ipv6 else "127.0.0.1"
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET) as temp:
        temp.bind((host, 0))
        port = str(temp.getsockname()[1])
    psk = ["--psk", "psk"] if ipv6 else []
    server = ["--key", "b", "--peer", a, *psk]
    client = [BNC, host, port, "--key", "a", "--peer", b, *psk]
    with listener(port, server, subprocess.PIPE, subprocess.PIPE, ipv6=ipv6) as peer:
        # Check the listener's first absolute deadline against a real clock.
        with socket.create_connection((host, int(port)), 45) as quiet:
            start = time.monotonic()
            if quiet.recv(1) or not 29 <= time.monotonic() - start <= 45:
                raise RuntimeError("unexpected greeting timeout")
            print(f"{host} greeting expired in {time.monotonic()-start:.2f}s", flush=True)
        run = subprocess.Popen(client, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
        try:
            deliver(run, peer, b"request")
            deliver(peer, run, b"reply")
            start = time.monotonic()
            time.sleep(185)
            deliver(peer, run, b"still open")
            run.stdin.close()
            deliver(peer, run, b"last")
            peer.stdin.close()
            if run.wait(timeout=10) or peer.wait(timeout=10):
                raise RuntimeError("session failed")
            if run.stdout.read() or peer.stdout.read() or run.stderr.read():
                raise RuntimeError("unexpected output")
            if b"i/o timeout" not in peer.stderr.read():
                raise RuntimeError("missing timeout diagnostic")
            print(f"{host} resumed after {time.monotonic()-start:.2f}s, clean EOF", flush=True)
        finally:
            if run.poll() is None:
                run.kill()
            run.wait()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        invoke("keygen", "--psk", "-o", "psk")
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            a, b = pool.map(identity, ["a", "b"])
            runs = [pool.submit(idle, a, b, v6) for v6 in (False, True)]
            for future in runs:
                future.result()
    print("PASS: real IPv4 and IPv6 loopback timers and post-idle delivery")
