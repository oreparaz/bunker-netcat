"""Black-box CLI and loopback tests. Pass a built bnc executable as argv[1]."""
import concurrent.futures
import contextlib
import os
import pathlib
import select
import socket
import subprocess
import sys
import tempfile
import time

BNC = str(pathlib.Path(sys.argv[1]).resolve())


def invoke(*args, code=0):
    p = subprocess.run([BNC, *args], stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=240)
    assert p.returncode == code, (args, p.returncode, p.stderr)
    if code:
        assert not p.stdout and p.stderr
    return p.stdout.strip().decode()


def identity(name):
    fp = invoke("keygen", "-o", name)
    assert os.stat(name).st_mode & 0o777 == 0o600
    assert fp == invoke("fingerprint", name)
    assert len(fp.replace("-", "")) == 103
    return fp


@contextlib.contextmanager
def listener(port, args, source, dest, *, ipv6=False):
    host, address = ("::1", "[::1]") if ipv6 else ("127.0.0.1", "127.0.0.1")
    p = subprocess.Popen([BNC, "-l", address + ":" + port, *args],
                         stdin=source, stdout=dest, stderr=subprocess.PIPE)
    try:
        # Feed a single incomplete greeting, then require a successful retry.
        for _ in range(200):
            try:
                with socket.create_connection((host, int(port)), 2) as conn:
                    conn.sendall(b"bnc")
                    conn.shutdown(socket.SHUT_WR)
                    assert not conn.recv(1)
                    break
            except ConnectionRefusedError:
                if p.poll() is not None:
                    raise RuntimeError(p.stderr.read())
                time.sleep(0.05)
        else:
            raise TimeoutError("listener did not start")
        yield p
    finally:
        if p.poll() is None:
            p.kill()
        p.wait()


def transfer(a, b, psk, client_data, server_data):
    with socket.socket() as temp:
        temp.bind(("127.0.0.1", 0))
        port = str(temp.getsockname()[1])
    client = ["127.0.0.1", port, "--key", "a", "--peer", b, *psk]
    server = ["--key", "b", "--peer", a, *psk]
    with tempfile.TemporaryFile() as source, tempfile.TemporaryFile() as dest:
        source.write(server_data)
        source.seek(0)
        with listener(port, server, source, dest) as p:
            if psk:
                invoke(*client[:-1], "wrong", code=2)
            invoke(*client[:5], a, *psk, code=2)
            result = subprocess.run([BNC, *client], input=client_data,
                                    capture_output=True, timeout=45)
            assert result.returncode == 0, result.stderr
            assert result.stdout == server_data and not result.stderr
            assert p.wait(timeout=10) == 0, p.stderr.read()
            assert not p.stderr.read()
            dest.seek(0)
            assert dest.read() == client_data


def failed_output(a, b, receiver_is_client):
    """A closed output pipe must fail the receiver and its sender."""
    with socket.socket() as temp:
        temp.bind(("127.0.0.1", 0))
        port = str(temp.getsockname()[1])
    client = [BNC, "127.0.0.1", port, "--key", "a", "--peer", b]
    server = ["--key", "b", "--peer", a]
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as broken, tempfile.TemporaryFile() as src:
        if receiver_is_client:
            src.write(b"file")
            src.seek(0)
        with listener(port, server, src, subprocess.DEVNULL if receiver_is_client else broken) as p:
            r = subprocess.run(client, input=b"" if receiver_is_client else b"file",
                               stdout=broken if receiver_is_client else subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=45)
            status = p.wait(timeout=10)
            receiver, sender = (r.returncode, status) if receiver_is_client else (status, r.returncode)
            assert receiver == 1 and sender in (4, 5), (receiver, sender, r.stderr, p.stderr.read())


def tunnel(a, b):
    """A rejected peer must not reach the backend. Two streams can overlap."""
    host = "127.0.0.1"
    with socket.socket() as backend, socket.socket() as wire, socket.socket() as local:
        for sock in (backend, wire, local):
            sock.bind((host, 0))
        backend.listen()
        backend.settimeout(60)
        target = f"{host}:{backend.getsockname()[1]}"
        port = str(wire.getsockname()[1])
        address = local.getsockname()
        wire.close()
        server = ["--key", "b", "--peer", a, "--psk", "psk", "--forward", target]
        client = [host, port, "--key", "a", "--peer", b, "--psk"]
        with listener(port, server, subprocess.DEVNULL, subprocess.DEVNULL) as remote:
            invoke(*client, "wrong", code=2)
            assert not select.select([backend], [], [], 0.2)[0], "unauthenticated backend dial"
            local.close()
            cmd = [BNC, *client, "psk", "--local", f"{host}:{address[1]}"]
            proxy = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
            try:
                for _ in range(200):
                    try:
                        first = socket.create_connection(address, 60)
                        break
                    except ConnectionRefusedError:
                        if proxy.poll() is not None:
                            raise RuntimeError(proxy.stderr.read())
                        time.sleep(0.05)
                else:
                    raise TimeoutError("local proxy did not start")
                with first, backend.accept()[0] as left:
                    left.settimeout(60)
                    # The first session stays open until the second has replied.
                    with socket.create_connection(address, 60) as second, backend.accept()[0] as right:
                        right.settimeout(60)
                        request = os.urandom(131073)
                        second.sendall(request)
                        second.shutdown(socket.SHUT_WR)
                        with right.makefile("rb") as reader:
                            assert reader.read() == request
                        right.sendall(b"reply")
                        right.shutdown(socket.SHUT_WR)
                        with second.makefile("rb") as reader:
                            assert reader.read() == b"reply"
                    left.sendall(b"server first")
                    left.shutdown(socket.SHUT_WR)
                    with first.makefile("rb") as reader:
                        assert reader.read() == b"server first"
                    first.sendall(b"client last")
                    first.shutdown(socket.SHUT_WR)
                    with left.makefile("rb") as reader:
                        assert reader.read() == b"client last"
                assert remote.poll() is None and proxy.poll() is None
                assert not select.select([proxy.stdout, proxy.stderr, remote.stderr], [], [], 0.2)[0]
            finally:
                proxy.kill()
                proxy.wait()


def main():
    invoke("--help")
    invoke("keygen", "--coins", "old", "-o", "forbidden", code=1)
    assert not os.path.exists("forbidden")
    for name in ["psk", "wrong"]:
        assert not invoke("keygen", "--psk", "-o", name)
        assert os.stat(name).st_size == 64
        assert os.stat(name).st_mode & 0o777 == 0o600
        invoke("keygen", "--psk", "-o", name, code=1)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        a, b = pool.map(identity, ["a", "b"])
    assert a != b
    transfer(a, b, [], b"", os.urandom(1024 * 1024 + 1))
    transfer(a, b, ["--psk", "psk"], os.urandom(2**21 + 37), os.urandom(2**20))
    transfer(a, b, [], b"\x00\xff" * 65404, b"")
    for role in (False, True):
        failed_output(a, b, role)
    tunnel(a, b)
    os.chmod("a", 0o644)
    invoke("fingerprint", "a", code=1)
    print("PASS: CLI, failed handshakes, PSK, binary duplex, both half-closes, concurrent TCP tunnels")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        main()
