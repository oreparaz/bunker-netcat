"""Independent bnc/2 record vector using OpenSSL, libgcrypt and Python."""
import ctypes as c
import hmac
import os
import subprocess
import sys

from reference import check

V = b"bnc/2"


def kmac(key, data, n):
    return subprocess.run(["openssl", "mac", "-binary",
                           "-macopt", "hexkey:" + key.hex(),
                           "-macopt", "custom:bnc/2",
                           "-macopt", "size:" + str(n), "KMAC-256"],
                          input=data, capture_output=True, check=True).stdout


def mac(key, data):
    return hmac.digest(key, data, "sha512")


def expand(key, info):
    prk = mac(V, key)
    t = b""
    blocks = []
    for i in range(1, 5):
        t = mac(prk, t + info + bytes([i]))
        blocks.append(t)
    return bytes(x ^ y for x, y in zip(b"".join(blocks), kmac(key, info, 256), strict=True))


def ctr(algorithm, key, iv, data):
    lib = c.CDLL(os.environ["BNC_LIBGCRYPT"])
    lib.gcry_check_version.restype = c.c_char_p
    if not lib.gcry_check_version(None):
        raise RuntimeError("libgcrypt initialization failed")
    handle = c.c_void_p()
    algo = lib.gcry_cipher_map_name(algorithm)
    check(lib.gcry_cipher_open(c.byref(handle), algo, 6, 0))
    try:
        check(lib.gcry_cipher_setkey(handle, key, c.c_size_t(32)))
        check(lib.gcry_cipher_setctr(handle, iv, c.c_size_t(16)))
        result = c.create_string_buffer(len(data))
        n = c.c_size_t(len(data))
        check(lib.gcry_cipher_encrypt(handle, result, n, data, n))
        return result.raw
    finally:
        lib.gcry_cipher_close(handle)


def vector():
    key = bytes(range(64))
    for i, size in enumerate([1, 124, 125, 4096, 65404, 0, 0]):
        counter = i.to_bytes(8, "big")
        d = b"\x01" + counter
        keys = expand(key, V + b" record" + d)
        key = keys[192:]
        iv = counter + bytes(8)
        e = max(8, (size + 131).bit_length())
        kind = 0 if size else (1 if i == 5 else 3)
        plain = bytes([kind]) + size.to_bytes(2, "big") + bytes([i]) * size
        plain = plain.ljust((1 << e) - 129, b"\0")
        ct = ctr(b"AES256", keys[:32], iv, plain)
        ct = ctr(b"SERPENT256", keys[32:64], iv, ct)
        header = bytes([e]) + ct
        msg = V + d + header
        yield header + mac(keys[64:128], msg) + kmac(keys[128:192], msg, 64)


if __name__ == "__main__":
    sys.stdout.buffer.write(b"".join(vector()))
