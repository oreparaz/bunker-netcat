"""Independent test implementations. Only called by the opt-in Go tests."""
import ctypes as c
import os
import sys


def check(rc):
    if rc:
        raise RuntimeError(f"reference library returned {rc}")


def read(n):
    data = sys.stdin.buffer.read(n)
    if len(data) != n:
        raise EOFError()
    return data


def write(*values):
    for x in values:
        sys.stdout.buffer.write(x)
    sys.stdout.buffer.flush()


def oqs(name, public, secret, ciphertext):
    lib = c.CDLL(os.environ["BNC_LIBOQS"])
    lib.OQS_init()
    prefix = "OQS_KEM_" + name + "_"
    pk = c.create_string_buffer(public)
    sk = c.create_string_buffer(secret)
    ct = c.create_string_buffer(ciphertext)
    ss = c.create_string_buffer(32)
    check(getattr(lib, prefix + "keypair")(pk, sk))
    write(pk)
    check(getattr(lib, prefix + "decaps")(ss, read(ciphertext), sk))
    write(ss)
    check(getattr(lib, prefix + "encaps")(ct, ss, read(public)))
    write(ct, ss)


def serpent():
    lib = c.CDLL(os.environ["BNC_LIBGCRYPT"])
    lib.gcry_check_version.restype = c.c_char_p
    if not lib.gcry_check_version(None):
        raise RuntimeError("libgcrypt initialization failed")
    algo = lib.gcry_cipher_map_name(b"SERPENT256")
    for _ in range(128):
        handle = c.c_void_p()
        check(lib.gcry_cipher_open(c.byref(handle), algo, 1, 0))
        try:
            check(lib.gcry_cipher_setkey(handle, read(32), c.c_size_t(32)))
            buf = c.create_string_buffer(16)
            check(lib.gcry_cipher_encrypt(handle, buf, c.c_size_t(16), read(16), c.c_size_t(16)))
            write(buf)
        finally:
            lib.gcry_cipher_close(handle)


if __name__ == "__main__":
    if sys.argv[1] == "serpent":
        serpent()
    else:
        oqs(sys.argv[1], *map(int, sys.argv[2:]))
