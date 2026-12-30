"""Check the bnc/1 file format in both directions using disposable keys only."""
import base64
import ctypes
import os
from pathlib import Path
import struct
import tempfile

from Crypto.Protocol.DH import import_x448_private_key
from Crypto.PublicKey import RSA

from cli import identity, invoke, transfer
from interop import IDENTITY, OAEP, OQS, digest, fingerprint, match
from reference import check

MAGIC = IDENTITY + bytes(3)

# Magic, five private slots, small public part, large public part.
FORMAT = struct.Struct(">8s56s64s43088s5120s14120s1752s1380368s")


def printed(small):
    text = base64.b32encode(fingerprint(small)).decode().rstrip("=").lower()
    return "-".join(text[i:i+8] for i in range(0, len(text), 8))


def early_public(lib, scalar, seed):
    x = import_x448_private_key(scalar).public_key().export_key(format="raw")
    pk = ctypes.create_string_buffer(1568)
    sk = ctypes.create_string_buffer(3168)
    check(lib.OQS_KEM_ml_kem_1024_keypair_derand(pk, sk, seed))
    return x + pk.raw


def check_go(lib, frodo, mc):
    fp = identity("a")
    magic, scalar, seed, f, slot, m, small, large = FORMAT.unpack(Path("a").read_bytes())
    match(magic, MAGIC, "magic")
    match(small[:1624], early_public(lib, scalar, seed), "early public keys")
    match(small[1624:], digest(IDENTITY + b" large" + large), "commitment")
    match(printed(small), fp, "printed fingerprint")

    n = int.from_bytes(slot[:2], "big")
    der = slot[2:2+n]
    key = RSA.import_key(der)
    match(key.export_key(format="DER", pkcs=1), der, "PKCS#1")
    match(slot[2+n:], bytes(5118-n), "RSA padding")
    if key.e != 65537 or key.size_in_bits() != 8192 or not key.has_private():
        raise ValueError("RSA parameters")
    match(key.n.to_bytes(1024, "big"), large[21520:22544], "RSA modulus")
    for kem, secret, public in [(frodo, f, large[:21520]), (mc, m, large[22544:])]:
        ct, ss = kem.seal(public)
        match(kem.open(secret, ct), ss, "native private slot")
    return fp


def write_reference(lib, frodo, mc):
    scalar, seed = os.urandom(56), os.urandom(64)
    fpk, fsk = frodo.generate()
    rpk, rsk = OAEP().generate()
    mpk, msk = mc.generate()
    der = rsk.export_key(format="DER", pkcs=1)
    slot = len(der).to_bytes(2, "big") + der
    large = fpk + rpk + mpk
    small = early_public(lib, scalar, seed) + digest(IDENTITY + b" large" + large)
    encoded = FORMAT.pack(MAGIC, scalar, seed, fsk.raw, slot, msk.raw, small, large)
    with os.fdopen(os.open("b", os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600), "wb") as out:
        out.write(encoded)
    fp = printed(small)
    match(invoke("fingerprint", "b"), fp, "independently encoded identity")
    return fp


def main():
    lib = ctypes.CDLL(os.environ["BNC_LIBOQS"])
    lib.OQS_init()
    frodo = OQS(lib, "frodokem_1344_shake", 21520, 43088, 21696)
    mc = OQS(lib, "classic_mceliece_8192128", 1357824, 14120, 208)
    a = check_go(lib, frodo, mc)
    b = write_reference(lib, frodo, mc)
    # The transfer helper expects a separate nonmatching PSK for its retry.
    invoke("keygen", "--psk", "-o", "wrong")
    for size in (32, 65, 4096):
        with os.fdopen(os.open("psk", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
            out.write(os.urandom(size - 2) + b"\x00\n")
        transfer(a.upper(), b.replace("-", " \t"), ["--psk", "psk"],
                 os.urandom(65405), os.urandom(125))
    print("PASS: two-way identity format, five slots, fingerprint, three PSK lengths")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        main()
