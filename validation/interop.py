"""Conformance fixture for TestIndependentPeer. Disposable keys, pipes only.

The fixture runs exactly four scripted transfers. No BNC executable, Go
primitives, stored identity or external connection is used on this side.
"""
import ctypes
import hashlib
import hmac
import os
import subprocess

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import KMAC256, SHA512
from Crypto.Protocol.DH import import_x448_public_key, key_agreement
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC, RSA

from records import ctr
from reference import check, read, write

IDENTITY = b"bnc/1"
V = b"bnc/2"
MAGIC = V + bytes(3)
C, S = 0, 1
MAX_PAYLOAD = 65404


def match(actual, expected, field):
    if not hmac.compare_digest(actual, expected):
        raise ValueError(f"{field} mismatch")


def u64(n):
    return n.to_bytes(8, "big")


def lp(b):
    return u64(len(b)) + b


def digest(data):
    return hashlib.sha512(data).digest() + hashlib.sha3_512(data).digest()


def fingerprint(small):
    d = digest(IDENTITY + b" fingerprint" + small)
    return d[:32] + d[64:96]


def kmac(key, msg, n):
    return KMAC256.new(key=key, data=msg, mac_len=n, custom=V).digest()


def derive(key, label, n):
    info = V + b" " + label
    a = HKDF(key, n, V, SHA512, context=info)
    b = kmac(key, info, n)
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def expand(label, n, *fields):
    return derive(b"".join(map(lp, fields)), label, n)


def tag(key, msg):
    return hmac.digest(key[:64], msg, "sha512") + kmac(key[64:], msg, 64)


class OQS:
    def __init__(self, lib, name, pk, sk, ct):
        self.pk, self.sk, self.ct = pk, sk, ct
        base = "OQS_KEM_" + name + "_"
        self.gen = getattr(lib, base + "keypair")
        self.enc = getattr(lib, base + "encaps")
        self.dec = getattr(lib, base + "decaps")

    def generate(self):
        pk = ctypes.create_string_buffer(self.pk)
        sk = ctypes.create_string_buffer(self.sk)
        check(self.gen(pk, sk))
        return pk.raw, sk

    def seal(self, pk):
        ct = ctypes.create_string_buffer(self.ct)
        ss = ctypes.create_string_buffer(32)
        check(self.enc(ct, ss, pk))
        return ct.raw, ss.raw

    def open(self, sk, ct):
        ss = ctypes.create_string_buffer(32)
        check(self.dec(ss, ct, sk))
        return ss.raw


class X448:
    pk = ct = 56

    def generate(self):
        k = ECC.generate(curve="Curve448")
        return k.public_key().export_key(format="raw"), k

    def seal(self, pk):
        ct, sk = self.generate()
        return ct, self.open(sk, pk)

    def open(self, sk, ct):
        return key_agreement(static_priv=sk, static_pub=import_x448_public_key(ct),
                             kdf=lambda shared: shared)


class OAEP:
    pk = ct = 1024

    def generate(self):
        der = subprocess.check_output(["openssl", "genpkey", "-quiet", "-algorithm",
                                       "RSA", "-pkeyopt", "rsa_keygen_bits:8192",
                                       "-outform", "DER"])
        sk = RSA.import_key(der)
        return sk.n.to_bytes(1024, "big"), sk

    def seal(self, pk):
        public = RSA.construct((int.from_bytes(pk, "big"), 65537))
        ss = os.urandom(64)
        return PKCS1_OAEP.new(public, SHA512, label=V).encrypt(ss), ss

    def open(self, sk, ct):
        return PKCS1_OAEP.new(sk, SHA512, label=V).decrypt(ct)


def generate(group):
    pairs = [kem.generate() for kem in group]
    return b"".join(pk for pk, _ in pairs), [sk for _, sk in pairs]


def seal(group, public):
    body, secrets = b"", []
    for kem in group:
        if len(public) < kem.pk:
            raise ValueError("public encoding too short")
        ct, ss = kem.seal(public[:kem.pk])
        public = public[kem.pk:]
        body += ct
        secrets.append(ss)
    match(public, b"", "public remainder")
    return body, secrets


def unseal(group, keys, body):
    secrets = []
    for kem, key in zip(group, keys, strict=True):
        if len(body) < kem.ct:
            raise ValueError("ciphertext encoding too short")
        secrets.append(kem.open(key, body[:kem.ct]))
        body = body[kem.ct:]
    match(body, b"", "ciphertext remainder")
    return secrets


class Chain:
    def __init__(self, key, direction):
        self.key, self.direction, self.n = key, direction, 0

    def transfer(self, sending, kind, size, data):
        d = bytes([self.direction]) + u64(self.n)
        keys = derive(self.key, b"record" + d, 256)
        self.key = keys[192:]
        self.n += 1
        e = max(8, (size + 131).bit_length())
        header = bytes([e])
        length = (1 << e) - 129
        meta = bytes([kind]) + size.to_bytes(2, "big")

        def crypt(src):
            aes = AES.new(keys[:32], AES.MODE_CTR, nonce=d[1:], initial_value=0)
            return ctr(b"SERPENT256", keys[32:64], d[1:] + bytes(8), aes.encrypt(src))

        def auth(ct):
            return tag(keys[64:192], V + d + header + ct)

        if sending:
            if len(data) != size:
                raise ValueError("wrong fixture length")
            ct = crypt((meta + data).ljust(length, b"\0"))
            write(header, ct, auth(ct))
            return data
        match(read(1), header, "record exponent")
        ct = read(length)
        match(read(128), auth(ct), "record MAC")
        body = crypt(ct)
        match(body[:3], meta, "record header")
        match(body[3 + size:], bytes(length - 3 - size), "padding")
        return body[3:3 + size]


class Fixture:
    def __init__(self):
        lib = ctypes.CDLL(os.environ["BNC_LIBOQS"])
        lib.OQS_init()
        self.early = [X448(), OQS(lib, "ml_kem_1024", 1568, 3168, 1568)]
        self.late = [OQS(lib, "frodokem_1344_shake", 21520, 43088, 21696),
                     OAEP(), OQS(lib, "classic_mceliece_8192128", 1357824, 14120, 208)]
        self.large, self.late_sk = generate(self.late)
        pk, self.early_sk = generate(self.early)
        self.small = pk + digest(IDENTITY + b" large" + self.large)
        self.peer = read(64)
        write(fingerprint(self.small))

    def install(self, material):
        self.chains = [Chain(material[:64], C), Chain(material[64:128], S)]

    def message(self, sender, length, local=b""):
        self.number += 1
        sending = self.role == sender
        if self.number <= 4:
            if sending:
                if len(local) != length:
                    raise ValueError("wrong greeting length")
                write(local)
                body = local
            else:
                body = read(length)
        else:
            chain = self.chains[sender]
            body = b"".join(chain.transfer(sending, 2, min(MAX_PAYLOAD, length - i),
                                           local[i:i + MAX_PAYLOAD])
                            for i in range(0, length, MAX_PAYLOAD))
        self.transcript.extend(bytes([sender, self.number]) + lp(body))
        return body

    def confirm(self, label, keys):
        th = digest(self.transcript)
        for sender, suffix in enumerate([b" c", b" s"]):
            key = keys[128 * sender:128 * (sender + 1)]
            expected = tag(key, V + label + suffix + th)
            match(self.message(sender, 128, expected), expected, "confirmation")

    def handshake(self, role, psk):
        self.role, self.number, self.transcript = role, 0, bytearray(V)
        fp = [fingerprint(self.small), self.peer]
        pre = expand(b"preauth", 128, psk, fp[role], fp[1 - role])
        m = MAGIC + os.urandom(32)
        m1 = self.message(C, 168, m + tag(pre, b"c1" + m))
        match(m1[:8], MAGIC, "magic")
        match(m1[40:], tag(pre, b"c1" + m1[:40]), "c1")
        nonce = os.urandom(32)
        m2 = self.message(S, 160, nonce + tag(pre, b"s1" + m1[:40] + nonce))
        challenge = m1[:40] + m2[:32]
        match(m2[32:], tag(pre, b"s1" + challenge), "s1")
        prefix = tag(pre, b"c2" + challenge)
        if role == C:
            pk, sk = generate(self.early)
            self.message(C, 1752, prefix + pk)
            early = unseal(self.early, sk, self.message(S, 1624))
        else:
            m3 = self.message(C, 1752)
            match(m3[:128], prefix, "c2")
            ct, early = seal(self.early, m3[128:])
            self.message(S, 1624, ct)
        pa1 = expand(b"pa1", 192, *early, psk, digest(self.transcript))
        self.install(pa1)

        m5 = self.message(C, 1752, self.small)
        if role == S:
            small = m5
            match(fingerprint(small), self.peer, "client fingerprint")
            ct, to_c = seal(self.early, small[:-128])
            self.message(S, 3376, self.small + ct)
            to_s = unseal(self.early, self.early_sk, self.message(C, 1624))
        else:
            m6 = self.message(S, 3376)
            small = m6[:1752]
            match(fingerprint(small), self.peer, "server fingerprint")
            to_c = unseal(self.early, self.early_sk, m6[1752:])
            ct, to_s = seal(self.early, small[:-128])
            self.message(C, 1624, ct)
        pa2 = expand(b"pa2", 448, pa1[128:], *to_s, *to_c, psk, digest(self.transcript))
        self.confirm(b" preauth confirm", pa2[192:])
        self.install(pa2)

        frodo = self.late[0]
        if role == C:
            pk, sk = frodo.generate()
            self.message(C, 21520, pk)
            ephemeral = frodo.open(sk, self.message(S, 21696))
        else:
            ct, ephemeral = frodo.seal(self.message(C, 21520))
            self.message(S, 21696, ct)
        for sender in (C, S):
            part = self.message(sender, 1380368, self.large)
            if role != sender:
                match(digest(IDENTITY + b" large" + part), small[-128:], "large commitment")
                large = part
        static = []
        for sender in (C, S):
            if role == sender:
                ct, secrets = seal(self.late, large)
                self.message(sender, 22928, ct)
            else:
                secrets = unseal(self.late, self.late_sk, self.message(sender, 22928))
            static.extend(secrets)
        master = expand(b"master", 384, pa2[128:192], ephemeral, *static, psk,
                        digest(self.transcript))
        self.confirm(b" confirm", master[128:])
        self.install(master)
        match(self.message(C, 5, b"ready"), b"ready", "client readiness")
        if self.number != 18:
            raise ValueError("message count")

    def exchange(self):
        for sender in (C, S):
            for i, length in enumerate([1, 124, 125, 65404, 0]):
                expected = bytes([sender * 16 + i]) * length
                got = self.chains[sender].transfer(self.role == sender, int(length == 0),
                                                   length, expected)
                match(got, expected, "application payload")
        for sender in (C, S):
            self.chains[sender].transfer(self.role == sender, 3, 0, b"")


if __name__ == "__main__":
    fixture = Fixture()
    for secret in (b"", bytes(range(65))):
        for side in (S, C):
            fixture.handshake(side, secret)
            fixture.exchange()
