# bnc/1

Experimental, mutually authenticated, single-session TCP byte stream. Each side has its own static private key set and an authenticated out-of-band fingerprint of the other set. No signatures, algorithm negotiation, fallback, resumption, compression, early data or peer cache.

## Encodings

All lengths below are bytes. Protocol integers are unsigned big-endian. Primitive encodings follow their respective specifications. Concatenation is denoted by `||`. Text in quotes is ASCII without a terminator. Spaces in labels are significant. `V = "bnc/1"`. Magic is V followed by three zero bytes. `lp(x) = uint64(len(x)) || x`. Directions C (connector to listener) and S (listener to connector) have byte values 0 and 1.

| Component in suite order | Public | Private file slot | Ciphertext | Secret |
|---|---:|---:|---:|---:|
| X448 | 56 | 56 | 56 | 56 |
| ML-KEM-1024 | 1568 | 64 | 1568 | 32 |
| FrodoKEM-1344-SHAKE | 21520 | 43088 | 21696 | 32 |
| RSA-8192 OAEP | 1024 | 5120 | 1024 | 64 |
| Classic McEliece 8192128 | 1357824 | 14120 | 208 | 32 |

* X448 uses RFC 7748. The ciphertext is a fresh public key, the secret is the DH output. Reject invalid public keys and all-zero results. Store the original private scalar bytes.
* ML-KEM uses FIPS 203 and the 64-byte d || z seed. Frodo uses the salted standard variant for static and ephemeral keys. McEliece uses the round-four non-f variant. Store the full native private encodings of these last two schemes.
* RSA public keys are 1024-byte moduli with implicit exponent 65537. Encrypt 64 fresh random bytes with SHA-512, MGF1-SHA-512 and label V. Store uint16 DER length, two-prime PKCS#1 DER and zero fill to 5120. A failed OAEP decode or unexpected plaintext length uses HMAC-SHA-512 over `V || " rsa rejection" || ciphertext` keyed by the entire private slot, so the handshake emits no OAEP error. Fixed-width invalid ML-KEM, Frodo and McEliece ciphertexts also yield implicit rejection secrets.

## Hashes, identities and files

`D(x) = SHA-512(x) || SHA3-512(x)`. Public bundles have two fixed parts.

```text
large = Frodo pk || RSA modulus || McEliece pk
small = X448 pk || ML-KEM pk || D("bnc/1 large" || large)
h = D("bnc/1 fingerprint" || small)
fingerprint = h[0:32] || h[64:96]
```

Small is 1752 bytes and large is 1380368. A fingerprint prints as unpadded lowercase RFC 4648 base32, groups of eight separated by dashes, last group seven. Ignore case, whitespace and dashes. Require exactly 103 symbols with canonical final bits.

The 1444576-byte key file is magic, five private slots in suite order, small, large. Check size, version, commitment and key pair consistency before network use. The optional PSK is the entire contents of a separate raw file of at least 32 random bytes, or the empty string when absent. The generator writes 64 bytes. Both file types must be private regular files with no group or other permissions. Keys, nonces and encapsulation randomness use Go's secure randomness. Deterministic sources exist only in tests.

## Derivation and transcript

```text
K(ikm, info, L) = HKDF-SHA-512(salt=V, ikm, info, L)
                  XOR KMAC256(ikm, info, L, customization=V)
E(label, L, x1, ..., xn) = K(lp(x1) || ... || lp(xn), V || " " || label, L)
MAC(k, m) = HMAC-SHA-512(k[0:64], m) || KMAC256(k[64:128], m, 64, customization=V)
```

KMAC follows SP 800-185 with output lengths converted from bytes to bits. Verify the complete 128-byte tag in constant time. `T0 = V`. For each message i, append sender byte, message number as one byte (1 through 17), and lp(plaintext body) to the previous transcript. `THi = D(Ti)`. Include complete bodies exactly once, including MACs. Exclude record headers, padding, tags and fragmentation boundaries.

## Fixed handshake

Each row is one complete body in transmission order. Public keys and ciphertexts within each group use suite order. The cheap group contains X448 and ML-KEM. The large group contains Frodo, RSA and McEliece. Each ciphertext uses an independent encapsulation. In derivations below, each group of secrets expands to **separate arguments** in suite order. The suffix “to S” means ciphertext sent by the client to the server's static public keys. P means the optional PSK. A and B are independent 32-byte random nonces.

`pre = E("preauth", 128, P, client fingerprint, server fingerprint)`. Send M1 through M4 directly with fixed lengths.

| Message | Sender | Body |
|---|---|---|
| M1 | C | magic, A, MAC(pre, "c1" \|\| magic \|\| A) |
| M2 | S | B, MAC(pre, "s1" \|\| magic \|\| A \|\| B) |
| M3 | C | MAC(pre, "c2" \|\| magic \|\| A \|\| B), cheap ephemeral public keys |
| M4 | S | Ciphertexts for M3 |

Check magic and each preauth MAC before processing keys. From M5 onward use handshake records. Split `E("pa1",192, cheap ephemeral secrets, P, TH4)` into C and S chain keys of 64 each and a 64-byte secret A1. Install those chains for M5 through M9.

| Message | Sender | Body |
|---|---|---|
| M5 | C | Client small |
| M6 | S | Server small, ciphertexts to client's cheap static keys |
| M7 | C | Ciphertexts to server's cheap static keys |
| M8 | C | MAC(C confirm, "bnc/1 preauth confirm c" \|\| TH7) |
| M9 | S | MAC(S confirm, "bnc/1 preauth confirm s" \|\| TH7) |

Verify the peer fingerprint immediately on receipt of its small part. After M7 split `E("pa2",448,A1,cheap secrets to S,cheap secrets to C,P,TH7)` into C and S chain keys of 64 each, A2 of 64, C and S confirmation keys of 128 each. Verify M8 before sending M9. Each side must verify the other's confirmation before stage C. Use the new chains from M10 through M17.

| Message | Sender | Body |
|---|---|---|
| M10 | C | Fresh ephemeral Frodo public key |
| M11 | S | Ciphertext for M10 |
| M12 | C | Client large |
| M13 | S | Server large |
| M14 | C | Ciphertexts to server's large static group |
| M15 | S | Ciphertexts to client's large static group |
| M16 | C | MAC(C confirm, "bnc/1 confirm c" \|\| TH15) |
| M17 | S | MAC(S confirm, "bnc/1 confirm s" \|\| TH15) |

Check the complete large commitment against the authenticated small part in constant time before parsing any large public key. After M15 split `E("master",384,A2,Frodo ephemeral secret,large secrets to S,large secrets to C,P,TH15)` into C and S application chain keys of 64 each and C and S confirmation keys of 128 each. Verify M16 before sending M17. Use application chains only after completing M17 and verifying peer confirmation. A full handshake takes 2913912 wire bytes. From the start of the handshake allow 30 seconds through M8 and 180 seconds total. Clear deadlines on success.

## Records and shutdown

Each new epoch starts two independent chains with counter n = 0. Each record consumes a chain key CK. Stop before using counter 2^64 − 1. Set d to the sender byte followed by uint64(n).

```text
keys = K(CK, "bnc/1 record" || d, 256)
split keys as AES[32], Serpent[32], MAC key[128], next CK[64]
iv = uint64(n) || uint64(0)
plaintext = type byte || uint16(payload length) || payload || zero padding
ciphertext = plaintext XOR AES-256-CTR(AES, iv) XOR Serpent-256-CTR(Serpent, iv)
wire = e || ciphertext || MAC(MAC key, V || d || e || ciphertext)
```

Both CTRs increment big-endian block counters. Use standard 32-round Serpent. The clear exponent e is the smallest byte in 8..16 for which 2^e fits the payload plus 132 bytes. Pad so the entire wire record is exactly 2^e bytes. Authenticate before decryption. Reject malformed sizes, type, lengths, noncanonical padding or tags. Advance to the next CK and counter for each record. Discard used keys as soon as practical.

Type 0 is 1..65404 application bytes. Type 1 is an empty authenticated end. Type 2 is a handshake fragment. Each handshake message starts a fresh record and uses full 65404-byte fragments followed by the remaining bytes, with no empty fragment. Each large part uses 21 full fragments and a final 6884 bytes. Application and handshake types are disjoint across epochs.

Close on errors without alerts. Never release unauthenticated plaintext. Deliver each verified data payload immediately. On local EOF send one end and keep receiving. The peer's end completes only that receive direction. TCP EOF before end is truncation. Exit successfully after both ends. A fatal I/O error terminates the process even if the other direction is blocked. The first observed fatal error determines the exit status.

## Known gaps

* The goal is to preserve confidentiality with a surviving key-exchange component or PSK, and authentication with a surviving static component and fingerprint binding, or the PSK. These are design targets. There is no independent security proof for the composition, post-quantum properties or deniability. Forward secrecy relies on ephemeral X448, ML-KEM or Frodo plus adequate secret disposal.
* Public fingerprints alone give stage A no authentication guarantee. The gate before large transfers depends on the two cheap static components and any PSK. Passive observers see magic, lengths, timing and traffic patterns. Given fingerprints can be checked against the greeting without a PSK. Small bundles precede proof of static key possession. Large bundles are exchanged only after preauthorization.
* There is no cover traffic, memory locking, reliable zeroization in Go, or protection from a compromised endpoint. Private files are unencrypted. Use encrypted storage. Constant-time behavior is unverified, including RSA generation and rejection paths. Local side channels are out of scope.
* The copied Frodo, McEliece and Serpent implementations lack an independent audit here. The original design cited an unverified report about German BSI advice on Classic McEliece. No assurance claim relies on that report. McEliece remains experimental and dominates transfer size.
* One pending handshake can delay other connections. Timeouts bound network waits. There is no fairness guarantee, connection multiplexing, retransmission at the application layer, durable delivery acknowledgement or whole-file rollback.
