# bunker-netcat

`bnc` connects stdin and stdout to one mutually authenticated TCP peer. It implements the experimental `bnc/1` protocol in [SPEC.md](SPEC.md). Each peer pins the other's fingerprint. There is one fixed suite and no negotiation or early application data.

**Experimental cryptography.** The protocol and several dependencies lack independent review. Tests cover correctness and interoperability. The proposed security guarantees remain unproven. Keep sensitive production data on established, reviewed transports.

## Build

Use Go 1.27.5. The repository includes the pinned dependencies and builds offline. The build omits VCS stamping so a checkout and a source archive can produce the same executable. The validation summary records the tested commit and binary digest.

```sh
CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false -o bnc ./cmd/bnc
./bnc --help
```

## Transfer a file

Generate a separate identity on each endpoint. Key generation can take tens of seconds. The command prints the public fingerprint and creates an **unencrypted** private file with mode 0600. Existing output files are never replaced.

```sh
./bnc keygen -o local.key
./bnc fingerprint local.key
```

Exchange the printed fingerprints over an authenticated channel. Verify the entire fingerprint. Never share the identity file. Set `PEER_FP` on each endpoint to the other endpoint's fingerprint.

On the receiving host, use a private directory and a fresh temporary file. The receiving process can write a verified prefix before an interruption. Publish the file only on success. Choose an unused destination name. Replace the loopback address in both examples to use separate hosts.

```sh
(
  umask 077
  part=$(mktemp ./received.XXXXXXXX) || exit 1
  ./bnc -l 127.0.0.1:9040 --key local.key --peer "$PEER_FP" </dev/null >"$part" &&
    mv "$part" received.bin
)
```

On the sending host, run

```sh
./bnc 127.0.0.1 9040 --key local.key --peer "$PEER_FP" <input.bin
```

For a shared extra secret, run `./bnc keygen --psk -o shared.psk` once, transfer the file confidentially, and add `--psk shared.psk` to **both** invocations. Use at least 32 random bytes. Passphrases are unsupported. All production randomness comes from Go's secure random sources.

A bare listening port binds all interfaces. Bracket IPv6 addresses in the listening address. The listener retries failed handshakes serially and stops accepting after the first success. Each stdin read is forwarded immediately. Stdin EOF ends only the sending direction. Both peers must end their streams for a clean exit. Diagnostics go to stderr. A nonzero exit can leave a partial temporary file. A successful sender exit does not confirm durable storage at the receiver. The handshake has deadlines, and an established session can remain idle indefinitely.

| Exit | Meaning |
|---|---|
| 0 | Completed successfully |
| 1 | Usage, file or local I/O failure |
| 2 | Client handshake failed, including timeout |
| 3 | Invalid or unauthenticated application record |
| 4 | TCP EOF before an authenticated end record |
| 5 | Other network error |

## Validation

See [the implementation review](validation/IMPLEMENTATION.md), [the extended review](validation/EXTENDED.md) and [the initial assurance review](validation/ASSURANCE.md) for findings and limitations, and [validation/README.md](validation/README.md) for the test commands, reference libraries and deterministic vector. [THIRD_PARTY.md](THIRD_PARTY.md) records sources, local edits and licenses.
