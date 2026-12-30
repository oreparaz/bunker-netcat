# bunker-netcat

`bnc` transfers a byte stream between mutually authenticated peers. Use stdin and stdout for a single session or forward a TCP service across multiple sessions. It implements the experimental `bnc/2` protocol in [SPEC.md](SPEC.md). Each peer pins the other's fingerprint. There is one fixed suite and no negotiation or early application data.

**Experimental cryptography.** The protocol and several dependencies lack independent review. Tests cover correctness and interoperability. The proposed security guarantees remain unproven. Keep sensitive production data on established, reviewed transports.

## Build

Use Go 1.27.5. The repository includes the pinned dependencies and builds offline. The build omits VCS stamping so a checkout and a source archive can produce the same executable. The validation summary records the tested commit and binary digest.

```sh
CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false -o bnc ./cmd/bnc
./bnc --help
```

Run the binary directly or install it in a directory on your PATH, for example with `install -m 755 bnc "$HOME/.local/bin/bnc"` if that directory exists.

**Upgrading from bnc/1** requires updating both peers. Existing identities, fingerprints and raw PSK files work unchanged. The wire versions are incompatible and there is no fallback.

## Transfer a file

Generate a separate identity on each endpoint. Key generation can take tens of seconds. The command prints the public fingerprint and creates an **unencrypted** private file with mode 0600. Key generation never replaces existing files. Use a trusted private directory on a filesystem that supports hard links. The program writes a private temporary file there and links the completed file to its final name. A crash can leave a sensitive `.bnc-*` temporary file. Protect it like a key.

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

## Forward a TCP service

This example makes an SSH server on the remote machine available at `127.0.0.1:2222` on the client. Only the two `bnc` processes need to reach each other over the network. No shell relay or `socat` is needed.

Generate one identity on each machine as above. Name the files `server.key` and `client.key` and verify the fingerprints over an authenticated channel. On the SSH server, set `CLIENT_FP` to the client's fingerprint and run

```sh
./bnc -l 9040 --forward 127.0.0.1:22 --key server.key --peer "$CLIENT_FP"
```

On the client, set `SERVER_FP` to the server's fingerprint and replace `server.example.com` with the server address.

```sh
./bnc server.example.com 9040 --local 127.0.0.1:2222 --key client.key --peer "$SERVER_FP"
```

Keep both processes running. In another client terminal, connect with your usual SSH account. Use the real SSH host name as the host key alias so OpenSSH checks the expected key even though it connects to loopback.

```sh
ssh -o HostKeyAlias=server.example.com -p 2222 alice@127.0.0.1
```

For a different TCP service, change the server's `--forward HOST:PORT` and connect its client to the local port. The server fixes the destination. It dials only after verifying the peer, with a 30-second dial timeout. Each local connection starts an independent bnc/2 handshake, about 2.9 MB on the wire. Add `--psk shared.psk` on both ends to use a PSK.

- `--local` requires a numeric loopback IP, for example `[::1]:2222`. Any process able to reach that socket can use the tunnel with your identity. Keep application authentication enabled.
- A bare `-l 9040` binds all interfaces. Use an explicit address to restrict it. Only the span between the two `bnc` processes is protected by bnc/2. A backend on another host sees traffic from the forwarding server.
- Both modes keep listening until stopped. Each process allows 16 simultaneous connections including pending handshakes and rejects excess connections. A failed session closes its sockets and leaves the listener running. Check stderr for connection errors. Unauthenticated server handshakes fail silently.
- TCP half-closes travel in both directions. A service can read to EOF and then reply. Local EOF does not prove the final bnc/2 receipts succeeded. Neither mode reads stdin or sends payloads to stdout.

## Interactive use and completion

Without `--local` or `--forward`, run the file transfer commands without redirections for interactive use. Each stdin read is forwarded immediately. In a typical Unix terminal press Ctrl-D on an empty line to finish sending. The other side can still send. Each side must end its input before either process can finish normally.

For a transfer, **exit 0** means both streams ended cleanly, every local stdout write succeeded and the peer acknowledged writing all your data to its stdout. This assumes a conforming peer. The operating system may still have buffered data. A disk flush, a downstream program's success or publication of a temporary file is outside this guarantee. If the final receipt is lost, the listener may succeed while the connector fails or keeps waiting. Check the destination before retrying a failed transfer.

A bare port listens on all interfaces. Bracket IPv6 addresses in the listening address. The single-session listener silently retries failed handshakes, one at a time, until the first verified session. This keeps a blocked stderr out of the retry loop. Fatal diagnostics use stderr. The initial deadline is 30 seconds through the first client confirmation. The total handshake deadline is 180 seconds including client readiness. A stalled attempt delays other clients. Repeated attempts or network disruption can prevent service.

After the handshake there is no idle or write timeout. Each record must finish within 120 seconds of its header arriving. A missing header, blocked output or peer that never finishes can keep a session open indefinitely. Traffic timing and padded sizes remain visible. Keep private files and endpoints secure. See [security assumptions](SPEC.md#known-gaps).

| Exit | Meaning |
|---|---|
| 0 | Completed successfully |
| 1 | Usage, file or local I/O failure |
| 2 | Client handshake failed, including timeout |
| 3 | Invalid or unauthenticated application record |
| 4 | TCP EOF before a required END or ACK |
| 5 | Other network error |

## Validation

See [the bnc/2 validation report](validation/BNC2.md) for current results. [Reproduce the tests and vectors](validation/README.md). Earlier bnc/1 reports include [the implementation review](validation/IMPLEMENTATION.md), [the extended review](validation/EXTENDED.md) and [the initial assurance review](validation/ASSURANCE.md). [THIRD_PARTY.md](THIRD_PARTY.md) records sources, local edits and licenses.
