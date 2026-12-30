# bnc/2 implementation and validation, 2026-12-30

The release candidate is `b8662410c93e164f2ccc45fc1179da83467c3627`. The preceding bnc/1 baseline was `ddda6c9`. Both used Go 1.27.5 on Linux amd64. The release build uses vendored code, disabled cgo, `-trimpath` and `-buildvcs=false`. Its SHA-256 is `4618f362a59f5be2176031c489d925f811021b75d29e666b73ceab3764f29b76`.

## Decisions and scope

The existing shared handshake, fixed suite, independent directional ratchets and single-session CLI remain. The changes add one 256-byte readiness record and two 256-byte receipts per transfer. The core grew from **1,544 to 1,640 lines** including comments and blanks. The count covers main and pump, handshake, keyfile, record, kdf, kem, stream and suite. It excludes tests, validation, copied primitives and vendored code.

A stalled greeting can delay a legitimate peer by 30 seconds. A peer reaching the second stage has up to 180 seconds total. We kept admission serial to avoid shared identity lifetimes, competing winners and cancellation of parallel handshakes. The listener retries silently so an unread diagnostic pipe cannot block retries. Repeated attempts can prevent admission. There is no availability guarantee against a network that can delay or drop traffic.

## Review by component

| Area | Ownership and failure contract |
|---|---|
| Arguments and credentials | Reject duplicate, unknown and empty options. Use `./-name` for a path starting with a dash. The caller owns the loaded identity and PSK. Each attempt borrows them. Loading checks sizes, modes, commitments and paired keys before network use. Key generation links a synced, closed temporary file into place without replacing a target. |
| Handshake | One caller owns the connection throughout the shared flow. Each installation retires the preceding chains. Reject an impossible fragment exponent before reading its body. M18 confirms client acceptance of M17 under the existing total deadline. It consumes C counter zero. Only a successful handshake releases the session. |
| Suite and records | No changes to primitive algorithms or dependency versions. Wire labels use bnc/2. Identity labels remain bnc/1. Exponents bound wire allocations to 65,536 bytes. Check the tag before decryption and the canonical encoding and phase before release. Each END leaves one permitted next record, ACK. A receipt or error retires the chain. |
| Transfer | One worker owns each chain. The unbuffered return channel transfers ownership back to the coordinator. With both workers finished, the client writes the first receipt and the listener replies. This ordering precludes a simultaneous receipt write on an unbuffered transport. No lock or additional worker is needed. |
| Failure | On a worker failure, close the connection without waiting for blocked standard I/O. Only returned chains are cleared by the coordinator. A worker unable to hand back its chain clears it if it returns before process exit. This is specific to the one-shot CLI. |

With conforming peers, neither can send a receipt before all its stdout writes succeed. Neither reports success without the other's receipt. Thus a receiver write failure prevents successful delivery status. A final ACK lost after the listener's write can still leave the listener successful while the connector fails or waits. A peer can lie, and the operating system can accept output before durable storage or downstream processing. A failed transfer can leave any verified prefix, including the complete file.

## Checks

The [reproduction guide](README.md) lists the environment and scripts. All network checks used local pipes or loopback. The independent Python peer used PyCryptodome, liboqs 0.17.0, OpenSSL and libgcrypt. The Go tests included the existing known-answer tests and fuzz seeds.

* The original module verification, vet and Go tests passed. Before the delivery change, `TestWaitForOutput` reproduced exit 0 with output still blocked. The regression test checks the exact two-byte prefix and requires both sides to fail on output closure. The old code also failed new checks for missing readiness, partial-record expiry, early handshake-size rejection and an option-like fingerprint argument.
* The 60 handshake writes were each interrupted in turn. Nine short-write cases included M18. Virtual time covered the 30- and 180-second absolute deadlines, readiness timeout, two hour-long gaps between application records, a partial body with progress at 119 seconds, deadline errors and expiry at 120 seconds. A scripted listener closed 336 incomplete attempts without consuming stdin or writing stdout.
* Delivery checks covered simultaneous EOF, both half-close orders, queued input, input errors with data, partial and failed output, blocked stdin and stdout, all 256 incomplete ACK lengths, and either receipt interrupted or lost. The full `CGO_ENABLED=1 go test -race -count=1 -timeout 30m ./...` passed. A second race run repeated the concurrency-sensitive selection 100 times.
* The independent peer exercised both Go roles with no PSK and with a 65-byte PSK. All 65,404 nonempty record lengths matched in each direction, followed by END and ACK (4,277,748,620 payload bytes). The independent seven-record vector and library comparisons passed. A separate run used 31 pinned workers and eight rounds each. All 248 rounds passed in 61.82 seconds using 412.38 child CPU-seconds under an eight-CPU quota.
* The compiled CLI passed failed-handshake retries, one-way and duplex transfers, both broken-output directions and 16 file-backed transfers totaling 178,915,636 bytes. Python independently checked the identity format and three PSK lengths. Both versions read each other's identities and all 14 mixed-version attempts failed at handshake. An additional Linux check limited the PSK writer to 40 bytes with `RLIMIT_FSIZE`. It exited 1 with neither a final file nor a temporary file left.
* Real greeting deadlines measured 30.03 seconds on IPv4 and 30.02 on IPv6. Both sessions resumed after 185 seconds of inactivity, delivered more data, and completed.
* `go mod verify`, regeneration and comparison of the vendor tree, `go vet ./...` and `go test -count=1 ./...` passed. A shuffled pure-Go run with `-gcflags=all=-d=checkptr=2` passed 224 named tests, subtests and seeds with no individual skips. The two internal helper packages have no standalone tests. The 2,915,704-byte deterministic vector matched the regular build byte for byte. Linux 386 short tests and cross-builds for Linux and Darwin arm64 succeeded.
* [Archive results](bnc2-20261230.json) cover one full shuffled standard run of 224 tests at the recorded revision. The one-second minimum in the runner selects a single complete pass. The release verifier reconciled its logs, checked the dependency exclusions and rebuilt a byte-identical binary from Git with empty caches. The other runs reported here were separate.

## Limits

The earlier timed campaigns apply to bnc/1. This revision did not repeat the multi-hour campaigns, run a new fuzzing campaign, or execute the arm64 builds. The independent peer checks functional interoperability. This review supplies no independent audit, cryptographic proof, constant-time certification or production security rating.

Reliable completion assumes honest endpoints and working standard I/O. There is no idle or write deadline. After peer END, a local stdin that stays open can defer noticing a later disconnect until the next write or the receipt phase. A terminal error diagnostic can block if stderr is blocked. Private files are unencrypted and require a trusted directory with hard-link support. An abrupt stop or failed cleanup may leave a private temporary file. Memory erasure is best effort in Go. See the [protocol limitations](../SPEC.md#known-gaps).
