# bnc/1 implementation assurance, 2026-12-30

**Decision — keep bnc/1 experimental.** The reviewed executable passed the implementation checks described here. The work gives evidence for file compatibility, transfer behavior and cleanup of the buffers under application control. It does not certify the cryptographic composition, constant-time execution or reliable erasure. For production secrets, use an independently reviewed transport.

## What changed

The baseline was `b016760`. The tested revision was `7739e565f846ab037b8ccab63c1341bbc9e89f6b`. The changes leave the cryptographic algorithms, wire and identity formats, CLI syntax and timeout policy intact.

| Control | Implementation | Evidence and limits |
|---|---|---|
| Private-file reads | [keyfile.go](../internal/keyfile/keyfile.go) reads ordinary credentials into a single application buffer. For unusually large PSKs, the reader grows as bytes arrive and clears replaced buffers. It requires the byte count to agree with the opened file's reported size and clears partial data on error. | Tested short reads, data with EOF, size changes, local I/O errors and sizes across two allocation boundaries. A length check cannot detect a same-size rewrite. Use trusted private directories and stable regular files. Large PSKs still consume memory proportional to their length. |
| Local identity lifetime | [main.go](../cmd/bnc/main.go) clears private bytes after saving a newly generated identity or loading an identity for fingerprint display, before writing to a potentially blocked stdout. Session setup still retains credentials until successful authentication or termination. | The identity test checks that clearing the private region leaves both public sections and the fingerprint intact. The listener needs the key to retry incomplete handshakes. |
| Confirmation and record keys | [handshake.go](../internal/handshake/handshake.go) clears each directional confirmation key immediately after computing its tag. [record.go](../internal/record/record.go) clears derived keys before writing to the transport and retires the sending chain before writing its final frame. | One test pauses a local confirmation write and checks that only the key already consumed has been cleared. Another observes retirement inside the end writer on both success and I/O error. |
| Plaintext handling | [pump.go](../cmd/bnc/pump.go) clears the consumed input before requesting more data. The handshake and application loops clear unexpected payloads. The record reader clears its decrypted body on decoding failure. | Tested a full input buffer followed by shorter data, then EOF. The receiving side still obtains the exact original bytes. While I/O is in progress a caller can still need its current buffer. Other runtime, OS and library copies can exist. |

The cleanup tests check Go-visible state. They do not observe registers, stack copies, allocator internals, library key schedules, swap or crash dumps. An endpoint under local compromise is outside the assurance boundary.

## Three-hour validation

**188 commands passed with zero failures.** The campaign began at 09:53:37 UTC and finished at 12:54:02 UTC on 2026-12-30. A monotonic clock counted 10,824.52 seconds in sequential subprocesses, including compilation within each command. Review, setup, supplemental tests and packaging were excluded.

| Workload | Verified result |
|---|---|
| 94 complete Go runs | 19 standard, 19 pure Go with pointer checking, 19 race detector, 19 single-core with a soft memory limit, 18 with frequent garbage collection and a soft memory limit |
| Test inventory | All 201 tests, subtests and fuzz seeds passed every time. The logs contain 18,894 named results and 1,222 distinct package shuffle seeds. Two internal helpers have no standalone tests. |
| Independent peer | 376 handshakes within those Go runs, covering both roles with and without a PSK |
| 47 CLI runs | Loopback transfers, listener retries, credentials and half-close behavior |
| 47 file-backed soak runs | 752 duplex transfers with matching output digests and clean exits. Combined payload was 8,409,034,892 bytes. |

The [verified summary](implementation-20261230.json) identifies the source archive, Linux amd64 executable and event index by SHA-256. Each log hash, command profile, duration, test inventory, reference role and reported soak transfer was reconciled. Repetition checks variation in scheduling and fresh inputs. It cannot establish that every possible execution is safe.

The Linux amd64 executable matched a new build of the recorded Git revision with fresh caches, vendored dependencies and module fetching disabled. The release dependency check excluded cgo, the reference harness and the test-only random generator. The binary SHA-256 is `8637150765bb1bfadd1af8118cce8e60e3c5afb4d1a9d094bf7edb62b79e0133`. The local archive `dist/bunker-netcat-implementation.tar.gz` contains the campaign and selected supplemental evidence. Extract it under `dist` in a separate checkout for the [release verification commands](README.md#compatibility-and-release-verification). This assumes a trusted checkout and compiler.

## Other checks

These results are separate from the timed campaign.

* The original 197 named Go checks passed before edits. The revised suite retained that inventory and added four checks. The four additions passed ten shuffled race-detector repetitions. An additional local overlay checked that a stalled file reader returns a local error.
* A synthetic benchmark measured opening, reading and clearing a 1,444,576-byte private file without key parsing. Five batches of 100 reads on Linux amd64 with `GOMAXPROCS=1` reported 3,203,216 allocated bytes and 30 allocations per operation on the baseline, versus 1,450,360 bytes and five allocations on the revision. These figures include file handling. They measure allocations only.
* The independently implemented peer accepted the revised wire format. Go and Python each sent every legal nonempty application payload size in order, followed by authenticated EOF. Linux amd64 and pure-Go Linux 386 each matched 4,277,748,620 payload bytes across the two directions. The deterministic handshake and first records matched the prior 2,914,424-byte vector byte for byte, including a run with optional CPU features disabled.
* The old and new executables read each other's newly generated identity files, agreed on fingerprints and completed 14 loopback transfers. Each build ran in both roles with no PSK and with 32, 64, 4,096, 1,444,576, 1,444,577 and 2,889,169-byte PSKs. A separate reference check exercised the five file slots with PyCryptodome and liboqs.
* On both IPv4 and IPv6 loopback, idle greetings expired in 30.02 seconds. Each listener then served a legitimate session. Both pairs delivered further data after 185 seconds of silence and exited cleanly. Once authenticated, a connection can remain idle indefinitely. Serial admission and eventual delivery still depend on the operating environment.
* Linux 386 and amd64 with `GODEBUG=cpu.all=off` each passed 201 named checks. Linux ARM64 and big-endian s390x under QEMU 10.2.1 each passed the 194 command and internal checks. The seven external-reference entries were excluded on emulated targets. macOS ARM64 was cross-compiled only. The Go coverage run measured 94.7% statement coverage. Statement coverage records which code ran. It cannot establish a probability of security.
* The Go 1.27.5 Linux amd64 toolchain archive matched the published SHA-256 digest. Go module verification and comparison of the regenerated vendor directory passed. The original source with VCS stamping disabled reproduced the prior campaign executable. The validation-only libraries were liboqs 0.17.0, libgcrypt 1.12.0, PyCryptodome 4.8.1 and OpenSSL 3.5.10.

The [previous review](EXTENDED.md) describes the assumptions concerning the network, credentials, authorized peers and later compromise. This was a defensive implementation and conformance review. It did not include a cryptanalytic assessment, penetration testing or independent third-party certification.
