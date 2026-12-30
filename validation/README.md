# Reproducing the checks

Run these commands at the repository root with Go 1.27.5. The full suite includes expensive key generation. The short run skips several of those checks. Python 3.10 or later is needed for the separate CLI and reference checks.

```sh
go mod verify
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -short ./...
CGO_ENABLED=0 go test -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
CGO_ENABLED=1 go test -race -timeout 15m ./...
CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false -o bnc ./cmd/bnc
python3 validation/cli.py ./bnc
```

The race detector needs a C compiler. The release build does not. The CLI test creates two fresh identities in a temporary directory. It runs real loopback processes with and without a PSK, checks listener retries, matches binary output and exercises each half-close direction. The forwarding check rejects a wrong PSK before any backend dial, holds two simultaneous connections open and exercises EOF followed by a reply in both directions. The Go tests include TCP truncation and tampering, invalid record formats, key and file checks, full protocol transcripts, rejection stages and known answers. The CLI tests also require a nonzero sender status when the other process writes to a broken pipe, in both directions. They require loopback access. Run Python without optimizations to keep assertions enabled.

## Independent comparisons

The Go tests in this directory skip optional external comparisons when the library variables are absent. Use a trusted build of liboqs 0.17.0 configured with all three KEMs. Classic McEliece requires explicitly enabling the family in this release. For example, from a liboqs source tree run

```sh
cmake -S . -B build -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
  -DOQS_MINIMAL_BUILD='KEM_frodokem_1344_shake;KEM_classic_mceliece_8192128;KEM_ml_kem_1024'
cmake --build build
```

Point these variables at the local shared libraries. The sample names are for Linux. Use the matching dylibs on macOS. The independent record check also uses the OpenSSL 3 command line with KMAC-256 support.

```sh
export BNC_LIBOQS=/absolute/path/to/build/lib/liboqs.so
export BNC_LIBGCRYPT=libgcrypt.so.20
CGO_ENABLED=0 go test -v -count=1 ./validation
```

Each KEM test exchanges randomly generated ciphertexts and compares secrets in both directions. The block cipher comparison covers 128 random Serpent-256 key/plaintext pairs. The independent record encoder checks seven consecutive records including boundaries, a 65404-byte payload, END and ACK. Python uses HMAC, OpenSSL KMAC and libgcrypt CTR modes. All inputs to external commands are public test data or disposable synthetic test values.

## Deterministic wire vector

TestProtocol/vector uses Go's test-only cryptotest.SetGlobalRandom with seeds 42 and 43 immediately before client and server identity generation, then seed 1234 before a handshake without a PSK. Each role draws its nonce in message order. Append one data record in each direction containing the ASCII bytes `first 0` and `first 1`, then both ENDs and both ACKs in client-first order. The test pins SHA-256 of every part and can export all exact bytes to a new file. Use the specified Go patch version because random consumption can change between toolchains.

```sh
mkdir -p dist
BNC_TEST_VECTOR="$PWD/dist/bnc2.vector" go test -count=1 -run '^TestProtocol$/^vector$' ./internal/handshake
```

| Part | Bytes | SHA-256 |
|---|---:|---|
| M1–M18 in transmission order | 2914168 | `2d8929be2ad6ef3a0c10c1ed7bac181a31e13b47fdf72fe4343a83f1c97b770e` |
| C data | 256 | `16b6d9243ff8b8727a3a8719cee8591f5798992c58149487125005cebc544347` |
| S data | 256 | `ef0d8a2d429e61bb866c62acec47f2cddfea9ca5bde3c24b5a78f100bd7958c1` |
| C END | 256 | `7beadc4adbe76425eae37aa979ece0e76a4a6fcfb4c8218ea2f0ddfc210d70d4` |
| S END | 256 | `e2d4bdf10711f507911df448e57252a39b1bddb15e08ea1b964451fc87fc1fa2` |
| C ACK | 256 | `929bc49188ce4b600549c8e243756673c44afefed6a74fe99dfaf0d5926f63d2` |
| S ACK | 256 | `eaa07a040ea45a9925e7117b8ddbfb93c2a942a3a97fa38d0c399c3ac0a5eab1` |
| Concatenated file | 2915704 | `a7f3cb0c6b648d2a3ac2e5625a67e311bb4ca4d6cfdace974d322e2664e962be` |

The bnc/1 vector and its pinned hashes can be reproduced from revision `ddda6c9`. Its wire format ends the vector after the first two DATA records.

## Fuzzing

Run `sh validation/fuzz.sh` to fuzz each parser for eight seconds. Set `FUZZTIME` for longer runs. The structured targets exercise authenticated fragments, decoded plaintext, fixed-width public keys, private encodings and large bundle checks that arbitrary byte mutation rarely reaches.

## Whole-handshake interoperability and reliability

The separate Python fixture requires both library variables above, OpenSSL 3 and PyCryptodome. Set `BNC_REFERENCE_PYTHON` to an interpreter with PyCryptodome installed. The fixture runs only over anonymous pipes. It creates an independent disposable identity, implements the handshake from the wire specification and confirms the application keys by exchanging records. It exercises both Go roles with no PSK and with a 65-byte test PSK. The Go and Python processes exchange only public fingerprints out of band. This fixture is for conformance testing only.

```sh
export BNC_REFERENCE_PYTHON=/absolute/path/to/venv/bin/python
go test -count=1 -v -timeout=10m ./validation
go test -count=1 -v -timeout=10m -run '^TestProtocol$' ./internal/handshake
go test -count=1 -shuffle=on -tags=purego -gcflags=all=-d=checkptr=2 -timeout=15m ./...
GOMAXPROCS=2 GOMEMLIMIT=128MiB go test -count=1 -shuffle=on -coverpkg=./... -coverprofile=coverage.out -timeout=15m ./...
CGO_ENABLED=1 go test -count=1 -race -timeout=20m ./...
python3 validation/soak.py ./bnc
```

Check the output for skipped reference tests before relying on the results. The independent peer was run with Python 3.14.4 and PyCryptodome 4.8.1. The other Python scripts use the standard library. The soak test writes disposable input and output to temporary files. Allow about 300 MiB of free space. It compares both output digests and both exit statuses in 16 loopback transfers.

The virtual-clock cases advance time only when all test goroutines are blocked. They check network deadline configuration and expiry, independent of machine speed. They cannot predict CPU time, real queueing or the behavior of an overloaded host. The interruption tests use local Go streams without external targets. See [ASSURANCE.md](ASSURANCE.md) for results and interpretation.

## Identity format and real timers

With the reference environment set as above, run the following from a directory containing the built executable. The timer test needs both IPv4 and IPv6 loopback and takes at least 215 seconds. All files are disposable.

```sh
"$BNC_REFERENCE_PYTHON" validation/identity.py ./bnc
python3 validation/idle.py ./bnc
```

The identity test checks all five private slots and the public commitment using independent libraries, verifies the printed fingerprint, builds a second identity outside Go and runs three loopback transfers with binary PSKs of 32, 65 and 4096 bytes. The timer test measures the initial greeting deadline on both address families. It then transfers data, leaves both authenticated connections idle for 185 seconds and verifies further data and clean shutdown.

The regular Go suite also checks the permission bits on private files, both orders of interactive EOF, local read errors returned alongside data, blocked output and the three deadline operations on each endpoint. The real-time test is separate so that ordinary unit tests can use virtual clocks.

## Timed validation

Run this from a Git checkout. Set all three reference environment variables first. The runner uses a new results directory and builds from the selected commit. Uncommitted changes are excluded. An archive of that commit, its executable, JSON event index and raw logs remain in the results directory. Allow space for those files and the temporary files used by the soak tests.

```sh
python3 validation/endurance.py dist/extended --revision HEAD --seconds 7200
python3 validation/verify_endurance.py dist/extended
```

To exercise the exact source snapshot used on 2026-12-29, replace `HEAD` with `2e4df7965032d4c5847bde8c88b7a14d1265a8f7`. The runner and verifier can come from a later checkout. Reproducing the same tests does not imply identical random inputs, durations, or numbers of complete cycles.

The runner counts monotonic time in sequential subprocesses, including compilation within each command. It disables Go test-result reuse, retains the compiler cache, shuffles test order and finishes the last command before exiting. A failing command makes the run unsuccessful. The verifier requires a completed run, checks each log digest, compares the profile order and flags, reconciles timestamps and checks the named Go results, reference roles, CLI completion and every reported soak transfer. The inventory checks target this suite. A change to the test suite or profile schedule may require a corresponding verifier update. Local hashes can detect mismatched files. They cannot certify the host or establish authorship.

## Every valid application record size

For a separate, longer interoperability run, set `BNC_REFERENCE_PYTHON` and `BNC_LIBGCRYPT` as above and run

```sh
CGO_ENABLED=0 go test -mod=vendor -count=1 -v -timeout=50m -tags=extended \
  -run '^TestEveryRecordSize$' ./validation
```

This opt-in test uses local pipes. Each implementation sends a stream containing one data record of each length from 1 to 65404, an authenticated END and an ACK. The two implementations verify 4277748620 total payload bytes in order, holding only the current frames in memory. The initial chain keys are public test values. The test checks the record layer independently of identity generation or the handshake.

## Compatibility and release verification

For the 2026-12-30 campaign use the timed validation command above with a new results directory, `--seconds 10800` and `--revision 7739e565f846ab037b8ccab63c1341bbc9e89f6b`. A fresh run will have its own timestamps and event digest. Use the archived run for comparison with the published summary.

The compatibility check accepts two local, trusted executables of the same wire version. It generates one disposable identity with each executable and checks that both fingerprints agree across builds. Each side then uses the identity generated by the other build. It runs 14 duplex transfers on IPv4 loopback, alternating roles with seven PSK settings. The longest PSKs exercise the file reader's buffer growth.

```sh
python3 validation/compatibility.py /path/to/another/bnc2 ./bnc
python3 validation/compatibility.py --incompatible /path/to/bnc1 ./bnc
```

The second form checks the same credential files but requires both directions to reject the wire version before delivering output.

To check a packaged executable, use a trusted Git checkout containing the tested commit and the reviewed JSON summary. Set the Go toolchain and host architecture to those named in the summary. The release check first validates the complete local run, then rebuilds from Git with empty caches, disabled module fetching, vendored sources and no cgo. It checks that the release dependency list excludes the reference tests and test random generator. It requires the new build, the recorded binary and the supplied executable to match the expected SHA-256 digest. Omitting VCS stamping lets the same build command reproduce the bytes inside and outside Git. The summary carries the source revision.

```sh
python3 validation/verify_release.py dist/implementation-20261230 \
  validation/implementation-20261230.json /path/to/archived/bnc1
```

This checks consistency with a trusted summary. If the same party can replace both the evidence and the expected summary, the check provides no independent authenticity guarantee. Use a separately authenticated release channel for distribution.

## Parallel reference comparisons

For CPU-intensive local validation, set `BNC_LIBOQS` and `BNC_LIBGCRYPT` as above. The script runs the reference KEM, Serpent and record comparisons in parallel without contacting a network peer. The fresh KEM and Serpent inputs vary each round. The deterministic record fixture repeats the same seven frames.

```sh
python3 validation/parallel.py dist/parallel --rounds 64
```

Use a new output directory for each run. On Linux, the default starts one worker per logical CPU in the allowed affinity mask, leaving one unused where possible. Each test process uses `GOMAXPROCS=1` and inherits its CPU assignment along with its reference helpers. Other Unix hosts without affinity support use the logical CPU count and let the OS place the workers. Set `--workers N` to reduce concurrency on a shared machine. Worker count does not override the host's CPU quota. Leaving a logical CPU free does not reserve a share of that quota.

The script builds once before measurement. It checks the expected count for all six named tests and subtests in each worker log. A missing, skipped or failed comparison fails the run. The summary includes per-worker log hashes, elapsed seconds and child CPU seconds. Dividing CPU seconds by elapsed seconds gives the average CPU equivalents used. This workload supplements the full Go and CLI suites. Its results are counted separately from the timed endurance campaign.

On 2026-12-30, a supplemental Linux amd64 run used 31 workers pinned to logical CPUs 0 through 30 out of 32. The group quota was 800,000 microseconds per 100,000 microseconds of wall time. The workers used 3,293.75 CPU-seconds in 414.91 seconds, averaging 7.94 CPU equivalents or 99.2% of the quota. All 1,984 rounds passed with 64 rounds per worker. The local evidence archive is `dist/bunker-netcat-parallel.tar.gz`. The production binary was unchanged.
