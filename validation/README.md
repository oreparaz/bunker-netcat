# Reproducing the checks

Run these commands at the repository root with Go 1.27.5. The full suite includes expensive key generation. The short run skips several of those checks. Python 3.10 or later is needed for the separate CLI and reference checks.

```sh
go mod verify
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -short ./...
CGO_ENABLED=0 go test -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
CGO_ENABLED=1 go test -race -timeout 15m ./...
CGO_ENABLED=0 go build -mod=vendor -trimpath -o bnc ./cmd/bnc
python3 validation/cli.py ./bnc
```

The race detector needs a C compiler. The release build does not. The CLI test creates two fresh identities in a temporary directory. It runs real loopback processes with and without a PSK, checks listener retries, matches binary output and exercises each half-close direction. The Go tests include TCP truncation and tampering, invalid record formats, key and file checks, full protocol transcripts, rejection stages and known answers. The CLI tests require loopback access. Run Python without optimizations to keep assertions enabled.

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

Each KEM test exchanges randomly generated ciphertexts and compares secrets in both directions. The block cipher comparison covers 128 random Serpent-256 key/plaintext pairs. The independent record encoder checks six consecutive records including boundaries, a 65404-byte payload and EOF. Python uses HMAC, OpenSSL KMAC and libgcrypt CTR modes. All inputs to external commands are public test data or disposable synthetic test values.

## Deterministic wire vector

TestProtocol/vector uses Go's test-only cryptotest.SetGlobalRandom with seeds 42 and 43 immediately before client and server identity generation, then seed 1234 before a handshake without a PSK. Each role draws its nonce in message order. Append one data record in each direction containing the ASCII bytes `first 0` and `first 1`. The test pins SHA-256 of every part and can export all exact bytes to a new file. Use the specified Go patch version because random consumption can change between toolchains.

```sh
mkdir -p dist
BNC_TEST_VECTOR="$PWD/dist/bnc1.vector" go test -count=1 -run '^TestProtocol$/^vector$' ./internal/handshake
```

| Part | Bytes | SHA-256 |
|---|---:|---|
| M1–M17 in transmission order | 2913912 | `0ee6fa1c106d0994afd1392c56239d86dc72f5dc79cbb13e680f2233b7bc6151` |
| C data | 256 | `25d834d2963fe1442421be8f86cfe67a30fa2e2bdf792659043837da0cf7b671` |
| S data | 256 | `3516686950072f32018c16978c0646e6f0f841e171d9e7ef3dc7c4b34936539e` |
| Concatenated file | 2914424 | `a7cd24e2c5d07a74282d2c5d09e1df8757825a490bd5fd9141ec93560fc7f717` |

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
