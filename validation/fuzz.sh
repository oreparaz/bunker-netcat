#!/bin/sh
set -eu

fuzz_bnc_parser() {
    go test -run='^$' -parallel=2 -fuzz="^Fuzz${2}$" -fuzztime="${FUZZTIME:-8s}" "./$1"
}

fuzz_bnc_parser cmd/bnc Arguments
fuzz_bnc_parser internal/record Wire
fuzz_bnc_parser internal/record Plaintext
fuzz_bnc_parser internal/keyfile Fingerprint
fuzz_bnc_parser internal/keyfile Keyfile
fuzz_bnc_parser internal/keyfile Bundle
fuzz_bnc_parser internal/kem PublicKey
fuzz_bnc_parser internal/kem PrivateSlot
fuzz_bnc_parser internal/handshake Filter
fuzz_bnc_parser internal/handshake Fragments
