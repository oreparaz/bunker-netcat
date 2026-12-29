# Sources and review scope

The application uses Go 1.27.5. See `go.mod`, `go.sum` and `vendor/modules.txt` for module versions. CIRCL v1.6.5 (cfa7c70defd831ffb0792ab2af560bfef43d60ca) supplies X448. The vendored tree includes the upstream license files for CIRCL, x/crypto and x/sys. The release binary uses no cgo.

## In-tree code

| Local path | Source and revision | License and changes |
|---|---|---|
| `internal/frodo` and `internal/nistdrbg` | [eoncore/crypto](https://gitlab.com/eoncore/crypto/-/tree/8ebd34a8fd9a78cbf14193694a8b478a0baa47c3) v0.1.0, kem/frodo and internal/nistdrbg | Apache-2.0. Redirected the KAT test import and selected salted FrodoKEM-1344-SHAKE. Widened the pack test multiplier to work with 32-bit Go. The deterministic generator is a test dependency only. |
| `internal/mceliece` | [alvarolm/mceliece](https://github.com/alvarolm/mceliece/tree/6c60a7cc1e519d05319111004f9c3e597f8a9121) v0.1.1, mceliece8192128 and required internal helpers | MIT. Derived from [katzenpost/circl](https://github.com/katzenpost/circl), BSD-3-Clause. Both licenses retained. Removed unused sets, generic wrappers and PEM helpers. Adapted package paths, replaced SHAKE with Go's SHAKE256, propagated entropy failures and used a separate control-bit scratch slice. Added fixed-width wrappers and adapted the KAT harness. |
| `internal/serpent` | [aead/serpent](https://github.com/aead/serpent/tree/fba169763ea663f7496376e5cdf709e4c7504704) | MIT. Removed the canonical import comment. Added NESSIE tests. |

The implementation review focused on data sizes, serialization, entropy calls, rejection behavior, fixed-width inputs, package dependencies and consistency with independent reference results. No independent audit or constant-time certification has been performed. In particular the McEliece implementation uses data-dependent operations. See [known gaps](SPEC.md#known-gaps).

The following Go module content hashes identify the sources of the in-tree copies before local edits. They were recomputed from cached module archives and compared with cached Go checksum database entries. The production build uses the in-tree files.

| Upstream module | Go module checksum |
|---|---|
| `gitlab.com/eoncore/crypto@v0.1.0` | `h1:0DdaMgDxtARO887WFd4sXekjJN6zvY73ppRzZyi7OQQ=` |
| `github.com/alvarolm/mceliece@v0.1.1` | `h1:j1uSx5oAfq6HXh7y6Oa2qsxSmcRo5NyiF1nMHvNN8rc=` |
| `github.com/aead/serpent@v0.0.0-20160714141033-fba169763ea6` | `h1:5L8Mj9Co9sJVgW3TpYk2gxGJnDjsYuboNTcRmbtGKGs=` |

## Test material

* NIST ACVP-Server [ML-KEM encapsulation, FIPS 203](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json), case 51. The JSON excerpt omits the unused private key.
* [Project Wycheproof](https://github.com/C2SP/wycheproof/tree/main/testvectors_v1), Apache-2.0, RSA OAEP 2048 SHA-512 MGF1-SHA-512 case 2 with its published test key, and HKDF-SHA512 case 1. The test key is public test material and cannot serve as a bnc identity.
* [RustCrypto NESSIE data](https://github.com/RustCrypto/block-ciphers/tree/f38301b5ea94fc689177ff4817890ecf6f9da4e8/serpent/tests/data), MIT. Converted all 128-, 192- and 256-bit binary vector triples to hexadecimal text. The license is in `internal/serpent/testdata`.
* [Microsoft FrodoKEM KAT](https://github.com/microsoft/PQCrypto-LWEKE/blob/master/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp), SHA-256 `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd`. Recomputed from all 100 cases. McEliece tests use the ten-case upstream reference digest. Both sets are also checked against the complete [liboqs 0.17.0 digests](https://github.com/open-quantum-safe/liboqs/blob/0.17.0/tests/KATs/kem/kats.json) for these parameters. McEliece additionally checks the first liboqs case separately.
* Other samples are from RFC 7748, RFC 4231, FIPS 180-4 and 202, NIST SP 800-38A and NIST's SP 800-185 KMAC examples. The validation helpers call independent libraries installed outside the project. Those libraries are absent from the binary.
