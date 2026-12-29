// Package frodo implements FrodoKEM, the IND-CCA key encapsulation mechanism
// built on plain (unstructured) Learning With Errors, in pure Go with no
// dependencies outside the standard library.
//
// Two variants, as in the reference implementation and the ISO/IEC
// standardisation proposal:
//
//   - FrodoKEM (Frodo640, Frodo976, Frodo1344): the standard variant. Key pairs
//     may be reused for any number of ciphertexts. It draws a longer seed for
//     the secret and error matrices and adds a salt to the encapsulation hash.
//   - eFrodoKEM (EFrodo640, EFrodo976, EFrodo1344): the ephemeral variant of the
//     NIST round-3 submission, for key pairs that see few ciphertexts. Kept for
//     interoperability with existing deployments (Cloudflare CIRCL's
//     frodo640shake is eFrodoKEM-640-SHAKE).
//
// Only the -SHAKE parameter sets are implemented: the public matrix A is
// expanded from a 16-byte seed with SHAKE128. The KEM's own hashing uses
// SHAKE128 for the 640 sets and SHAKE256 for 976 and 1344, as the
// specification requires.
//
// Every operation is constant-time with respect to secret data: the noise
// sampler and the decapsulation comparison follow the reference, and no code
// path branches on a secret. Correctness is pinned to the official Known
// Answer Tests: the tests regenerate all six NIST KAT files with the NIST DRBG
// and compare their SHA-256 to the published files.
package frodo

// Params is one FrodoKEM parameter set. The exported variables below are the
// only instances; the fields are read-only.
type Params struct {
	Name          string
	N             int      // matrix dimension n
	NBar          int      // n̄ (8 for every set)
	LogQ          int      // log2 q: 15 or 16
	ExtractedBits int      // B: bits of message per matrix entry
	CDF           []uint16 // cumulative distribution table of the noise
	SecBytes      int      // CRYPTO_BYTES: len(s), len(k), len(pkh), len(ss)
	Salted        bool     // standard FrodoKEM (salt + 2·SecBytes seedSE); false = eFrodoKEM
	shake256      bool     // KEM hashing with SHAKE256 (976, 1344) instead of SHAKE128 (640)
}

const (
	seedABytes = 16 // BYTES_SEED_A
	seedZBytes = 16 // len(z) in the key-generation randomness
)

func (p *Params) muBytes() int   { return p.ExtractedBits * p.NBar * p.NBar / 8 }
func (p *Params) pkhBytes() int  { return p.SecBytes }
func (p *Params) saltBytes() int { return map[bool]int{true: 2 * p.SecBytes, false: 0}[p.Salted] }
func (p *Params) seedSEBytes() int {
	return map[bool]int{true: 2 * p.SecBytes, false: p.SecBytes}[p.Salted]
}
func (p *Params) qMask() uint16 { return uint16((1 << p.LogQ) - 1) }

// PublicKeySize is len(seedA ‖ pack(B)).
func (p *Params) PublicKeySize() int { return seedABytes + p.LogQ*p.N*p.NBar/8 }

// PrivateKeySize is len(s ‖ pk ‖ S ‖ pkh).
func (p *Params) PrivateKeySize() int {
	return p.SecBytes + p.PublicKeySize() + 2*p.N*p.NBar + p.pkhBytes()
}

// CiphertextSize is len(pack(B') ‖ pack(C) ‖ salt).
func (p *Params) CiphertextSize() int {
	return p.LogQ*p.N*p.NBar/8 + p.LogQ*p.NBar*p.NBar/8 + p.saltBytes()
}

// SharedSecretSize is the length of the established key.
func (p *Params) SharedSecretSize() int { return p.SecBytes }

// KeySeedSize is the randomness GenerateKey draws and NewKeyFromSeed consumes:
// s ‖ seedSE ‖ z.
func (p *Params) KeySeedSize() int { return p.SecBytes + p.seedSEBytes() + seedZBytes }

// EncapsulationCoinsSize is the randomness Encapsulate draws and
// EncapsulateDeterministic consumes: μ ‖ salt.
func (p *Params) EncapsulationCoinsSize() int { return p.muBytes() + p.saltBytes() }

var (
	cdf640  = []uint16{4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767}
	cdf976  = []uint16{5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767}
	cdf1344 = []uint16{9142, 23462, 30338, 32361, 32725, 32765, 32767}
)

// Standard FrodoKEM parameter sets (salted; key pairs may be reused).
var (
	Frodo640  = &Params{Name: "FrodoKEM-640-SHAKE", N: 640, NBar: 8, LogQ: 15, ExtractedBits: 2, CDF: cdf640, SecBytes: 16, Salted: true}
	Frodo976  = &Params{Name: "FrodoKEM-976-SHAKE", N: 976, NBar: 8, LogQ: 16, ExtractedBits: 3, CDF: cdf976, SecBytes: 24, Salted: true, shake256: true}
	Frodo1344 = &Params{Name: "FrodoKEM-1344-SHAKE", N: 1344, NBar: 8, LogQ: 16, ExtractedBits: 4, CDF: cdf1344, SecBytes: 32, Salted: true, shake256: true}
)

// eFrodoKEM parameter sets (NIST round 3; ephemeral use).
var (
	EFrodo640  = &Params{Name: "eFrodoKEM-640-SHAKE", N: 640, NBar: 8, LogQ: 15, ExtractedBits: 2, CDF: cdf640, SecBytes: 16}
	EFrodo976  = &Params{Name: "eFrodoKEM-976-SHAKE", N: 976, NBar: 8, LogQ: 16, ExtractedBits: 3, CDF: cdf976, SecBytes: 24, shake256: true}
	EFrodo1344 = &Params{Name: "eFrodoKEM-1344-SHAKE", N: 1344, NBar: 8, LogQ: 16, ExtractedBits: 4, CDF: cdf1344, SecBytes: 32, shake256: true}
)

// All lists every parameter set, standard first.
var All = []*Params{Frodo640, Frodo976, Frodo1344, EFrodo640, EFrodo976, EFrodo1344}
