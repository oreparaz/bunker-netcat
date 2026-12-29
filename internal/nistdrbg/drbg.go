// Package nistdrbg is the AES-256-CTR DRBG that NIST's PQC KAT generator
// (rng.c, randombytes) uses. It exists only to reproduce the official Known
// Answer Tests byte for byte; it is not a general-purpose random source and
// must never be used as one.
package nistdrbg

import "crypto/aes"

// DRBG mirrors AES256_CTR_DRBG_struct: a 256-bit key and a 128-bit counter.
type DRBG struct {
	key [32]byte
	v   [16]byte
}

// New is randombytes_init(entropy_input, personalization=NULL, security_strength=256).
func New(seed *[48]byte) *DRBG {
	g := &DRBG{}
	g.update(seed)
	return g
}

func (g *DRBG) incV() {
	for j := 15; j >= 0; j-- {
		if g.v[j] == 0xff {
			g.v[j] = 0
			continue
		}
		g.v[j]++
		break
	}
}

// update is AES256_CTR_DRBG_Update(provided_data, key, v).
func (g *DRBG) update(pd *[48]byte) {
	var buf [48]byte
	b, err := aes.NewCipher(g.key[:])
	if err != nil {
		panic("nistdrbg: " + err.Error()) // a 32-byte key cannot fail
	}
	for i := 0; i < 3; i++ {
		g.incV()
		b.Encrypt(buf[i*16:(i+1)*16], g.v[:])
	}
	if pd != nil {
		for i := range buf {
			buf[i] ^= pd[i]
		}
	}
	copy(g.key[:], buf[:32])
	copy(g.v[:], buf[32:])
}

// Fill is randombytes(x, xlen).
func (g *DRBG) Fill(x []byte) {
	var block [16]byte
	b, err := aes.NewCipher(g.key[:])
	if err != nil {
		panic("nistdrbg: " + err.Error())
	}
	for len(x) > 0 {
		g.incV()
		b.Encrypt(block[:], g.v[:])
		n := copy(x, block[:])
		x = x[n:]
	}
	g.update(nil)
}
