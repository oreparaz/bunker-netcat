package frodo

import (
	"crypto/rand"
	"errors"
)

// Errors returned for malformed inputs. A decapsulation of a well-formed but
// wrong ciphertext never errors: it yields an unrelated key (implicit rejection).
var (
	ErrBadPublicKeySize  = errors.New("frodo: wrong public key length")
	ErrBadPrivateKeySize = errors.New("frodo: wrong private key length")
	ErrBadCiphertextSize = errors.New("frodo: wrong ciphertext length")
	ErrBadSeedSize       = errors.New("frodo: wrong seed length")
	ErrBadCoinsSize      = errors.New("frodo: wrong coins length")
)

// EncapsulationKey is a FrodoKEM public key.
type EncapsulationKey struct {
	p     *Params
	seedA [seedABytes]byte
	b     []uint16 // B, n × n̄
	bytes []byte   // packed form, kept because hashing needs it verbatim
}

// DecapsulationKey is a FrodoKEM private key.
type DecapsulationKey struct {
	p   *Params
	s   []byte // implicit-rejection secret, SecBytes
	ek  *EncapsulationKey
	sT  []uint16 // S transposed, n̄ × n
	pkh []byte   // hash of the packed public key
}

// Params returns the parameter set of the key.
func (ek *EncapsulationKey) Params() *Params { return ek.p }

// Params returns the parameter set of the key.
func (dk *DecapsulationKey) Params() *Params { return dk.p }

// Bytes returns the packed public key: seedA ‖ pack(B).
func (ek *EncapsulationKey) Bytes() []byte { return append([]byte(nil), ek.bytes...) }

// Bytes returns the packed private key: s ‖ pk ‖ S ‖ pkh, with S as
// little-endian uint16 in the transposed layout.
func (dk *DecapsulationKey) Bytes() []byte {
	p := dk.p
	out := make([]byte, p.PrivateKeySize())
	o := 0
	o += copy(out[o:], dk.s)
	o += copy(out[o:], dk.ek.bytes)
	u16sToLE(out[o:o+2*len(dk.sT)], dk.sT)
	o += 2 * len(dk.sT)
	copy(out[o:], dk.pkh)
	return out
}

// EncapsulationKey returns the public half.
func (dk *DecapsulationKey) EncapsulationKey() *EncapsulationKey { return dk.ek }

// GenerateKey draws KeySeedSize bytes from crypto/rand and derives a key pair.
func (p *Params) GenerateKey() (*EncapsulationKey, *DecapsulationKey, error) {
	seed := make([]byte, p.KeySeedSize())
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	ek, dk, err := p.NewKeyFromSeed(seed)
	return ek, dk, err
}

// NewKeyFromSeed derives a key pair deterministically from seed = s ‖ seedSE ‖ z
// (KeySeedSize bytes). This is the reference key generation with its
// randombytes call replaced by seed.
func (p *Params) NewKeyFromSeed(seed []byte) (*EncapsulationKey, *DecapsulationKey, error) {
	if len(seed) != p.KeySeedSize() {
		return nil, nil, ErrBadSeedSize
	}
	sec, nSE := p.SecBytes, p.seedSEBytes()
	s := seed[:sec]
	seedSE := seed[sec : sec+nSE]
	z := seed[sec+nSE:]

	ek := &EncapsulationKey{p: p, b: make([]uint16, p.N*p.NBar)}
	p.shake(ek.seedA[:], z)

	// S ‖ E ← SHAKE(0x5F ‖ seedSE), as 2·n·n̄ little-endian uint16, then sampled.
	nse := 2 * p.N * p.NBar
	seBytes := make([]byte, 2*nse)
	p.shake(seBytes, []byte{0x5F}, seedSE)
	se := make([]uint16, nse)
	u16sFromLE(se, seBytes)
	sT := se[:p.N*p.NBar]
	e := se[p.N*p.NBar:]
	p.sample(sT)
	p.sample(e)

	p.mulAddASPlusE(ek.b, sT, e, ek.seedA[:])
	ek.bytes = make([]byte, p.PublicKeySize())
	copy(ek.bytes, ek.seedA[:])
	pack(ek.bytes[seedABytes:], ek.b, p.LogQ)

	dk := &DecapsulationKey{p: p, s: append([]byte(nil), s...), ek: ek, sT: sT, pkh: make([]byte, p.pkhBytes())}
	p.shake(dk.pkh, ek.bytes)
	// Reduce B to q bits for later products; packing already dropped the rest.
	mask := p.qMask()
	for i := range ek.b {
		ek.b[i] &= mask
	}
	return ek, dk, nil
}

// NewEncapsulationKey parses a packed public key.
func (p *Params) NewEncapsulationKey(b []byte) (*EncapsulationKey, error) {
	if len(b) != p.PublicKeySize() {
		return nil, ErrBadPublicKeySize
	}
	ek := &EncapsulationKey{p: p, b: make([]uint16, p.N*p.NBar), bytes: append([]byte(nil), b...)}
	copy(ek.seedA[:], b[:seedABytes])
	unpack(ek.b, b[seedABytes:], p.LogQ)
	return ek, nil
}

// NewDecapsulationKey parses a packed private key.
func (p *Params) NewDecapsulationKey(b []byte) (*DecapsulationKey, error) {
	if len(b) != p.PrivateKeySize() {
		return nil, ErrBadPrivateKeySize
	}
	sec := p.SecBytes
	ek, err := p.NewEncapsulationKey(b[sec : sec+p.PublicKeySize()])
	if err != nil {
		return nil, err
	}
	o := sec + p.PublicKeySize()
	dk := &DecapsulationKey{p: p, s: append([]byte(nil), b[:sec]...), ek: ek, sT: make([]uint16, p.N*p.NBar)}
	u16sFromLE(dk.sT, b[o:o+2*p.N*p.NBar])
	o += 2 * p.N * p.NBar
	dk.pkh = append([]byte(nil), b[o:o+p.pkhBytes()]...)
	return dk, nil
}

// Encapsulate draws EncapsulationCoinsSize bytes from crypto/rand and returns
// the ciphertext and the shared secret.
func (ek *EncapsulationKey) Encapsulate() (ct, ss []byte, err error) {
	coins := make([]byte, ek.p.EncapsulationCoinsSize())
	if _, err := rand.Read(coins); err != nil {
		return nil, nil, err
	}
	return ek.EncapsulateDeterministic(coins)
}

// EncapsulateDeterministic is Encapsulate with coins = μ ‖ salt supplied by the
// caller. For tests and KATs; a caller that reuses coins reuses a ciphertext.
func (ek *EncapsulationKey) EncapsulateDeterministic(coins []byte) (ct, ss []byte, err error) {
	p := ek.p
	if len(coins) != p.EncapsulationCoinsSize() {
		return nil, nil, ErrBadCoinsSize
	}
	mu := coins[:p.muBytes()]
	salt := coins[p.muBytes():]
	sec, nSE := p.SecBytes, p.seedSEBytes()

	// pkh ← SHAKE(pk); seedSE ‖ k ← SHAKE(pkh ‖ μ ‖ salt)
	pkh := make([]byte, p.pkhBytes())
	p.shake(pkh, ek.bytes)
	g2 := make([]byte, nSE+sec)
	p.shake(g2, pkh, mu, salt)
	seedSE, k := g2[:nSE], g2[nSE:]

	// S' ‖ E' ‖ E'' ← SHAKE(0x96 ‖ seedSE), sampled.
	total := (2*p.N + p.NBar) * p.NBar
	rnd := make([]byte, 2*total)
	p.shake(rnd, []byte{0x96}, seedSE)
	all := make([]uint16, total)
	u16sFromLE(all, rnd)
	sp := all[:p.N*p.NBar]
	ep := all[p.N*p.NBar : 2*p.N*p.NBar]
	epp := all[2*p.N*p.NBar:]
	p.sample(sp)
	p.sample(ep)
	p.sample(epp)

	// B' = S'A + E' ; V = S'B + E'' ; C = V + encode(μ)
	bp := make([]uint16, p.NBar*p.N)
	p.mulAddSAPlusE(bp, sp, ep, ek.seedA[:])
	v := make([]uint16, p.NBar*p.NBar)
	p.mulAddSBPlusE(v, sp, ek.b, epp)
	c := make([]uint16, p.NBar*p.NBar)
	p.encode(c, mu)
	p.add(c, v, c)

	c1Len := p.LogQ * p.N * p.NBar / 8
	c2Len := p.LogQ * p.NBar * p.NBar / 8
	ct = make([]byte, p.CiphertextSize())
	pack(ct[:c1Len], bp, p.LogQ)
	pack(ct[c1Len:c1Len+c2Len], c, p.LogQ)
	copy(ct[c1Len+c2Len:], salt)

	ss = make([]byte, sec)
	p.shake(ss, ct, k)
	return ct, ss, nil
}

// Decapsulate recovers the shared secret. A ciphertext that does not decrypt
// to a consistent re-encryption yields SHAKE(ct ‖ s) instead: the caller
// cannot tell the two apart, and neither can a timing observer.
func (dk *DecapsulationKey) Decapsulate(ct []byte) ([]byte, error) {
	p := dk.p
	if len(ct) != p.CiphertextSize() {
		return nil, ErrBadCiphertextSize
	}
	sec, nSE := p.SecBytes, p.seedSEBytes()
	c1Len := p.LogQ * p.N * p.NBar / 8
	c2Len := p.LogQ * p.NBar * p.NBar / 8
	salt := ct[c1Len+c2Len:]

	bp := make([]uint16, p.NBar*p.N)
	c := make([]uint16, p.NBar*p.NBar)
	unpack(bp, ct[:c1Len], p.LogQ)
	unpack(c, ct[c1Len:c1Len+c2Len], p.LogQ)

	// W = C − B'S ; μ' = decode(W)
	w := make([]uint16, p.NBar*p.NBar)
	p.mulBS(w, bp, dk.sT)
	p.sub(w, c, w)
	mu := make([]byte, p.muBytes())
	p.decode(mu, w)

	// seedSE' ‖ k' ← SHAKE(pkh ‖ μ' ‖ salt)
	g2 := make([]byte, nSE+sec)
	p.shake(g2, dk.pkh, mu, salt)
	seedSE, kprime := g2[:nSE], g2[nSE:]

	total := (2*p.N + p.NBar) * p.NBar
	rnd := make([]byte, 2*total)
	p.shake(rnd, []byte{0x96}, seedSE)
	all := make([]uint16, total)
	u16sFromLE(all, rnd)
	sp := all[:p.N*p.NBar]
	ep := all[p.N*p.NBar : 2*p.N*p.NBar]
	epp := all[2*p.N*p.NBar:]
	p.sample(sp)
	p.sample(ep)
	p.sample(epp)

	// Re-encrypt: B'' = S'A + E' (reduced), C' = S'B + E'' + encode(μ')
	bbp := make([]uint16, p.NBar*p.N)
	p.mulAddSAPlusE(bbp, sp, ep, dk.ek.seedA[:])
	mask := p.qMask()
	for i := range bbp {
		bbp[i] &= mask
	}
	p.mulAddSBPlusE(w, sp, dk.ek.b, epp)
	cc := make([]uint16, p.NBar*p.NBar)
	p.encode(cc, mu)
	p.add(cc, w, cc)

	// k ← k' if (B', C) == (B'', C') else s, selected without a branch.
	selector := ctVerify(bp, bbp) | ctVerify(c, cc)
	kfinal := make([]byte, sec)
	ctSelect(kfinal, kprime, dk.s, selector)

	ss := make([]byte, sec)
	p.shake(ss, ct, kfinal)
	return ss, nil
}
