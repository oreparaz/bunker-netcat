package frodo

import (
	"crypto/sha3"
	"encoding/binary"
)

// Matrices are row-major []uint16. S is held transposed (n̄ × n, "sT"), the
// layout the reference keeps in the private key, so every product below reads
// S rows contiguously.

// kemXOF is the KEM's hash: SHAKE128 for the 640 sets, SHAKE256 otherwise.
func (p *Params) kemXOF() *sha3.SHAKE {
	if p.shake256 {
		return sha3.NewSHAKE256()
	}
	return sha3.NewSHAKE128()
}

// shake writes out = XOF(in) for the KEM hash.
func (p *Params) shake(out []byte, in ...[]byte) {
	h := p.kemXOF()
	for _, b := range in {
		h.Write(b)
	}
	h.Read(out)
}

// rowOfA expands row i of the public matrix A: SHAKE128(i ‖ seedA) as 2n bytes,
// little-endian uint16. Rows are generated on demand so the n×n matrix (3.6 MB
// for n = 1344) never exists in memory.
func (p *Params) rowOfA(row []uint16, buf []byte, seedA []byte, i int) {
	var sep [2 + seedABytes]byte
	binary.LittleEndian.PutUint16(sep[:2], uint16(i))
	copy(sep[2:], seedA)
	h := sha3.NewSHAKE128()
	h.Write(sep[:])
	h.Read(buf[:2*p.N])
	for j := 0; j < p.N; j++ {
		row[j] = binary.LittleEndian.Uint16(buf[2*j:])
	}
}

// mulAddASPlusE computes out = A·S + E (n × n̄), S given transposed.
// No reduction mod q here: packing masks the extra bits, as in the reference.
func (p *Params) mulAddASPlusE(out, sT, e []uint16, seedA []byte) {
	row := make([]uint16, p.N)
	buf := make([]byte, 2*p.N)
	copy(out, e)
	for i := 0; i < p.N; i++ {
		p.rowOfA(row, buf, seedA, i)
		for k := 0; k < p.NBar; k++ {
			s := sT[k*p.N : (k+1)*p.N]
			var sum uint16
			for j := 0; j < p.N; j++ {
				sum += row[j] * s[j]
			}
			out[i*p.NBar+k] += sum
		}
	}
}

// mulAddSAPlusE computes out = S'·A + E' (n̄ × n), S' given as n̄ rows of n.
// Row j of A contributes A[j][i]·S'[k][j] to out[k][i]; streaming rows keeps
// the access pattern sequential without materialising A.
func (p *Params) mulAddSAPlusE(out, sT, e []uint16, seedA []byte) {
	row := make([]uint16, p.N)
	buf := make([]byte, 2*p.N)
	copy(out, e)
	for j := 0; j < p.N; j++ {
		p.rowOfA(row, buf, seedA, j)
		for k := 0; k < p.NBar; k++ {
			sj := sT[k*p.N+j]
			o := out[k*p.N : (k+1)*p.N]
			for i := 0; i < p.N; i++ {
				o[i] += row[i] * sj
			}
		}
	}
}

// mulBS computes out = B'·S (n̄ × n̄) mod q, B' as n̄ rows of n, S transposed.
func (p *Params) mulBS(out, bp, sT []uint16) {
	mask := p.qMask()
	for i := 0; i < p.NBar; i++ {
		b := bp[i*p.N : (i+1)*p.N]
		for j := 0; j < p.NBar; j++ {
			s := sT[j*p.N : (j+1)*p.N]
			var sum uint16
			for k := 0; k < p.N; k++ {
				sum += b[k] * s[k]
			}
			out[i*p.NBar+j] = sum & mask
		}
	}
}

// mulAddSBPlusE computes out = S'·B + E” (n̄ × n̄) mod q, B as n × n̄.
func (p *Params) mulAddSBPlusE(out, sT, b, e []uint16) {
	mask := p.qMask()
	for k := 0; k < p.NBar; k++ {
		s := sT[k*p.N : (k+1)*p.N]
		for i := 0; i < p.NBar; i++ {
			sum := e[k*p.NBar+i]
			for j := 0; j < p.N; j++ {
				sum += s[j] * b[j*p.NBar+i]
			}
			out[k*p.NBar+i] = sum & mask
		}
	}
}

func (p *Params) add(out, a, b []uint16) {
	mask := p.qMask()
	for i := range out {
		out[i] = (a[i] + b[i]) & mask
	}
}

func (p *Params) sub(out, a, b []uint16) {
	mask := p.qMask()
	for i := range out {
		out[i] = (a[i] - b[i]) & mask
	}
}

// sample maps uniform 16-bit words in place to the noise distribution by
// inverse-transform sampling over the CDF table. Constant time: every table
// entry is visited, the comparison is arithmetic (CDF entries and the 15-bit
// sample both fit in 15 bits, so the subtraction's sign bit is the result),
// and the sign is applied by masking.
func (p *Params) sample(s []uint16) {
	cdf := p.CDF
	for i := range s {
		var v uint16
		prnd := s[i] >> 1
		sign := s[i] & 1
		for j := 0; j < len(cdf)-1; j++ {
			v += (cdf[j] - prnd) >> 15
		}
		s[i] = ((-sign) ^ v) + sign
	}
}

// pack writes the low lsb bits of every element of in into out, most
// significant bit first, as frodo_pack does. out must be exactly
// len(in)·lsb/8 bytes and is fully overwritten.
func pack(out []byte, in []uint16, lsb int) {
	for i := range out {
		out[i] = 0
	}
	var acc uint32 // pending bits, left-aligned to the low `nbits`
	nbits := 0
	o := 0
	for _, w := range in {
		acc = (acc << lsb) | uint32(w&(1<<lsb-1))
		nbits += lsb
		for nbits >= 8 {
			out[o] = byte(acc >> (nbits - 8))
			o++
			nbits -= 8
		}
	}
	// lsb·len(in) is a multiple of 8 for every parameter set; a remainder would
	// mean the caller sized things wrong.
	if nbits != 0 {
		panic("frodo: pack: bit count is not byte aligned")
	}
}

// unpack is the inverse of pack.
func unpack(out []uint16, in []byte, lsb int) {
	var acc uint32
	nbits := 0
	o := 0
	mask := uint32(1<<lsb - 1)
	for _, b := range in {
		acc = (acc << 8) | uint32(b)
		nbits += 8
		for nbits >= lsb && o < len(out) {
			out[o] = uint16((acc >> (nbits - lsb)) & mask)
			o++
			nbits -= lsb
		}
	}
	if o != len(out) {
		panic("frodo: unpack: input too short")
	}
}

// encode spreads the message μ over the n̄×n̄ matrix: every B bits become one
// entry, placed in the high bits of a log q-bit value (frodo_key_encode).
func (p *Params) encode(out []uint16, mu []byte) {
	B := p.ExtractedBits
	mask := uint64(1<<B - 1)
	pos := 0
	nwords := p.NBar * p.NBar / 8
	for i := 0; i < nwords; i++ {
		var t uint64
		for j := 0; j < B; j++ {
			t |= uint64(mu[i*B+j]) << (8 * j)
		}
		for j := 0; j < 8; j++ {
			out[pos] = uint16((t & mask) << (p.LogQ - B))
			t >>= B
			pos++
		}
	}
}

// decode rounds every matrix entry back to its B message bits
// (frodo_key_decode).
func (p *Params) decode(mu []byte, in []uint16) {
	B := p.ExtractedBits
	maskex := uint16(1<<B - 1)
	maskq := p.qMask()
	idx := 0
	nwords := p.NBar * p.NBar / 8
	for i := 0; i < nwords; i++ {
		var t uint64
		for j := 0; j < 8; j++ {
			v := ((in[idx] & maskq) + (1 << (p.LogQ - B - 1))) >> (p.LogQ - B)
			t |= uint64(v&maskex) << (B * j)
			idx++
		}
		for j := 0; j < B; j++ {
			mu[i*B+j] = byte(t >> (8 * j))
		}
	}
}

// ctVerify returns 0 when a == b and 0xff otherwise, in constant time.
func ctVerify(a, b []uint16) byte {
	var r uint16
	for i := range a {
		r |= a[i] ^ b[i]
	}
	// Fold r to one bit without a branch: any set bit → all ones.
	r = uint16((-int16(r>>1) | -int16(r&1)) >> 15)
	return byte(r)
}

// ctSelect writes a when selector == 0 and b when selector == 0xff.
func ctSelect(dst, a, b []byte, selector byte) {
	for i := range dst {
		dst[i] = (^selector & a[i]) | (selector & b[i])
	}
}

// u16sFromLE reads n little-endian uint16 from b.
func u16sFromLE(dst []uint16, b []byte) {
	for i := range dst {
		dst[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
}

// u16sToLE writes little-endian uint16.
func u16sToLE(dst []byte, src []uint16) {
	for i, v := range src {
		binary.LittleEndian.PutUint16(dst[2*i:], v)
	}
}
