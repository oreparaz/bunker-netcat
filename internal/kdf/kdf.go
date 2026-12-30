// Package kdf implements the bnc/2 hash, MAC and derivation formats.
package kdf

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"math/bits"

	"bunker-netcat/internal/suite"
)

const TagSize = 128

// encode implements left_encode and right_encode for SP 800-185.
func encode(x uint64, left bool) []byte {
	n := (bits.Len64(x|1) + 7) / 8
	b := binary.BigEndian.AppendUint64(nil, x)[8-n:]
	if left {
		return append([]byte{byte(n)}, b...)
	}
	return append(b, byte(n))
}

func kmac(key, msg []byte, n int, custom string) []byte {
	const rate = 136
	h := sha3.NewCSHAKE256([]byte("KMAC"), []byte(custom))
	// bytepad(encode_string(K), 136)
	size := 0
	for _, p := range [][]byte{encode(rate, true), encode(8*uint64(len(key)), true), key} {
		h.Write(p)
		size += len(p)
	}
	h.Write(make([]byte, (rate-size%rate)%rate))
	h.Write(msg)
	h.Write(encode(8*uint64(n), false))
	out := make([]byte, n)
	h.Read(out)
	return out
}

func derive(ikm, info []byte, n int) []byte {
	a, err := hkdf.Key(sha512.New, ikm, []byte(suite.Version), string(info), n)
	if err != nil {
		panic(err)
	} // all output lengths are fixed by the suite
	b := kmac(ikm, info, n, suite.Version)
	subtle.XORBytes(a, a, b)
	clear(b)
	return a
}

// Expand length-prefixes every handshake input separately.
func Expand(label string, n int, fields ...[]byte) []byte {
	size := 8 * len(fields)
	for _, p := range fields {
		size += len(p)
	}
	in := make([]byte, 0, size)
	for _, p := range fields {
		in = binary.BigEndian.AppendUint64(in, uint64(len(p)))
		in = append(in, p...)
	}
	defer clear(in)
	return derive(in, []byte(suite.Version+" "+label), n)
}

func Record(ck []byte, direction byte, counter uint64) []byte {
	info := append([]byte(suite.Version+" record"), direction)
	return derive(ck, binary.BigEndian.AppendUint64(info, counter), suite.StreamKeySize()+TagSize+len(ck))
}

func MAC(key, msg []byte) []byte {
	if len(key) != TagSize {
		panic("internal: invalid MAC key length")
	}
	a := hmac.New(sha512.New, key[:64])
	a.Write(msg)
	return append(a.Sum(nil), kmac(key[64:], msg, 64, suite.Version)...)
}

func Verify(key, msg, tag []byte) bool {
	return subtle.ConstantTimeCompare(MAC(key, msg), tag) == 1
}

type Digest struct{ a, b hash.Hash }

func New(prefix string) *Digest {
	d := &Digest{sha512.New(), sha3.New512()}
	d.Add([]byte(prefix))
	return d
}

func (d *Digest) Add(parts ...[]byte) {
	for _, p := range parts {
		d.a.Write(p)
		d.b.Write(p)
	}
}

func (d *Digest) Sum() []byte { return d.b.Sum(d.a.Sum(nil)) }
