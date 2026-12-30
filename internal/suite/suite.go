// Package suite fixes the algorithm order and sizes for a single version.
package suite

import (
	"crypto/aes"

	"bunker-netcat/internal/kem"
	"bunker-netcat/internal/serpent"
	"bunker-netcat/internal/stream"
)

const (
	Version      = "bnc/2"
	Magic        = Version + "\x00\x00\x00"
	Client  byte = 0
	Server  byte = 1
)

type Group []kem.KEM

func (g Group) Sizes() (total kem.Sizes) {
	for _, a := range g {
		s := a.Sizes()
		total.Public += s.Public
		total.Private += s.Private
		total.Ciphertext += s.Ciphertext
		total.Secret += s.Secret
	}
	return
}

var (
	Static    = Group{kem.X448, kem.ML, kem.Frodo, kem.RSA(Version), kem.McEliece}
	Cheap     = Static[:2:2]
	Large     = Static[2:]
	Ephemeral = Static[2:3:3] // additional ephemeral component in stage C
	Streams   = []stream.Cipher{stream.CTR(aes.NewCipher), stream.CTR(serpent.NewCipher)}
)

// StreamKeySize is the prefix of each record derivation consumed by ciphers.
func StreamKeySize() int {
	n := 0
	for _, c := range Streams {
		n += c.KeySize()
	}
	return n
}
