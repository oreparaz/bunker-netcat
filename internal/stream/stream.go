// Package stream supplies the independent CTR keystreams.
package stream

import "crypto/cipher"

type Cipher interface {
	KeySize() int
	New(key, iv []byte) cipher.Stream
}

type CTR func([]byte) (cipher.Block, error)

func (CTR) KeySize() int { return 32 }
func (newBlock CTR) New(key, iv []byte) cipher.Stream {
	if len(key) != 32 {
		panic("internal: wrong CTR key size")
	}
	block, err := newBlock(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(block, iv)
}
