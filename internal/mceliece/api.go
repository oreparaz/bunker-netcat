package mceliece

import "crypto/rand"

func Generate() (*PublicKey, *PrivateKey) {
	var seed [32]byte
	rand.Read(seed[:])
	defer clear(seed[:])
	return deriveKeyPair(seed[:])
}

func Encapsulate(pk *PublicKey) (ct, ss []byte, err error) {
	var c [CiphertextSize]byte
	var k [SharedKeySize]byte
	err = kemEncapsulate(&c, &k, pk, func(b []byte) error { _, e := rand.Read(b); return e })
	return c[:], k[:], err
}

func Decapsulate(sk *PrivateKey, ct *[CiphertextSize]byte) ([]byte, error) {
	var k [SharedKeySize]byte
	err := kemDecapsulate(&k, ct, sk)
	return k[:], err
}
