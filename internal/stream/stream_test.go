package stream

import (
	"crypto/aes"
	"encoding/hex"
	"testing"
)

// NIST SP 800-38A, F.5.5, first two blocks.
func TestAES256CTR(t *testing.T) {
	unhex := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	k := unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	iv := unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	b := unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
	s := CTR(aes.NewCipher).New(k, iv)
	s.XORKeyStream(b, b)
	if hex.EncodeToString(b) != "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5" {
		t.Fatalf("%x", b)
	}
}
