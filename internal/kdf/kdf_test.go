package kdf

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// NIST KMAC sample 4, KMAC256, 32-bit input.
func TestKMAC(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 64 + byte(i)
	}
	got := kmac(key, []byte{0, 1, 2, 3}, 64, "My Tagged Application")
	if hex.EncodeToString(got) != "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd" {
		t.Fatalf("%x", got)
	}
}

func TestBoundaries(t *testing.T) {
	a := Expand("master", 384, []byte("ab"), []byte("c"))
	b := Expand("master", 384, []byte("a"), []byte("bc"))
	if bytes.Equal(a, b) {
		t.Fatal("ignored lengths")
	}
	key := a[:128]
	tag := MAC(key, b)
	if !Verify(key, b, tag) {
		t.Fatal("valid MAC rejected")
	}
	for i := range tag {
		tag[i] ^= 128
		if Verify(key, b, tag) {
			t.Fatal(i)
		}
		tag[i] ^= 128
	}
	for _, n := range []int{0, 1, 255, 256, 65535, 65536} {
		l, r := encode(uint64(n), true), encode(uint64(n), false)
		if len(l) != int(l[0])+1 || !bytes.Equal(l[1:], r[:len(r)-1]) || r[len(r)-1] != l[0] {
			t.Fatal(n)
		}
	}
}
