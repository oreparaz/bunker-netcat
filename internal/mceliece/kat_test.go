package mceliece

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"

	"bunker-netcat/internal/nistdrbg"
)

// Reference digest from alvarolm/mceliece v0.1.1, kat_test.go.
func TestReferenceKAT(t *testing.T) {
	if testing.Short() {
		t.Skip("ten full key generations")
	}
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	h, oqs := sha256.New(), sha256.New()
	outer := nistdrbg.New(&seed)
	fmt.Fprint(h, "# kem/mceliece8192128\n\n")
	for i := range 10 {
		outer.Fill(seed[:])
		inner := nistdrbg.New(&seed)
		var in [32]byte
		inner.Fill(in[:])
		pk, sk := deriveKeyPair(in[:])
		var ct [CiphertextSize]byte
		var ss [SharedKeySize]byte
		if err := kemEncapsulate(&ct, &ss, pk, func(b []byte) error { inner.Fill(b); return nil }); err != nil {
			t.Fatal(err)
		}
		got, err := Decapsulate(sk, &ct)
		if err != nil || !bytes.Equal(ss[:], got) {
			t.Fatalf("decapsulation %d: %v", i, err)
		}
		// liboqs omits the upstream title and the final blank line.
		if i > 0 {
			fmt.Fprintln(oqs)
		}
		fmt.Fprintf(io.MultiWriter(h, oqs), "count = %d\nseed = %X\npk = %X\nsk = %X\nct = %X\nss = %X\n", i, seed, pk[:], sk[:], ct, ss)
		fmt.Fprintln(h)
		if i == 0 {
			if got := fmt.Sprintf("%x", oqs.Sum(nil)); got != "cbe9b802465df7a7b3a59a08d3bd3ea603b6277532c15f89418b8d0d6508ee24" {
				t.Fatal(got)
			}
		}
	}
	if got := fmt.Sprintf("%x", oqs.Sum(nil)); got != "8c6a912012c40331c1ba27509a08e725be5b25e860dcdaef75bfaa4069d8ac9f" {
		t.Fatalf("liboqs ten-case digest: %s", got)
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "beb28fc0d1555a0028afeb6ebc72b8337f424a826be3d49b47759b8bda50db90" {
		t.Fatal(got)
	}
}
