package mceliece

import (
	"bytes"
	"crypto/sha256"
	"fmt"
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
	h := sha256.New()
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
		if i == 0 {
			// Independent liboqs 0.17.0 single-case digest (no title or final blank line).
			first := sha256.New()
			fmt.Fprintf(first, "count = 0\nseed = %X\npk = %X\nsk = %X\nct = %X\nss = %X\n", seed, pk[:], sk[:], ct, ss)
			if got := fmt.Sprintf("%x", first.Sum(nil)); got != "cbe9b802465df7a7b3a59a08d3bd3ea603b6277532c15f89418b8d0d6508ee24" {
				t.Fatal(got)
			}
		}
		fmt.Fprintf(h, "count = %d\nseed = %X\npk = %X\nsk = %X\nct = %X\nss = %X\n\n", i, seed, pk[:], sk[:], ct, ss)
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "beb28fc0d1555a0028afeb6ebc72b8337f424a826be3d49b47759b8bda50db90" {
		t.Fatal(got)
	}
}
