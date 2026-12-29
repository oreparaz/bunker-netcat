package kem

import (
	"bytes"
	"encoding/hex"
	"testing"
	"testing/cryptotest"
)

func TestComponents(t *testing.T) {
	for _, a := range []KEM{X448, ML, Frodo, RSA("bnc/1"), McEliece} {
		t.Run(a.Name(), func(t *testing.T) {
			if testing.Short() && a.Sizes().Public == 1024 {
				t.Skip("8192-bit keygen")
			}
			cryptotest.SetGlobalRandom(t, 42)
			pk, sk, err := a.Generate()
			if err != nil {
				t.Fatal(err)
			}
			ct, ss, err := a.Encapsulate(pk)
			if err != nil {
				t.Fatal(err)
			}
			if (Sizes{len(pk), len(sk), len(ct), len(ss)}) != a.Sizes() {
				t.Fatal("incorrect sizes")
			}
			got, err := a.Decapsulate(sk, ct)
			if err != nil || !bytes.Equal(got, ss) {
				t.Fatalf("round trip: %v", err)
			}
			if _, _, e := a.Encapsulate(pk[1:]); e == nil {
				t.Fatal("short key")
			}
			if _, e := a.Decapsulate(sk[1:], ct); e == nil {
				t.Fatal("short private key")
			}
			if _, e := a.Decapsulate(sk, ct[1:]); e == nil {
				t.Fatal("short ciphertext")
			}
			ct[0] ^= 1
			bad, e := a.Decapsulate(sk, ct)
			if e != nil || len(bad) != len(ss) || bytes.Equal(ss, bad) {
				t.Fatalf("incorrect rejection %v", e)
			}
			again, e := a.Decapsulate(sk, ct)
			if e != nil || !bytes.Equal(again, bad) {
				t.Fatal("inconsistent rejection")
			}
		})
	}
}

func TestX448RFC7748(t *testing.T) {
	h := func(s string) []byte {
		v, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	got, err := X448.Decapsulate(
		h("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"),
		h("06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"))
	if err != nil || !bytes.Equal(got, h("ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f")) {
		t.Fatal(err)
	}
	if _, _, err := X448.Encapsulate(make([]byte, 56)); err == nil {
		t.Fatal("accepted zero")
	}
}

// Exercise fixed-width parsing even when the fuzzer supplies a short input.
func FuzzPublicKey(f *testing.F) {
	f.Add(byte(0), []byte{5})
	f.Add(byte(1), []byte{255, 255, 255})
	f.Add(byte(2), []byte{255})
	f.Fuzz(func(t *testing.T, index byte, b []byte) {
		a := []KEM{X448, ML, RSA("bnc/1"), Frodo, McEliece}[index%5]
		pk := make([]byte, a.Sizes().Public)
		copy(pk, b)
		ct, ss, e := a.Encapsulate(pk)
		if e == nil && (len(ss) != a.Sizes().Secret || len(ct) != a.Sizes().Ciphertext) {
			t.Fatal(a.Name())
		}
	})
}

func FuzzPrivateSlot(f *testing.F) {
	f.Add([]byte{0x30, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > rsaSlot-2 {
			return
		}
		sk := make([]byte, rsaSlot)
		sk[0] = byte(len(b) >> 8)
		sk[1] = byte(len(b))
		copy(sk[2:], b)
		if k, e := rsaPrivate(sk); e == nil && k.Validate() != nil {
			t.Fatal("invalid key")
		}
	})
}
