// Modified for bnc to keep test data generation portable to 32-bit targets.
package frodo

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestSizesMatchTheSpecification(t *testing.T) {
	want := map[string][4]int{ // pk, sk, ct, ss
		"FrodoKEM-640-SHAKE":   {9616, 19888, 9752, 16},
		"FrodoKEM-976-SHAKE":   {15632, 31296, 15792, 24},
		"FrodoKEM-1344-SHAKE":  {21520, 43088, 21696, 32},
		"eFrodoKEM-640-SHAKE":  {9616, 19888, 9720, 16},
		"eFrodoKEM-976-SHAKE":  {15632, 31296, 15744, 24},
		"eFrodoKEM-1344-SHAKE": {21520, 43088, 21632, 32},
	}
	for _, p := range All {
		w := want[p.Name]
		got := [4]int{p.PublicKeySize(), p.PrivateKeySize(), p.CiphertextSize(), p.SharedSecretSize()}
		if got != w {
			t.Errorf("%s sizes %v, want %v", p.Name, got, w)
		}
	}
}

func TestRoundTripAndSerialisation(t *testing.T) {
	for _, p := range All {
		if testing.Short() && p.N > 976 {
			continue
		}
		ek, dk, err := p.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		ct, ss, err := ek.Encapsulate()
		if err != nil {
			t.Fatal(err)
		}
		ss2, err := dk.Decapsulate(ct)
		if err != nil || !bytes.Equal(ss, ss2) {
			t.Fatalf("%s: round trip failed: %v", p.Name, err)
		}
		// Keys survive Bytes → New.
		ek2, err := p.NewEncapsulationKey(ek.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		dk2, err := p.NewDecapsulationKey(dk.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ek2.Bytes(), ek.Bytes()) || !bytes.Equal(dk2.Bytes(), dk.Bytes()) {
			t.Fatalf("%s: serialisation not stable", p.Name)
		}
		ct2, ss3, _ := ek2.Encapsulate()
		ss4, _ := dk2.Decapsulate(ct2)
		if !bytes.Equal(ss3, ss4) {
			t.Fatalf("%s: parsed keys do not interoperate", p.Name)
		}
	}
}

// A tampered ciphertext decapsulates to a key unrelated to the real one, and to
// the same wrong key every time (implicit rejection is deterministic).
func TestImplicitRejection(t *testing.T) {
	p := Frodo640
	ek, dk, _ := p.GenerateKey()
	ct, ss, _ := ek.Encapsulate()
	bad := append([]byte(nil), ct...)
	bad[10] ^= 0x01
	r1, err := dk.Decapsulate(bad)
	if err != nil {
		t.Fatal(err)
	}
	r2, _ := dk.Decapsulate(bad)
	if bytes.Equal(r1, ss) {
		t.Fatal("tampered ciphertext yielded the real key")
	}
	if !bytes.Equal(r1, r2) {
		t.Fatal("implicit rejection is not deterministic")
	}
	// A flipped salt byte also rejects (the salt is bound into the hash).
	if p.saltBytes() > 0 {
		bs := append([]byte(nil), ct...)
		bs[len(bs)-1] ^= 0x80
		r3, _ := dk.Decapsulate(bs)
		if bytes.Equal(r3, ss) {
			t.Fatal("salt is not bound")
		}
	}
}

func TestSeedDeterminism(t *testing.T) {
	p := Frodo976
	seed := make([]byte, p.KeySeedSize())
	rand.Read(seed)
	ek1, dk1, _ := p.NewKeyFromSeed(seed)
	ek2, dk2, _ := p.NewKeyFromSeed(seed)
	if !bytes.Equal(ek1.Bytes(), ek2.Bytes()) || !bytes.Equal(dk1.Bytes(), dk2.Bytes()) {
		t.Fatal("same seed, different keys")
	}
	coins := make([]byte, p.EncapsulationCoinsSize())
	rand.Read(coins)
	c1, s1, _ := ek1.EncapsulateDeterministic(coins)
	c2, s2, _ := ek1.EncapsulateDeterministic(coins)
	if !bytes.Equal(c1, c2) || !bytes.Equal(s1, s2) {
		t.Fatal("same coins, different ciphertext")
	}
}

func TestBadLengthsAreRefused(t *testing.T) {
	p := Frodo640
	if _, _, err := p.NewKeyFromSeed(make([]byte, 3)); err != ErrBadSeedSize {
		t.Fatal(err)
	}
	if _, err := p.NewEncapsulationKey(make([]byte, 3)); err != ErrBadPublicKeySize {
		t.Fatal(err)
	}
	if _, err := p.NewDecapsulationKey(make([]byte, 3)); err != ErrBadPrivateKeySize {
		t.Fatal(err)
	}
	ek, dk, _ := p.GenerateKey()
	if _, _, err := ek.EncapsulateDeterministic(make([]byte, 3)); err != ErrBadCoinsSize {
		t.Fatal(err)
	}
	if _, err := dk.Decapsulate(make([]byte, 3)); err != ErrBadCiphertextSize {
		t.Fatal(err)
	}
}

func TestPackUnpackRoundTrip(t *testing.T) {
	for _, lsb := range []int{15, 16} {
		in := make([]uint16, 64)
		for i := range in {
			in[i] = uint16(uint64(i)*2654435761) & uint16(1<<lsb-1)
		}
		out := make([]byte, len(in)*lsb/8)
		pack(out, in, lsb)
		back := make([]uint16, len(in))
		unpack(back, out, lsb)
		for i := range in {
			if in[i] != back[i] {
				t.Fatalf("lsb %d: element %d: %d != %d", lsb, i, in[i], back[i])
			}
		}
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	for _, p := range All {
		mu := make([]byte, p.muBytes())
		rand.Read(mu)
		m := make([]uint16, p.NBar*p.NBar)
		p.encode(m, mu)
		// Add noise below the rounding threshold: decode must still recover μ.
		for i := range m {
			m[i] = (m[i] + uint16(i%7) - 3) & p.qMask()
		}
		back := make([]byte, len(mu))
		p.decode(back, m)
		if !bytes.Equal(mu, back) {
			t.Fatalf("%s: encode/decode lost the message", p.Name)
		}
	}
}

func BenchmarkFrodo(b *testing.B) {
	for _, p := range []*Params{Frodo640, Frodo976, Frodo1344} {
		ek, dk, _ := p.GenerateKey()
		ct, _, _ := ek.Encapsulate()
		b.Run(p.Name+"/keygen", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				p.GenerateKey()
			}
		})
		b.Run(p.Name+"/encaps", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				ek.Encapsulate()
			}
		})
		b.Run(p.Name+"/decaps", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				dk.Decapsulate(ct)
			}
		})
	}
}
