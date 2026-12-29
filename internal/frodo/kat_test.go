// Modified for bnc to use the local DRBG and select the salted 1344 suite.
package frodo

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker-netcat/internal/nistdrbg"
)

// The official Known Answer Tests, pinned by the SHA-256 of the whole .rsp file
// as published in github.com/microsoft/PQCrypto-LWEKE (FrodoKEM/KAT and
// eFrodoKEM/KAT, *_shake.rsp). The test regenerates each file byte for byte
// with the NIST DRBG and compares digests, so a 17 MB vector file never has to
// live in the repository. Set FRODO_KAT_DIR to a directory holding the official
// files to get a line-level diff on a mismatch.
var katSHA256 = map[string]string{
	"FrodoKEM-640-SHAKE":   "712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d",
	"FrodoKEM-976-SHAKE":   "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0",
	"FrodoKEM-1344-SHAKE":  "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd",
	"eFrodoKEM-640-SHAKE":  "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa",
	"eFrodoKEM-976-SHAKE":  "32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c",
	"eFrodoKEM-1344-SHAKE": "591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96",
}

// katFile names the official file for a parameter set.
func katFile(p *Params) string {
	prefix := "FrodoKEM"
	if !p.Salted {
		prefix = "eFrodoKEM"
	}
	return fmt.Sprintf("%s_PQCkemKAT_%d_shake.rsp", prefix, p.PrivateKeySize())
}

// generateKAT is PQCgenKAT_kem.c: an outer DRBG seeded 0..47 yields one 48-byte
// seed per count; an inner DRBG seeded with it feeds keypair (one randombytes
// call of KeySeedSize) and encaps (one call of EncapsulationCoinsSize).
func generateKAT(t *testing.T, p *Params) []byte {
	t.Helper()
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	outer := nistdrbg.New(&entropy)
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	// The header names the scheme without the "e" for both variants, as the
	// published files do.
	fmt.Fprintf(w, "# %s\n\n", strings.TrimPrefix(p.Name, "e"))
	keySeed := make([]byte, p.KeySeedSize())
	coins := make([]byte, p.EncapsulationCoinsSize())
	for count := 0; count < 100; count++ {
		var seed [48]byte
		outer.Fill(seed[:])
		inner := nistdrbg.New(&seed)
		inner.Fill(keySeed)
		ek, dk, err := p.NewKeyFromSeed(keySeed)
		if err != nil {
			t.Fatal(err)
		}
		inner.Fill(coins)
		ct, ss, err := ek.EncapsulateDeterministic(coins)
		if err != nil {
			t.Fatal(err)
		}
		ss2, err := dk.Decapsulate(ct)
		if err != nil || !bytes.Equal(ss, ss2) {
			t.Fatalf("%s count %d: decapsulation disagrees with encapsulation (%v)", p.Name, count, err)
		}
		fmt.Fprintf(w, "count = %d\n", count)
		fmt.Fprintf(w, "seed = %X\n", seed)
		fmt.Fprintf(w, "pk = %X\n", ek.Bytes())
		fmt.Fprintf(w, "sk = %X\n", dk.Bytes())
		fmt.Fprintf(w, "ct = %X\n", ct)
		fmt.Fprintf(w, "ss = %X\n\n", ss)
	}
	w.Flush()
	return buf.Bytes()
}

func TestOfficialKATs(t *testing.T) {
	for _, p := range []*Params{Frodo1344} {
		p := p
		t.Run(p.Name, func(t *testing.T) {
			if testing.Short() && p.N > 640 {
				t.Skip("-short: skip full KAT generation")
			}
			got := generateKAT(t, p)
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) == katSHA256[p.Name] {
				// The liboqs 0.17.0 file excludes the title and final blank line.
				_, cases, ok := bytes.Cut(got, []byte("\n\n"))
				if !ok {
					t.Fatal("missing KAT title")
				}
				all := sha256.Sum256(bytes.TrimSuffix(cases, []byte("\n")))
				if hex.EncodeToString(all[:]) != "68f8cc3c39c631a0b8652c6071d49aebb6cb7ec1b49ee94b24270a4b8c3e0033" {
					t.Fatalf("liboqs 100-case digest: %x", all)
				}
				return
			}
			if dir := os.Getenv("FRODO_KAT_DIR"); dir != "" {
				if want, err := os.ReadFile(filepath.Join(dir, katFile(p))); err == nil {
					t.Fatalf("%s: KAT mismatch\n%s", p.Name, firstDiff(got, want))
				}
			}
			t.Fatalf("%s: KAT sha256 %x, want %s (set FRODO_KAT_DIR for a diff)", p.Name, sum, katSHA256[p.Name])
		})
	}
}

// firstDiff reports the first line where the regenerated file departs from the
// official one, with the field name and the byte offset inside the hex value.
func firstDiff(got, want []byte) string {
	gl := bytes.Split(got, []byte("\n"))
	wl := bytes.Split(want, []byte("\n"))
	for i := 0; i < len(gl) && i < len(wl); i++ {
		if bytes.Equal(gl[i], wl[i]) {
			continue
		}
		g, w := gl[i], wl[i]
		j := 0
		for j < len(g) && j < len(w) && g[j] == w[j] {
			j++
		}
		field := string(g)
		if k := bytes.IndexByte(g, '='); k > 0 {
			field = strings.TrimSpace(string(g[:k]))
		}
		return fmt.Sprintf("line %d (%s): first difference at char %d (hex byte %d); got len %d want len %d\n got: %.80s\nwant: %.80s",
			i+1, field, j, (j-len(field)-3)/2, len(g), len(w), g, w)
	}
	return fmt.Sprintf("line counts differ: got %d want %d", len(gl), len(wl))
}
