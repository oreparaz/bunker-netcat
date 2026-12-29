package nistdrbg

import (
	"encoding/hex"
	"testing"
)

// The first "seed" line of every NIST PQC KAT file is produced by seeding the
// DRBG with 0..47 and drawing 48 bytes. That line is identical across all
// schemes and published in every .rsp file (count = 0), so it pins this DRBG
// to the reference without needing a scheme.
func TestFirstKATSeedMatchesEveryNISTRspFile(t *testing.T) {
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	g := New(&entropy)
	var seed [48]byte
	g.Fill(seed[:])
	const want = "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1"
	if got := hex.EncodeToString(seed[:]); got != lower(want) {
		t.Fatalf("count=0 seed\n got %s\nwant %s", got, lower(want))
	}
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'F' {
			b[i] = c + 32
		}
	}
	return string(b)
}
