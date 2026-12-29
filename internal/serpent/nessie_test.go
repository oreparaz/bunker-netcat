package serpent

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Full NESSIE collections from RustCrypto, decoded to hex triples.
func TestNESSIE(t *testing.T) {
	for bits, count := range map[int]int{128: 514, 192: 578, 256: 642} {
		f, err := os.Open(fmt.Sprintf("testdata/nessie%d.txt", bits))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		scan := bufio.NewScanner(f)
		n := 0
		for scan.Scan() {
			n++
			v := strings.Fields(scan.Text())
			if len(v) != 3 {
				t.Fatal(n)
			}
			block, e := NewCipher(fromHex(v[0]))
			if e != nil {
				t.Fatal(e)
			}
			pt, ct := fromHex(v[1]), fromHex(v[2])
			got := make([]byte, 16)
			block.Encrypt(got, pt)
			if !bytes.Equal(got, ct) {
				t.Fatalf("%d encryption %d", bits, n)
			}
			block.Decrypt(got, got)
			if !bytes.Equal(got, pt) {
				t.Fatalf("%d decryption %d", bits, n)
			}
		}
		if scan.Err() != nil || n != count {
			t.Fatal(scan.Err(), n)
		}
	}
}
