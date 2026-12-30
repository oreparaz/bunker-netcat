package suite

import "testing"

func TestSuite(t *testing.T) {
	if Magic != "bnc/2\x00\x00\x00" || len(Streams) != 2 || len(Static) != 5 {
		t.Fatal("suite changed")
	}
	for i, v := range [][4]int{{56, 56, 56, 56}, {1568, 64, 1568, 32}, {21520, 43088, 21696, 32}, {1024, 5120, 1024, 64}, {1357824, 14120, 208, 32}} {
		s := Static[i].Sizes()
		if [4]int{s.Public, s.Private, s.Ciphertext, s.Secret} != v {
			t.Fatalf("unexpected sizes %s: %v", Static[i].Name(), s)
		}
	}
	for _, v := range Streams {
		if v.KeySize() != 32 {
			t.Fatal(v.KeySize())
		}
	}
}
