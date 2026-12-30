package keyfile

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/cryptotest"
	"testing/iotest"
)

func TestIdentity(t *testing.T) {
	if testing.Short() {
		t.Skip("full key generation")
	}
	cryptotest.SetGlobalRandom(t, 42)
	id, e := Generate()
	if e != nil {
		t.Fatal(e)
	}
	defer id.Clear()
	p := filepath.Join(t.TempDir(), "id")
	if e = id.Save(p); e != nil {
		t.Fatal(e)
	}
	if e = id.Save(p); e == nil {
		t.Fatal("overwrote key")
	}
	got, e := Load(p)
	if e != nil {
		t.Fatal(e)
	}
	defer got.Clear()
	if !bytes.Equal(id.Private, got.Private) || !bytes.Equal(id.Large, got.Large) || Hash(id.Small) != Hash(got.Small) {
		t.Fatal("round trip")
	}
	// The public fingerprint must remain usable after retiring the private
	// slot, including when all fields share one backing allocation.
	got.Clear()
	if !bytes.Equal(got.Private, make([]byte, len(id.Private))) || Hash(id.Small) != Hash(got.Small) || !bytes.Equal(id.Large, got.Large) {
		t.Fatal("private cleanup changed the public bundle or left private data")
	}
	raw, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range []int{0, 10, len(raw) - 1, len(raw) - LargeSize - 1, len(raw) - LargeSize - SmallSize} {
		raw[i] ^= 128
		if _, e := parse(raw); e == nil {
			t.Fatalf("accepted corruption at %d", i)
		}
		raw[i] ^= 128
	}
}

func TestFingerprint(t *testing.T) {
	fp := Hash([]byte("sample"))
	text := fp.String()
	if len(strings.ReplaceAll(text, "-", "")) != 103 {
		t.Fatal(text)
	}
	got, e := ParseFingerprint(" -\t" + strings.ToUpper(text) + "\n")
	if e != nil || got != fp {
		t.Fatal(e)
	}
	for _, s := range []string{"", text + "a", text[1:], text + "=", text[:len(text)-1] + "b", "0" + text[1:]} {
		if _, e := ParseFingerprint(s); e == nil {
			t.Fatal("accepted", s)
		}
	}
	if SmallSize != 1752 || LargeSize != 1380368 {
		t.Fatal(SmallSize, LargeSize)
	}
}

func TestPSK(t *testing.T) {
	p := filepath.Join(t.TempDir(), "psk")
	if e := NewPSK(p); e != nil {
		t.Fatal(e)
	}
	b, e := LoadPSK(p)
	if e != nil || len(b) != 64 {
		t.Fatal(e)
	}
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadPSK(p); e == nil {
		t.Fatal("public PSK")
	}
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	for _, n := range []int{0, 31, 32, 33, 64, 4096} {
		if e := os.WriteFile(p, make([]byte, n), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := LoadPSK(p); (e == nil) != (n >= 32) {
			t.Fatal(n, e)
		}
	}
	if _, e := Load(p); e == nil {
		t.Fatal("short key")
	}
}

func FuzzFingerprint(f *testing.F) {
	f.Add(Hash(nil).String())
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		fp, e := ParseFingerprint(s)
		if e == nil {
			v, e := ParseFingerprint(fp.String())
			if e != nil || fp != v {
				t.Fatal(e)
			}
		}
	})
}

func FuzzKeyfile(f *testing.F) {
	f.Add([]byte("bnc/1"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if id, e := parse(b); e == nil && !CheckLarge(id.Small, id.Large) {
			t.Fatal("invalid bundle")
		}
	})
}

func FuzzBundle(f *testing.F) {
	f.Add([]byte{5}, uint32(0), byte(1))
	f.Fuzz(func(t *testing.T, small []byte, offset uint32, delta byte) {
		// Rebuild the commitment so that fuzzing reaches private/public validation.
		data := make([]byte, FileSize)
		copy(data, identityMagic)
		start := FileSize - LargeSize - SmallSize
		copy(data[start:start+SmallSize-128], small)
		copy(data[start+SmallSize-128:], commitment(data[FileSize-LargeSize:]))
		data[int(offset)%len(data)] ^= delta
		if id, e := parse(data); e == nil && !CheckLarge(id.Small, id.Large) {
			t.Fatal("commitment")
		}
	})
}

// Check the private-file contract independently of expensive identity generation.
func TestPrivateFileContract(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.psk")
	content := append(bytes.Repeat([]byte{0, 0xff, '\n'}, 10), 0, '\n')
	if err := create(path, content); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	if err := NewPSK(path); !os.IsExist(err) {
		t.Fatal("exclusive create", err)
	}
	for _, perm := range []os.FileMode{0400, 0600, 0700, 0640, 0620, 0610, 0604, 0602, 0601} {
		if err := os.Chmod(path, perm); err != nil {
			t.Fatal(err)
		}
		got, err := LoadPSK(path)
		if perm&0077 != 0 {
			if err == nil || got != nil {
				t.Fatalf("accepted mode %04o", perm)
			}
		} else if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("mode %04o did not preserve raw bytes: %v", perm, err)
		}
	}
	if got, err := LoadPSK(dir); err == nil || got != nil {
		t.Fatal("accepted directory")
	}
}

func TestSizedPrivateRead(t *testing.T) {
	for _, size := range []int{0, 32, 512, FileSize - 1, FileSize, FileSize + 1, 2*FileSize + 17} {
		data := bytes.Repeat([]byte{0x39}, size)
		got, err := readPrivate(iotest.DataErrReader(bytes.NewReader(data)), int64(size))
		if err != nil || len(got) != cap(got) || !bytes.Equal(got, data) {
			t.Fatalf("reading %d bytes: %v", size, err)
		}
		clear(got)
	}
	input := bytes.Repeat([]byte{0x5a}, 64)
	got, err := readPrivate(iotest.OneByteReader(bytes.NewReader(input)), 64)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatal("fragmented input", err)
	}
	for _, size := range []int64{-1, 63, 65, math.MaxInt64} {
		if b, err := readPrivate(bytes.NewReader(input), size); err == nil || b != nil {
			t.Fatalf("returned data with inconsistent file size %d", size)
		}
	}
	for _, err := range []error{io.ErrUnexpectedEOF, io.ErrClosedPipe} {
		r := io.MultiReader(bytes.NewReader(input), iotest.ErrReader(err))
		if b, e := readPrivate(r, 64); !errors.Is(e, err) || b != nil {
			t.Fatalf("did not preserve read error %v: %v", err, e)
		}
	}
}

func TestConcurrentCreate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shared.psk")
	results := make(chan error, 2)
	for _, b := range []byte{1, 2} {
		go func() { results <- create(path, bytes.Repeat([]byte{b}, 32), bytes.Repeat([]byte{b}, 32)) }()
	}
	a, b := <-results, <-results
	if !(a == nil && os.IsExist(b) || b == nil && os.IsExist(a)) {
		t.Fatal(a, b)
	}
	got, err := LoadPSK(path)
	if err != nil || len(got) != 64 || (got[0] != 1 && got[0] != 2) || !bytes.Equal(got, bytes.Repeat(got[:1], 64)) {
		t.Fatal("incomplete or mixed file", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("unexpected leftover file", err)
	}
}
