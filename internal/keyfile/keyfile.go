// Package keyfile handles long-term identities and the public bundle commitment.
package keyfile

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"bunker-netcat/internal/kdf"
	"bunker-netcat/internal/suite"
)

// Identities and their fingerprints keep the original format across wire versions.
const (
	identityVersion = "bnc/1"
	identityMagic   = identityVersion + "\x00\x00\x00"
)

type Fingerprint [64]byte

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func (fp Fingerprint) String() string {
	text := strings.ToLower(encoding.EncodeToString(fp[:]))
	var groups []string
	for len(text) > 8 {
		groups = append(groups, text[:8])
		text = text[8:]
	}
	return strings.Join(append(groups, text), "-")
}

func ParseFingerprint(s string) (Fingerprint, error) {
	s = strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, s)
	if len(s) == encoding.EncodedLen(64) {
		b, err := encoding.DecodeString(s)
		if err == nil && len(b) == 64 && encoding.EncodeToString(b) == s {
			return Fingerprint(b), nil
		}
	}
	return Fingerprint{}, errors.New("invalid peer fingerprint")
}

func Hash(small []byte) Fingerprint {
	d := kdf.New(identityVersion + " fingerprint")
	d.Add(small)
	sum := d.Sum()
	var fp Fingerprint
	copy(fp[:32], sum[:32])
	copy(fp[32:], sum[64:96])
	return fp
}

func commitment(large []byte) []byte {
	d := kdf.New(identityVersion + " large")
	d.Add(large)
	return d.Sum()
}

var (
	SmallSize = suite.Cheap.Sizes().Public + 128
	LargeSize = suite.Large.Sizes().Public
	FileSize  = len(identityMagic) + suite.Static.Sizes().Private + SmallSize + LargeSize
)

func CheckLarge(small, large []byte) bool {
	return len(small) == SmallSize && len(large) == LargeSize &&
		subtle.ConstantTimeCompare(small[SmallSize-128:], commitment(large)) == 1
}

// Identity owns the private bytes. Never put an Identity in a diagnostic.
type Identity struct {
	Private, Small, Large []byte
}

func (id *Identity) Clear() { clear(id.Private) }
func Generate() (*Identity, error) {
	id := &Identity{Private: make([]byte, 0, suite.Static.Sizes().Private)}
	for i, a := range suite.Static {
		pk, sk, err := a.Generate()
		if err != nil {
			id.Clear()
			return nil, fmt.Errorf("%s: %w", a.Name(), err)
		}
		id.Private = append(id.Private, sk...)
		clear(sk)
		if i < len(suite.Cheap) {
			id.Small = append(id.Small, pk...)
		} else {
			id.Large = append(id.Large, pk...)
		}
	}
	id.Small = append(id.Small, commitment(id.Large)...)
	return id, nil
}

func (id *Identity) Save(path string) error {
	return create(path, []byte(identityMagic), id.Private, id.Small, id.Large)
}

func NewPSK(path string) error {
	var b [64]byte
	rand.Read(b[:])
	defer clear(b[:])
	return create(path, b[:])
}

func create(path string, fields ...[]byte) error {
	// A partial PSK could already be long enough to load. Publish only a
	// closed, synced file. Link creates the final name without replacing it.
	f, err := os.CreateTemp(filepath.Dir(path), ".bnc-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	for _, field := range fields {
		if _, err = f.Write(field); err != nil {
			break
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

func read(path string, size int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("expected private regular file (chmod 600)")
	}
	if size > 0 && st.Size() != int64(size) {
		return nil, errors.New("wrong key file size")
	}
	return readPrivate(f, st.Size())
}

// Read ordinary credentials into a single owned buffer. io.ReadAll may
// leave intermediate copies behind when it grows. Reserve one byte for
// detecting file growth without allocating from an unbounded PSK size.
func readPrivate(r io.Reader, size int64) ([]byte, error) {
	if size < 0 || size >= int64(math.MaxInt) {
		return nil, errors.New("invalid private file size")
	}
	limit := int(size) + 1
	data := make([]byte, 0, min(limit, FileSize+1))
	for len(data) < limit {
		if len(data) == cap(data) {
			// Only unusually large PSKs take this path. Clear each previous
			// buffer and never allocate solely on an unbounded file size.
			next := make([]byte, len(data), len(data)+min(len(data), limit-len(data)))
			copy(next, data)
			clear(data)
			data = next
		}
		n, err := r.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			clear(data)
			if err == nil {
				err = io.ErrNoProgress
			}
			return nil, err
		}
	}
	if len(data) != int(size) {
		clear(data)
		return nil, errors.New("private file size changed while reading")
	}
	return data[:len(data):len(data)], nil
}

func LoadPSK(path string) ([]byte, error) {
	b, err := read(path, 0)
	if err != nil {
		return nil, err
	}
	if len(b) < 32 {
		clear(b)
		return nil, errors.New("PSK must be at least 32 random bytes")
	}
	return b, nil
}

func Load(path string) (*Identity, error) {
	data, err := read(path, FileSize)
	if err != nil {
		return nil, err
	}
	id, err := parse(data)
	if err != nil {
		clear(data)
	}
	return id, err
}

func parse(data []byte) (*Identity, error) {
	if len(data) != FileSize || string(data[:len(identityMagic)]) != identityMagic {
		return nil, errors.New("invalid key size or version")
	}
	data = data[len(identityMagic):]
	n := suite.Static.Sizes().Private
	id := &Identity{data[:n:n], data[n : n+SmallSize : n+SmallSize], data[n+SmallSize:]}
	if !CheckLarge(id.Small, id.Large) {
		return nil, errors.New("invalid public bundle commitment")
	}
	// Check the two halves together, including keys without a cheap Public method.
	secret, public := id.Private, id.Small
	for i, a := range suite.Static {
		if i == len(suite.Cheap) {
			public = id.Large
		}
		s := a.Sizes()
		ct, want, err := a.Encapsulate(public[:s.Public])
		if err != nil {
			return nil, fmt.Errorf("%s public key: %w", a.Name(), err)
		}
		got, err := a.Decapsulate(secret[:s.Private], ct)
		match := subtle.ConstantTimeCompare(got, want)
		clear(got)
		clear(want)
		if err != nil || match != 1 {
			return nil, fmt.Errorf("inconsistent %s key pair", a.Name())
		}
		secret = secret[s.Private:]
		public = public[s.Public:]
	}
	return id, nil
}
