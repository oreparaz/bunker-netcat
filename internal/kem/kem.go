// Package kem adapts fixed-size encodings to the library implementations.
// Secrets and public keys are returned in wire order (ciphertext first).
package kem

import (
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/cloudflare/circl/dh/x448"

	"bunker-netcat/internal/frodo"
	"bunker-netcat/internal/mceliece"
)

type Sizes struct{ Public, Private, Ciphertext, Secret int }
type KEM interface {
	Name() string
	Sizes() Sizes
	Generate() (pk, sk []byte, err error)
	Encapsulate(pk []byte) (ct, ss []byte, err error)
	Decapsulate(sk, ct []byte) (ss []byte, err error)
}

type algorithm struct {
	name     string
	sizes    Sizes
	generate func() ([]byte, []byte, error)
	enc      func([]byte) ([]byte, []byte, error)
	dec      func([]byte, []byte) ([]byte, error)
}

func (a algorithm) Name() string                      { return a.name }
func (a algorithm) Sizes() Sizes                      { return a.sizes }
func (a algorithm) Generate() ([]byte, []byte, error) { return a.generate() }

var errEncoding = errors.New("invalid KEM encoding")

func (a algorithm) Encapsulate(pk []byte) ([]byte, []byte, error) {
	if len(pk) != a.sizes.Public {
		return nil, nil, errEncoding
	}
	return a.enc(pk)
}

func (a algorithm) Decapsulate(sk, ct []byte) ([]byte, error) {
	if len(sk) != a.sizes.Private || len(ct) != a.sizes.Ciphertext {
		return nil, errEncoding
	}
	return a.dec(sk, ct)
}

func random(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

func xKey() ([]byte, []byte, error) {
	sk := random(x448.Size)
	var pk x448.Key
	x448.KeyGen(&pk, (*x448.Key)(sk))
	return pk[:], sk, nil
}

func xShared(sk, pk []byte) ([]byte, error) {
	var shared, zero x448.Key
	valid := x448.Shared(&shared, (*x448.Key)(sk), (*x448.Key)(pk))
	if subtle.ConstantTimeCompare(shared[:], zero[:]) == 1 || !valid {
		return nil, errors.New("invalid X448 public key")
	}
	return shared[:], nil
}

var X448 KEM = algorithm{
	"X448", Sizes{56, 56, 56, 56}, xKey,
	func(pk []byte) ([]byte, []byte, error) {
		ct, sk, _ := xKey()
		defer clear(sk)
		ss, err := xShared(sk, pk)
		return ct, ss, err
	}, xShared,
}

var ML KEM = algorithm{
	"ML-KEM-1024", Sizes{mlkem.EncapsulationKeySize1024, mlkem.SeedSize, mlkem.CiphertextSize1024, mlkem.SharedKeySize},
	func() ([]byte, []byte, error) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
	},
	func(pk []byte) ([]byte, []byte, error) {
		ek, err := mlkem.NewEncapsulationKey1024(pk)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil
	},
	func(sk, ct []byte) ([]byte, error) {
		dk, err := mlkem.NewDecapsulationKey1024(sk)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(ct)
	},
}

var f = frodo.Frodo1344
var Frodo KEM = algorithm{
	f.Name, Sizes{f.PublicKeySize(), f.PrivateKeySize(), f.CiphertextSize(), f.SharedSecretSize()},
	func() ([]byte, []byte, error) {
		ek, dk, err := f.GenerateKey()
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	},
	func(pk []byte) ([]byte, []byte, error) {
		ek, err := f.NewEncapsulationKey(pk)
		if err != nil {
			return nil, nil, err
		}
		return ek.Encapsulate()
	},
	func(sk, ct []byte) ([]byte, error) {
		dk, err := f.NewDecapsulationKey(sk)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(ct)
	},
}

var McEliece KEM = algorithm{
	"Classic-McEliece-8192128", Sizes{mceliece.PublicKeySize, mceliece.PrivateKeySize, mceliece.CiphertextSize, mceliece.SharedKeySize},
	func() ([]byte, []byte, error) {
		pk, sk := mceliece.Generate()
		return pk[:], sk[:], nil
	},
	func(pk []byte) ([]byte, []byte, error) { return mceliece.Encapsulate((*mceliece.PublicKey)(pk)) },
	func(sk, ct []byte) ([]byte, error) {
		return mceliece.Decapsulate((*mceliece.PrivateKey)(sk), (*[mceliece.CiphertextSize]byte)(ct))
	},
}

// The fixed slot holds a uint16 length, PKCS#1 DER and zero padding.
const rsaSlot = 5120

func rsaKey() ([]byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 8192)
	if err != nil {
		return nil, nil, err
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	defer clear(der)
	if len(der) > rsaSlot-2 {
		return nil, nil, errEncoding
	}
	sk := make([]byte, rsaSlot)
	binary.BigEndian.PutUint16(sk, uint16(len(der)))
	copy(sk[2:], der)
	return key.N.Bytes(), sk, nil
}

func rsaPrivate(sk []byte) (*rsa.PrivateKey, error) {
	n := int(binary.BigEndian.Uint16(sk))
	if n > rsaSlot-2 {
		return nil, errEncoding
	}
	for _, b := range sk[2+n:] {
		if b != 0 {
			return nil, errEncoding
		}
	}
	key, err := x509.ParsePKCS1PrivateKey(sk[2 : 2+n])
	if err != nil || key.N.BitLen() != 8192 || key.E != 65537 || len(key.Primes) != 2 {
		return nil, errEncoding
	}
	return key, nil
}

func RSA(version string) KEM {
	label := []byte(version)
	return algorithm{
		"RSA-8192-OAEP-SHA512", Sizes{1024, rsaSlot, 1024, 64}, rsaKey,
		func(pk []byte) ([]byte, []byte, error) {
			key := &rsa.PublicKey{N: new(big.Int).SetBytes(pk), E: 65537}
			if key.N.BitLen() != 8192 || key.N.Bit(0) == 0 {
				return nil, nil, errEncoding
			}
			ss := random(64)
			ct, err := rsa.EncryptOAEP(sha512.New(), rand.Reader, key, ss, label)
			if err != nil {
				clear(ss)
				return nil, nil, err
			}
			return ct, ss, nil
		},
		func(sk, ct []byte) ([]byte, error) {
			key, err := rsaPrivate(sk)
			if err != nil {
				return nil, err
			}
			// Always compute a private fallback. The library reports OAEP errors
			// explicitly. Never return such an error to the handshake.
			mac := hmac.New(sha512.New, sk)
			mac.Write(label)
			mac.Write([]byte(" rsa rejection"))
			mac.Write(ct)
			ss := mac.Sum(nil)
			msg, err := rsa.DecryptOAEP(sha512.New(), nil, key, ct, label)
			defer clear(msg)
			if err == nil && len(msg) == len(ss) {
				copy(ss, msg)
			}
			return ss, nil
		},
	}
}
