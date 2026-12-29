package kem

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func vector(t *testing.T, path string) func(string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + path + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return func(k string) []byte {
		b, e := hex.DecodeString(v[k].(string))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
}

// ACVP FIPS 203 ML-KEM-1024 encapsulation, test case 51.
func TestMLKEMACVP(t *testing.T) {
	v := vector(t, "mlkem1024")
	ek, err := mlkem.NewEncapsulationKey1024(v("ek"))
	if err != nil {
		t.Fatal(err)
	}
	key, ct, e := mlkemtest.Encapsulate1024(ek, v("m"))
	if e != nil || !bytes.Equal(key, v("k")) || !bytes.Equal(ct, v("c")) {
		t.Fatal("ACVP mismatch", e)
	}
}

// Project Wycheproof SHA-512/MGF1-SHA-512 case 2. The suite's RSA-8192
// encoding and version label are tested separately in TestComponents.
func TestOAEPWycheproof(t *testing.T) {
	v := vector(t, "oaep")
	key, e := x509.ParsePKCS8PrivateKey(v("der"))
	if e != nil {
		t.Fatal(e)
	}
	got, e := rsa.DecryptOAEP(sha512.New(), nil, key.(*rsa.PrivateKey), v("ct"), v("label"))
	if e != nil || !bytes.Equal(got, v("msg")) {
		t.Fatal("OAEP mismatch", e)
	}
}
