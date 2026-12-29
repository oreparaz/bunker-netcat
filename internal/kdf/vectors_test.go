package kdf

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// FIPS 180-4 and 202, RFC 4231 case 1 and Wycheproof HKDF-SHA512 case 1.
func TestStandards(t *testing.T) {
	check := func(got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Fatalf("%x", got)
		}
	}
	h := New("a")
	h.Add([]byte("bc"))
	check(h.Sum(), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"+
		"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
	check(sha3.SumSHAKE256([]byte("abc"), 64), "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4")
	check(sha3.SumSHAKE128(nil, 32), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
	key := make([]byte, 128)
	copy(key, bytes.Repeat([]byte{0x0b}, 20))
	check(MAC(key, []byte("Hi There"))[:64], "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"+
		"daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")
	ikm, _ := hex.DecodeString("24aeff2645e3e0f5494a9a102778c43a")
	got, err := hkdf.Key(sha512.New, ikm, nil, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	check(got, "dd2599840b09699c6200b5cba79002b3aa75c61b")
}
