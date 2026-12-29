package handshake

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"bunker-netcat/internal/suite"
)

type secrets [][]byte

func (s secrets) clear() {
	for _, b := range s {
		clear(b)
	}
}

func (h *state) ephemeral(first byte, g suite.Group, prefix []byte) (secrets, error) {
	sizes := g.Sizes()
	var out, sk []byte
	if h.Role == client {
		out = append(make([]byte, 0, len(prefix)+sizes.Public), prefix...)
		sk = make([]byte, 0, sizes.Private)
		defer func() { clear(sk) }()
		for _, a := range g {
			pk, secret, err := a.Generate()
			if err != nil {
				return nil, err
			}
			out = append(out, pk...)
			sk = append(sk, secret...)
			clear(secret)
		}
	}
	body, err := h.transfer(first, client, len(prefix)+sizes.Public, out)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(body[:len(prefix)], prefix) != 1 {
		return nil, errors.New("invalid client challenge response")
	}
	return h.exchange(first+1, server, g, body[len(prefix):], sk, nil)
}

// exchange sends one group of ciphertexts in suite order. Only M6 carries a
// small bundle prefix, which the receiver must check before decapsulation.
func (h *state) exchange(num, from byte, g suite.Group, pk, sk, small []byte) (secrets, error) {
	var ss secrets
	size := len(small) + g.Sizes().Ciphertext
	var out []byte
	if h.Role == from {
		out = append(make([]byte, 0, size), small...)
		for _, a := range g {
			n := a.Sizes().Public
			ct, secret, err := a.Encapsulate(pk[:n])
			if err != nil {
				ss.clear()
				return nil, fmt.Errorf("%s: %w", a.Name(), err)
			}
			out = append(out, ct...)
			ss = append(ss, secret)
			pk = pk[n:]
		}
	}
	body, err := h.transfer(num, from, size, out)
	if err != nil {
		ss.clear()
		return nil, err
	}
	if h.Role == from {
		return ss, nil
	}
	if len(small) > 0 {
		if err = h.checkSmall(body[:len(small)]); err != nil {
			return nil, err
		}
		body = body[len(small):]
	}
	for _, a := range g {
		s := a.Sizes()
		secret, err := a.Decapsulate(sk[:s.Private], body[:s.Ciphertext])
		if err != nil {
			ss.clear()
			return nil, fmt.Errorf("%s: %w", a.Name(), err)
		}
		ss = append(ss, secret)
		sk = sk[s.Private:]
		body = body[s.Ciphertext:]
	}
	return ss, nil
}
