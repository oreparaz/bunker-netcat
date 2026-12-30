// Package handshake implements the fixed bnc/2 flow. No application chain
// escapes this package before the peer's final confirmation is verified.
package handshake

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"time"

	"bunker-netcat/internal/kdf"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/record"
	"bunker-netcat/internal/suite"
)

const (
	client = suite.Client
	server = suite.Server
)

type Config struct {
	Role  byte
	Local *keyfile.Identity
	Peer  keyfile.Fingerprint
	PSK   []byte
}

type Session struct {
	Send, Receive *record.Chain
	Role          byte
}

func (s *Session) Clear() { s.Send.Clear(); s.Receive.Clear() }

type state struct {
	Config
	conn         net.Conn
	th           *kdf.Digest
	session      *Session
	number       byte
	small, large []byte // checked peer bundle
	deadline     time.Time
}

// Run borrows conn and config for the handshake. The caller closes conn on
// any error without writing an alert.
func Run(conn net.Conn, cfg Config) (*Session, error) {
	if cfg.Role > server || cfg.Local == nil || len(cfg.PSK) > 0 && len(cfg.PSK) < 32 {
		return nil, errors.New("invalid handshake configuration")
	}
	start := time.Now()
	h := &state{Config: cfg, conn: conn, th: kdf.New(suite.Version), deadline: start.Add(180 * time.Second)}
	if err := conn.SetDeadline(start.Add(30 * time.Second)); err != nil {
		return nil, err
	}
	if err := h.run(); err != nil {
		if h.session != nil {
			h.session.Clear()
		}
		return nil, fmt.Errorf("handshake M%d: %w", h.number, err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		h.session.Clear()
		return nil, err
	}
	return h.session, nil
}

func (h *state) install(keys []byte) {
	if h.session != nil {
		h.session.Clear()
	}
	a, b := record.New(keys[:64], client), record.New(keys[64:128], server)
	if h.Role == server {
		a, b = b, a
	}
	h.session = &Session{a, b, h.Role}
	clear(keys[:128])
}

func (h *state) run() error {
	prefix, err := h.filter()
	if err != nil {
		return err
	}
	ephemeral, err := h.ephemeral(3, suite.Cheap, prefix)
	if err != nil {
		return err
	}
	pa1 := h.expand("pa1", 192, ephemeral)
	defer clear(pa1)
	h.install(pa1)

	// M5 is the client's small bundle. M6 starts with the server's.
	small, err := h.transfer(5, client, keyfile.SmallSize, h.Local.Small)
	if err != nil {
		return err
	}
	if h.Role == server {
		if err = h.checkSmall(small); err != nil {
			return err
		}
	}
	private := h.Local.Private
	toClient, err := h.exchange(6, server, suite.Cheap, h.small, private, h.Local.Small)
	if err != nil {
		return err
	}
	defer toClient.clear()
	toServer, err := h.exchange(7, client, suite.Cheap, h.small, private, nil)
	if err != nil {
		return err
	}
	early := append(secrets{pa1[128:]}, toServer...)
	pa2 := h.expand("pa2", 448, append(early, toClient...))
	defer clear(pa2)
	if err = h.confirm(8, "preauth confirm", pa2[192:]); err != nil {
		return err
	}
	h.install(pa2)

	frodo, err := h.ephemeral(10, suite.Ephemeral, nil)
	if err != nil {
		return err
	}
	defer frodo.clear()
	for from := client; from <= server; from++ {
		part, err := h.transfer(12+from, from, keyfile.LargeSize, h.Local.Large)
		if err != nil {
			return err
		}
		if from != h.Role {
			if !keyfile.CheckLarge(h.small, part) {
				return errors.New("large bundle commitment mismatch")
			}
			h.large = part
		}
	}
	private = private[suite.Cheap.Sizes().Private:]
	toServer, err = h.exchange(14, client, suite.Large, h.large, private, nil)
	if err != nil {
		return err
	}
	defer toServer.clear()
	toClient, err = h.exchange(15, server, suite.Large, h.large, private, nil)
	if err != nil {
		return err
	}
	fields := append(secrets{pa2[128:192]}, frodo...)
	fields = append(fields, toServer...)
	ms := h.expand("master", 384, append(fields, toClient...))
	defer clear(ms)
	if err = h.confirm(16, "confirm", ms[128:]); err != nil {
		return err
	}
	h.install(ms)
	// The server commits only once the client has accepted M17.
	ready, err := h.transfer(18, client, 5, []byte("ready"))
	if err != nil {
		return err
	}
	if string(ready) != "ready" {
		return errors.New("invalid client readiness")
	}
	return nil
}

func (h *state) checkSmall(small []byte) error {
	got := keyfile.Hash(small)
	if subtle.ConstantTimeCompare(got[:], h.Peer[:]) != 1 {
		return errors.New("fingerprint mismatch")
	}
	h.small = small
	return nil
}

func (h *state) expand(label string, size int, fields secrets) []byte {
	defer fields.clear()
	return kdf.Expand(label, size, append(fields, h.PSK, h.th.Sum())...)
}

// filter exchanges M1/M2 and returns the expected M3 prefix.
func (h *state) filter() ([]byte, error) {
	a, b := keyfile.Hash(h.Local.Small), h.Peer
	if h.Role == server {
		a, b = b, a
	}
	key := kdf.Expand("preauth", 128, h.PSK, a[:], b[:])
	defer clear(key)
	var nonce [32]byte
	if h.Role == client {
		rand.Read(nonce[:])
	}
	msg := append([]byte(suite.Magic), nonce[:]...)
	m1, err := h.transfer(1, client, 40+kdf.TagSize, append(msg, kdf.MAC(key, append([]byte("c1"), msg...))...))
	if err != nil {
		return nil, err
	}
	if string(m1[:8]) != suite.Magic {
		return nil, errors.New("version mismatch")
	}
	if !kdf.Verify(key, append([]byte("c1"), m1[:40]...), m1[40:]) {
		return nil, errors.New("invalid client preauth")
	}
	if h.Role == server {
		rand.Read(nonce[:])
	}
	challenge := bytes.Join([][]byte{m1[:40], nonce[:]}, nil)
	m2, err := h.transfer(2, server, 32+kdf.TagSize, append(nonce[:], kdf.MAC(key, append([]byte("s1"), challenge...))...))
	if err != nil {
		return nil, err
	}
	copy(challenge[40:], m2[:32])
	if !kdf.Verify(key, append([]byte("s1"), challenge...), m2[32:]) {
		return nil, errors.New("invalid server preauth")
	}
	return kdf.MAC(key, append([]byte("c2"), challenge...)), nil
}

func (h *state) confirm(first byte, label string, keys []byte) error {
	// Both confirmations cover the same pre-confirmation transcript.
	th := h.th.Sum()
	for from, suffix := range []string{" c", " s"} {
		msg := append([]byte(suite.Version+" "+label+suffix), th...)
		tag := kdf.MAC(keys[:128], msg)
		clear(keys[:128]) // This direction's confirmation key is single-use.
		received, err := h.transfer(first+byte(from), byte(from), 128, tag)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(received, tag) != 1 {
			return errors.New("key confirmation failed")
		}
		if first == 8 && from == 0 {
			if err = h.conn.SetDeadline(h.deadline); err != nil {
				return err
			}
		}
		keys = keys[128:]
	}
	return nil
}

// Finish takes exclusive ownership after both ENDs and all output writes.
// The client sends the first receipt, so even an unbuffered stream works.
func (s *Session) Finish(conn net.Conn) error {
	if s.Role == client {
		if err := s.Send.Write(conn, record.Ack, nil); err != nil {
			return err
		}
	}
	kind, p, err := s.Receive.Read(conn)
	if err != nil {
		return err
	}
	if kind != record.Ack {
		clear(p)
		return record.ErrInvalid
	}
	if s.Role == server {
		return s.Send.Write(conn, record.Ack, nil)
	}
	return nil
}
