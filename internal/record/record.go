// Package record implements one-way, single-use bnc/2 record chains.
package record

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/bits"
	"net"
	"time"

	"bunker-netcat/internal/kdf"
	"bunker-netcat/internal/suite"
)

const (
	Data byte = iota
	End
	Handshake
	Ack
	overhead   = 1 + 3 + kdf.TagSize
	MaxPayload = 65536 - overhead
)

var (
	ErrInvalid   = errors.New("invalid or unauthenticated record")
	ErrTruncated = errors.New("stream closed before authenticated completion")
)

// A Chain belongs to one direction and one epoch. Never copy a live Chain.
type Chain struct {
	ck        [64]byte
	direction byte
	counter   uint64
	ended     bool // After END only the final ACK is legal.
	closed    bool
}

func New(key []byte, direction byte) *Chain {
	return &Chain{ck: [64]byte(key), direction: direction}
}

func (c *Chain) Clear() { clear(c.ck[:]); c.closed = true }

func (c *Chain) advance() ([]byte, [16]byte) {
	keys := kdf.Record(c.ck[:], c.direction, c.counter)
	var iv [16]byte
	binary.BigEndian.PutUint64(iv[:8], c.counter)
	copy(c.ck[:], keys[len(keys)-len(c.ck):])
	c.counter++
	return keys, iv
}

func crypt(b, keys []byte, iv [16]byte) {
	for _, alg := range suite.Streams {
		size := alg.KeySize()
		alg.New(keys[:size], iv[:]).XORKeyStream(b, b)
		keys = keys[size:]
	}
}

func (c *Chain) macInputAt(iv [16]byte, wire []byte) []byte {
	b := make([]byte, 0, len(suite.Version)+9+len(wire))
	b = append(b, suite.Version...)
	b = append(b, c.direction)
	b = append(b, iv[:8]...)
	return append(b, wire...)
}

func exponent(n int) byte { return byte(max(8, bits.Len(uint(n+overhead-1)))) }
func valid(kind byte, n int) bool {
	return (kind == End || kind == Ack) && n == 0 || (kind == Data || kind == Handshake) && n > 0 && n <= MaxPayload
}

func (c *Chain) Write(w io.Writer, kind byte, p []byte) (err error) {
	if c.closed || c.counter == math.MaxUint64 || !valid(kind, len(p)) || c.ended != (kind == Ack) {
		c.Clear()
		return ErrInvalid
	}
	e := exponent(len(p))
	wire := make([]byte, 1<<e)
	wire[0] = e
	body := wire[1 : len(wire)-kdf.TagSize]
	body[0] = kind
	binary.BigEndian.PutUint16(body[1:3], uint16(len(p)))
	copy(body[3:], p)
	keys, iv := c.advance()
	crypt(body, keys, iv)
	start := len(wire) - kdf.TagSize
	macKey := keys[suite.StreamKeySize() : len(keys)-len(c.ck)]
	copy(wire[start:], kdf.MAC(macKey, c.macInputAt(iv, wire[:start])))
	// Only ciphertext is needed during the potentially blocking write.
	clear(keys)
	if kind == End {
		c.ended = true
	} else if kind == Ack {
		c.Clear()
	}
	n, err := w.Write(wire)
	if n != len(wire) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.Clear()
	}
	return err
}

func readFull(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

// Read allows unlimited idle time before each application record.
func (c *Chain) Read(r io.Reader) (byte, []byte, error) {
	return c.read(r, 0)
}

// ReadHandshake preserves the caller's absolute handshake deadline.
func (c *Chain) ReadHandshake(r io.Reader, n int) ([]byte, error) {
	if n <= 0 || n > MaxPayload {
		c.Clear()
		return nil, ErrInvalid
	}
	_, p, err := c.read(r, n)
	return p, err
}

func (c *Chain) read(r io.Reader, fragment int) (kind byte, p []byte, err error) {
	defer func() {
		if err != nil || kind == Ack {
			c.Clear()
		}
	}()
	if c.closed || c.counter == math.MaxUint64 {
		return 0, nil, ErrInvalid
	}
	var header [1]byte
	if err = readFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	e := header[0]
	if e < 8 || e > 16 || c.ended && e != 8 || fragment > 0 && e != exponent(fragment) {
		return 0, nil, ErrInvalid
	}
	conn, _ := r.(net.Conn)
	timed := fragment == 0 && conn != nil
	if timed {
		if err = conn.SetReadDeadline(time.Now().Add(120 * time.Second)); err != nil {
			return 0, nil, err
		}
	}
	wire := make([]byte, 1<<e)
	wire[0] = e
	if err = readFull(r, wire[1:]); err != nil {
		return 0, nil, err
	}
	if timed {
		if err = conn.SetReadDeadline(time.Time{}); err != nil {
			return 0, nil, err
		}
	}
	keys, iv := c.advance()
	defer clear(keys)
	start := len(wire) - kdf.TagSize
	macKey := keys[suite.StreamKeySize() : len(keys)-len(c.ck)]
	if !kdf.Verify(macKey, c.macInputAt(iv, wire[:start]), wire[start:]) {
		return 0, nil, ErrInvalid
	}
	body := wire[1:start]
	crypt(body, keys, iv)
	kind, p, err = decode(e, body)
	expected := kind != Handshake
	if fragment > 0 {
		expected = kind == Handshake && len(p) == fragment
	}
	if err != nil || !expected || c.ended != (kind == Ack) {
		clear(body)
		return 0, nil, ErrInvalid
	}
	if kind == End {
		c.ended = true
	}
	return kind, p, err
}

func decode(e byte, body []byte) (byte, []byte, error) {
	if e < 8 || e > 16 || len(body) != (1<<e)-1-kdf.TagSize {
		return 0, nil, ErrInvalid
	}
	kind := body[0]
	n := int(binary.BigEndian.Uint16(body[1:3]))
	if !valid(kind, n) || exponent(n) != e || n > len(body)-3 {
		return 0, nil, ErrInvalid
	}
	var pad byte
	for _, b := range body[3+n:] {
		pad |= b
	}
	if subtle.ConstantTimeByteEq(pad, 0) != 1 {
		return 0, nil, ErrInvalid
	}
	return kind, body[3 : 3+n : 3+n], nil
}
