package handshake

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"
	"time"

	"bunker-netcat/internal/kdf"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/record"
	"bunker-netcat/internal/suite"
)

type trace struct {
	sync.Mutex
	writes [][]byte
	change int
}

type traced struct {
	net.Conn
	log *trace
}

func (c traced) Write(p []byte) (int, error) {
	c.log.Lock()
	b := bytes.Clone(p)
	if len(c.log.writes)+1 == c.log.change {
		b[0] ^= 1
	}
	c.log.writes = append(c.log.writes, b)
	c.log.Unlock()
	return c.Conn.Write(b)
}

type result struct {
	s *Session
	e error
}

func runPair(a, b Config, change int) (result, result, [][]byte) {
	log := &trace{change: change}
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	done := make(chan result, 1)
	go func() {
		session, e := Run(traced{s, log}, b)
		if e != nil {
			s.Close()
		}
		done <- result{session, e}
	}()
	session, e := Run(traced{c, log}, a)
	if e != nil {
		c.Close()
	}
	peer := <-done
	return result{session, e}, peer, log.writes
}

func identities(t *testing.T) (Config, Config) {
	t.Helper()
	if testing.Short() {
		t.Skip("full identities")
	}
	cryptotest.SetGlobalRandom(t, 42)
	a, e := keyfile.Generate()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Clear)
	cryptotest.SetGlobalRandom(t, 43)
	b, e := keyfile.Generate()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(b.Clear)
	return Config{client, a, keyfile.Hash(b.Small), nil}, Config{server, b, keyfile.Hash(a.Small), nil}
}

func TestProtocol(t *testing.T) {
	a, b := identities(t)
	t.Run("transport", func(t *testing.T) { transportCases(t, a, b) })
	t.Run("identity", func(t *testing.T) { identityCases(t, a, b) })
	t.Run("vector", func(t *testing.T) {
		cryptotest.SetGlobalRandom(t, 1234)
		c, s, w := runPair(a, b, 0)
		if c.e != nil || s.e != nil {
			t.Fatalf("%v / %v", c.e, s.e)
		}
		defer c.s.Clear()
		defer s.s.Clear()
		if len(w) != 59 {
			t.Fatal(len(w))
		}
		var wire bytes.Buffer
		for _, p := range w {
			wire.Write(p)
		}
		if wire.Len() != 2913912 {
			t.Fatal(wire.Len())
		}
		for _, id := range []*keyfile.Identity{a.Local, b.Local} {
			if bytes.Contains(wire.Bytes(), id.Small) || bytes.Contains(wire.Bytes(), id.Large) {
				t.Fatal("clear identity")
			}
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(wire.Bytes()))
		for i, pair := range [][2]*record.Chain{{c.s.Send, s.s.Receive}, {s.s.Send, c.s.Receive}} {
			var buf bytes.Buffer
			p := []byte(fmt.Sprintf("first %d", i))
			if e := pair[0].Write(&buf, record.Data, p); e != nil {
				t.Fatal(e)
			}
			wire.Write(buf.Bytes())
			digest += fmt.Sprintf(" %x", sha256.Sum256(buf.Bytes()))
			k, q, e := pair[1].Read(&buf)
			if k != record.Data || !bytes.Equal(p, q) || e != nil {
				t.Fatal(e)
			}
		}
		if digest != "0ee6fa1c106d0994afd1392c56239d86dc72f5dc79cbb13e680f2233b7bc6151 25d834d2963fe1442421be8f86cfe67a30fa2e2bdf792659043837da0cf7b671 3516686950072f32018c16978c0646e6f0f841e171d9e7ef3dc7c4b34936539e" {
			t.Fatalf("vector %s", digest)
		}
		if path := os.Getenv("BNC_TEST_VECTOR"); path != "" {
			f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				t.Fatal(e)
			}
			_, e = f.Write(wire.Bytes())
			if ce := f.Close(); e != nil || ce != nil {
				t.Fatal(e, ce)
			}
		}
	})
	t.Run("PSK", func(t *testing.T) {
		x, y := a, b
		x.PSK = bytes.Repeat([]byte{9}, 64)
		y.PSK = x.PSK
		c, s, _ := runPair(x, y, 0)
		if c.e != nil || s.e != nil {
			t.Fatal(c.e, s.e)
		}
		c.s.Clear()
		s.s.Clear()
	})
	reject := func(t *testing.T, x, y Config, change, maxWrites int, why string) {
		t.Helper()
		c, s, w := runPair(x, y, change)
		if c.s != nil || s.s != nil || c.e == nil || s.e == nil || len(w) > maxWrites || !strings.Contains(fmt.Sprint(c.e, s.e), why) {
			t.Fatalf("%v / %v (%d writes)", c.e, s.e, len(w))
		}
	}
	t.Run("version", func(t *testing.T) { reject(t, a, b, 1, 1, "version") })
	t.Run("bad fingerprint", func(t *testing.T) { x := a; x.Peer[0] ^= 1; reject(t, x, b, 0, 1, "preauth") })
	t.Run("bad PSK", func(t *testing.T) { x := a; x.PSK = make([]byte, 32); reject(t, x, b, 0, 1, "preauth") })
	t.Run("missing private keys", func(t *testing.T) {
		x := a
		id := *x.Local
		id.Private = b.Local.Private
		x.Local = &id
		reject(t, x, b, 0, 8, "M8: key confirmation")
	})
	t.Run("bad commitment", func(t *testing.T) {
		x := a
		id := *x.Local
		id.Large = b.Local.Large
		x.Local = &id
		reject(t, x, b, 0, 33, "commitment mismatch")
	})
	t.Run("wrong static large key", func(t *testing.T) {
		x := a
		id := *x.Local
		id.Private = bytes.Clone(a.Local.Private)
		defer id.Clear()
		off := suite.Cheap.Sizes().Private
		copy(id.Private[off:], b.Local.Private[off:])
		x.Local = &id
		reject(t, x, b, 0, 58, "M16: key confirmation")
	})
	t.Run("replay", func(t *testing.T) {
		_, _, writes := runPair(a, b, 3)
		if len(writes) != 3 {
			t.Fatal(len(writes))
		}
		// A fresh server nonce must prevent reuse of the first response.
		c, s := net.Pipe()
		defer c.Close()
		done := make(chan error, 1)
		go func() { _, e := Run(s, b); s.Close(); done <- e }()
		if _, e := c.Write(writes[0]); e != nil {
			t.Fatal(e)
		}
		var m2 [160]byte
		if _, e := io.ReadFull(c, m2[:]); e != nil {
			t.Fatal(e)
		}
		if bytes.Equal(m2[:], writes[1]) {
			t.Fatal("reused nonce")
		}
		writes[2][0] ^= 1
		if _, e := c.Write(writes[2]); e != nil {
			t.Fatal(e)
		}
		if e := <-done; e == nil || !strings.Contains(e.Error(), "challenge response") {
			t.Fatal(e)
		}
	})
}

type shortDeadline struct{ net.Conn }

func (c shortDeadline) SetDeadline(time.Time) error {
	return c.Conn.SetDeadline(time.Now().Add(time.Millisecond))
}

func TestTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_, e := Run(shortDeadline{a}, Config{Role: server, Local: &keyfile.Identity{}})
	if e == nil || !strings.Contains(e.Error(), "timeout") {
		t.Fatal(e)
	}
}

func FuzzFilter(f *testing.F) {
	f.Add([]byte(suite.Magic))
	f.Add(make([]byte, 168))
	// Seed a complete M1 so the parser also reaches M3.
	var peer keyfile.Fingerprint
	local := keyfile.Hash(nil)
	key := kdf.Expand("preauth", 128, nil, peer[:], local[:])
	m1 := append([]byte(suite.Magic), make([]byte, 32)...)
	m1 = append(m1, kdf.MAC(key, append([]byte("c1"), m1...))...)
	f.Add(append(m1, make([]byte, 1752)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1920 {
			return
		}
		c, s := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c.Close()
			c.SetDeadline(time.Now().Add(time.Second))
			if len(b) < 168 {
				c.Write(b)
				return
			}
			if _, e := c.Write(b[:168]); e != nil {
				return
			}
			var m2 [160]byte
			if _, e := io.ReadFull(c, m2[:]); e == nil {
				c.Write(b[168:])
			}
		}()
		_, err := Run(s, Config{Role: server, Local: &keyfile.Identity{}})
		s.Close()
		<-done
		if err == nil {
			t.Fatal("accepted incomplete handshake")
		}
	})
}

func FuzzFragments(f *testing.F) {
	f.Add(record.Handshake, make([]byte, 128))
	f.Add(record.Data, []byte("a"))
	f.Fuzz(func(t *testing.T, kind byte, p []byte) {
		if len(p) > record.MaxPayload {
			return
		}
		c, s := net.Pipe()
		defer s.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c.Close()
			c.SetDeadline(time.Now().Add(time.Second))
			record.New(make([]byte, 64), client).Write(c, kind, p)
		}()
		h := state{Config: Config{Role: server}, conn: s, th: kdf.New(suite.Version)}
		h.install(make([]byte, 128))
		defer h.session.Clear()
		b, e := h.transfer(8, client, 128, nil)
		s.Close()
		<-done
		valid := kind == record.Handshake && len(p) == 128
		if valid != (e == nil) || valid && !bytes.Equal(p, b) {
			t.Fatal(e)
		}
	})
}
