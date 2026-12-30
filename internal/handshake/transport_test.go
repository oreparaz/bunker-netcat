package handshake

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"bunker-netcat/internal/kdf"
	"bunker-netcat/internal/suite"
)

// These cases model I/O contracts with two genuine handshakes on net.Pipe.
// No network addresses, protocol hooks, or short production timers are needed.
type transferCase struct {
	writes       atomic.Int32
	cut          int
	short        bool
	delay        map[int]time.Duration
	failDeadline [2]int // per role, one-based SetDeadline call
}
type observedConn struct {
	net.Conn
	test      *transferCase
	start     time.Time
	deadlines []time.Duration
	readLimit int
	role      byte
}

var errSetDeadline = errors.New("test deadline failure")

func (c *observedConn) SetDeadline(at time.Time) error {
	var d time.Duration
	if !at.IsZero() {
		d = at.Sub(c.start)
	}
	c.deadlines = append(c.deadlines, d)
	if c.test.failDeadline[c.role] == len(c.deadlines) {
		return errSetDeadline
	}
	return c.Conn.SetDeadline(at)
}

func (c *observedConn) Read(p []byte) (int, error) {
	if c.readLimit > 0 {
		p = p[:min(len(p), c.readLimit)]
	}
	return c.Conn.Read(p)
}

func (c *observedConn) Write(p []byte) (int, error) {
	i := int(c.test.writes.Add(1))
	if d := c.test.delay[i]; d > 0 {
		time.Sleep(d)
	}
	if i == c.test.cut {
		n, err := c.Conn.Write(p[:len(p)-1])
		if err != nil || c.test.short {
			return n, err
		}
		return n, io.ErrUnexpectedEOF
	}
	return c.Conn.Write(p)
}

func (test *transferCase) run(t *testing.T, a, b Config, readLimit int) (result, result) {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	c := &observedConn{Conn: left, role: client, test: test, start: time.Now(), readLimit: readLimit}
	s := &observedConn{Conn: right, role: server, test: test, start: time.Now(), readLimit: readLimit}
	done := make(chan result, 1)
	go func() {
		session, e := Run(s, b)
		if e != nil {
			s.Close()
		}
		done <- result{session, e}
	}()
	session, e := Run(c, a)
	if e != nil {
		c.Close()
	}
	peer := <-done
	if e == nil && peer.e == nil {
		for _, conn := range []*observedConn{c, s} {
			if !slices.Equal(conn.deadlines, []time.Duration{30 * time.Second, 180 * time.Second, 0}) {
				t.Errorf("unexpected deadlines: %v", conn.deadlines)
			}
		}
	}
	return result{session, e}, peer
}

func expectAbort(t *testing.T, c, s result) {
	t.Helper()
	if c.e == nil || s.e == nil || c.s != nil || s.s != nil {
		t.Fatalf("incomplete handshake returned a session: client=%v server=%v", c.e, s.e)
	}
}

func transportCases(t *testing.T, a, b Config) {
	t.Run("fragmentation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Advance the virtual clock between the start and the transition to
			// stage C to distinguish an absolute deadline from a fresh 180s timeout.
			tc := &transferCase{delay: map[int]time.Duration{1: 29 * time.Second, 10: 150 * time.Second}}
			c, s := tc.run(t, a, b, 37)
			if c.e != nil || s.e != nil || tc.writes.Load() != 60 {
				t.Fatal(c.e, s.e, tc.writes.Load())
			}
			c.s.Clear()
			s.s.Clear()
		})
	})
	for _, v := range []struct {
		name  string
		phase int
		limit time.Duration
	}{
		{"preauth", 3, 30 * time.Second}, {"whole", 10, 180 * time.Second}, {"ready", 60, 180 * time.Second},
	} {
		t.Run("timeout-"+v.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				tc := &transferCase{delay: map[int]time.Duration{1: 10 * time.Second, v.phase: v.limit - 9*time.Second}}
				c, s := tc.run(t, a, b, 0)
				expectAbort(t, c, s)
				if !errors.Is(c.e, os.ErrDeadlineExceeded) && !errors.Is(s.e, os.ErrDeadlineExceeded) {
					t.Fatal(c.e, s.e)
				}
				if time.Since(start) != v.limit+time.Second {
					t.Fatal(time.Since(start))
				}
			})
		})
	}
	for role := range 2 {
		for call := 1; call <= 3; call++ {
			t.Run(fmt.Sprintf("deadline-error-%d-%d", role, call), func(t *testing.T) {
				tc := &transferCase{}
				tc.failDeadline[role] = call
				c, s := tc.run(t, a, b, 0)
				results := [2]result{c, s}
				local, peer := results[role], results[1-role]
				if local.s != nil || !errors.Is(local.e, errSetDeadline) {
					t.Fatalf("local session returned or wrong error: %v", local.e)
				}
				if call < 3 {
					expectAbort(t, c, s)
					return
				}
				// Clearing deadlines is local and follows the last confirmation.
				// The other endpoint may already have completed.
				if tc.writes.Load() != 60 {
					t.Fatalf("deadline cleared after %d writes", tc.writes.Load())
				}
				if peer.s != nil {
					peer.s.Clear()
				}
			})
		}
	}
	// M1..M18 plus 21 additional fragments for each large part.
	for n := 1; n <= 60; n++ {
		t.Run(fmt.Sprintf("cut-%02d", n), func(t *testing.T) {
			tc := &transferCase{cut: n}
			c, s := tc.run(t, a, b, 0)
			expectAbort(t, c, s)
			if int(tc.writes.Load()) != n {
				t.Fatalf("continued past interrupted write %d", n)
			}
			if !errors.Is(c.e, io.ErrUnexpectedEOF) && !errors.Is(s.e, io.ErrUnexpectedEOF) {
				t.Fatal(c.e, s.e)
			}
		})
	}
	for _, n := range []int{1, 2, 6, 8, 12, 34, 58, 59, 60} {
		t.Run(fmt.Sprintf("short-write-%02d", n), func(t *testing.T) {
			tc := &transferCase{cut: n, short: true}
			c, s := tc.run(t, a, b, 0)
			expectAbort(t, c, s)
			if !errors.Is(c.e, io.ErrShortWrite) && !errors.Is(s.e, io.ErrShortWrite) {
				t.Fatal(c.e, s.e)
			}
		})
	}
}

// A mix-up in any one of the five private slots of either test identity
// must prevent the application chains from being returned. The public
// fingerprints are unchanged, so this tests confirmation rather than M1.
func identityCases(t *testing.T, a, b Config) {
	offset := 0
	for i, kem := range suite.Static {
		end := offset + kem.Sizes().Private
		for role := byte(0); role < 2; role++ {
			t.Run(fmt.Sprintf("role-%d-%s", role, kem.Name()), func(t *testing.T) {
				pair := [2]Config{a, b}
				local := *pair[role].Local
				local.Private = slices.Clone(local.Private)
				defer local.Clear()
				copy(local.Private[offset:end], pair[1-role].Local.Private[offset:end])
				pair[role].Local = &local
				tc := &transferCase{}
				c, s := tc.run(t, pair[0], pair[1], 0)
				expectAbort(t, c, s)
				limit := int32(58) // M16
				if i < len(suite.Cheap) {
					limit = 8
				}
				if got := tc.writes.Load(); got != limit {
					t.Fatalf("last write %d, want %d: %v / %v", got, limit, c.e, s.e)
				}
			})
		}
		offset = end
	}
}

func TestConfirmationKeyLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		makeState := func(conn net.Conn, role byte) *state {
			h := &state{Config: Config{Role: role}, th: kdf.New(suite.Version), conn: conn}
			keys := bytes.Repeat([]byte{0x42}, 128)
			h.install(keys)
			if !bytes.Equal(keys, make([]byte, 128)) {
				t.Fatal("chain installation retained input")
			}
			return h
		}
		c, s := makeState(left, client), makeState(right, server)
		defer c.session.Clear()
		defer s.session.Clear()
		clientKeys := bytes.Repeat([]byte{0x55}, 256)
		serverKeys := bytes.Clone(clientKeys)
		done := make(chan error, 1)
		go func() { done <- c.confirm(16, "confirm", clientKeys) }()
		synctest.Wait() // M16 write is waiting for a reader.
		if !bytes.Equal(clientKeys[:128], make([]byte, 128)) || !bytes.Equal(clientKeys[128:], serverKeys[128:]) {
			t.Fatal("wrong confirmation material retained during I/O")
		}
		if err := s.confirm(16, "confirm", serverKeys); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(clientKeys, make([]byte, 256)) || !bytes.Equal(serverKeys, make([]byte, 256)) {
			t.Fatal("used confirmation keys remain")
		}
	})
}

func TestFragmentHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		go func() {
			c.Write([]byte{16}) // M8 must have exponent 9.
		}()
		h := state{Config: Config{Role: server}, conn: s, th: kdf.New(suite.Version)}
		h.install(make([]byte, 128))
		defer h.session.Clear()
		start := time.Now()
		if _, err := h.transfer(8, client, 128, nil); err == nil || time.Since(start) != 0 {
			t.Fatal(err, time.Since(start))
		}
	})
}
