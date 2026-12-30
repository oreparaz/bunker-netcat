package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/record"
	"bunker-netcat/internal/suite"
)

func startPump(conn net.Conn, session *handshake.Session, input []byte, output io.Writer) <-chan result {
	done := make(chan result, 1)
	go func() {
		code, err := pump(conn, session, bytes.NewReader(input), output)
		if err != nil {
			conn.Close()
		}
		done <- result{code, err}
	}()
	return done
}

// Model TCP buffering the entire small transfer before the receiver can
// finish its first output write. The reverse stream has already ended.
func TestWaitForOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		done := startPump(c, pair(), []byte("file"), io.Discard)
		if err := pair().Receive.Write(s, record.End, nil); err != nil {
			t.Fatal(err)
		}
		var queued [512]byte
		if _, err := io.ReadFull(s, queued[:]); err != nil {
			t.Fatal(err)
		}
		screen, out := io.Pipe()
		defer screen.Close()
		received := make(chan result, 1)
		go func() { received <- receive(bytes.NewReader(queued[:]), pair().Send, out) }()
		synctest.Wait()
		select {
		case r := <-done:
			t.Fatalf("sender returned while output blocked: %+v", r)
		default:
		}
		prefix := make([]byte, 2)
		if _, err := io.ReadFull(screen, prefix); err != nil || string(prefix) != "fi" {
			t.Fatal(prefix, err)
		}
		screen.Close()
		if r := <-received; r.code != 1 {
			t.Fatal(r)
		}
		s.Close()
		if r := <-done; r.code == 0 || r.err == nil {
			t.Fatal(r)
		}
	})
}

func TestDuplexCompletion(t *testing.T) {
	for _, sizes := range [][2]int{{0, 0}, {0, 1}, {125, 0}, {124, 125}, {65404, 65405}, {1, 3*65404 + 1}} {
		t.Run(fmt.Sprint(sizes), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := net.Pipe()
				defer c.Close()
				defer s.Close()
				server := pair()
				server.Role = suite.Server
				server.Send, server.Receive = server.Receive, server.Send
				left, right := bytes.Repeat([]byte{7}, sizes[0]), bytes.Repeat([]byte{8}, sizes[1])
				var a, b bytes.Buffer
				x := startPump(c, pair(), left, &a)
				y := startPump(s, server, right, &b)
				if r, q := <-x, <-y; r != (result{}) || q != (result{}) || !bytes.Equal(a.Bytes(), right) || !bytes.Equal(b.Bytes(), left) {
					t.Fatal(r, q, a.Len(), b.Len())
				}
			})
		})
	}
}

// Truncate a receipt on its way to the other endpoint. With a lost last
// receipt the server can have a successful local write while the client fails.
type cutReceipt struct {
	net.Conn
	writes int
	lost   bool
}

func (c *cutReceipt) Write(b []byte) (int, error) {
	c.writes++
	if c.writes != 2 {
		return c.Conn.Write(b)
	} // empty stream, END then ACK
	if c.lost {
		return len(b), nil
	}
	return c.Conn.Write(b[:len(b)-1])
}

func TestInterruptedReceipt(t *testing.T) {
	for _, role := range []byte{suite.Client, suite.Server} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("role-%d-lost-%t", role, lost), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := net.Pipe()
					defer c.Close()
					defer s.Close()
					server := pair()
					server.Role = suite.Server
					server.Send, server.Receive = server.Receive, server.Send
					conns := [2]net.Conn{c, s}
					conns[role] = &cutReceipt{Conn: conns[role], lost: lost}
					x := startPump(conns[0], pair(), nil, io.Discard)
					y := startPump(conns[1], server, nil, io.Discard)
					// A silently discarded client receipt is indistinguishable from
					// an idle network until the transport reports disconnection.
					if lost && role == suite.Client {
						synctest.Wait()
						c.Close()
					}
					if lost && role == suite.Server {
						if r := <-y; r.code != 0 {
							t.Fatal(r)
						}
						s.Close()
						if a := <-x; a.code != 4 {
							t.Fatal(a)
						}
						return
					}
					a, b := <-x, <-y
					if a.code == 0 || b.code == 0 {
						t.Fatal(a, b)
					}
				})
			})
		}
	}
}
