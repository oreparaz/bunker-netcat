package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/record"
	"bunker-netcat/internal/suite"
)

// Prefix oracle: release exactly the payload of the completed records, and
// accept only the complete stream including the last byte of the END tag.
func TestDeliveryPrefixes(t *testing.T) {
	var wire, data bytes.Buffer
	tx := pair().Send
	expected := map[int]int{0: 0}
	for i, n := range []int{1, 124, 125, 381, 0} {
		kind := record.Data
		if n == 0 {
			kind = record.End
		}
		payload := bytes.Repeat([]byte{byte(i + 1)}, n)
		if e := tx.Write(&wire, kind, payload); e != nil {
			t.Fatal(e)
		}
		data.Write(payload)
		expected[wire.Len()] = data.Len()
	}
	released := 0
	for n := 0; n <= wire.Len(); n++ {
		if size, ok := expected[n]; ok {
			released = size
		}
		var out bytes.Buffer
		got := receive(bytes.NewReader(wire.Bytes()[:n]), pair().Send, &out)
		if !bytes.Equal(out.Bytes(), data.Bytes()[:released]) {
			t.Fatalf("prefix %d delivered %d bytes, want %d", n, out.Len(), released)
		}
		if n == wire.Len() {
			if got.code != 0 || got.err != nil {
				t.Fatal(got)
			}
		} else if got.code != 4 || !errors.Is(got.err, record.ErrTruncated) {
			t.Fatal(n, got)
		}
	}
}

func TestOrderedDelivery(t *testing.T) {
	// Two data frames and an end, each 256 bytes. Enumerate every delivery
	// sequence of length 0..3, including missing, repeated and reordered frames.
	tx := pair().Send
	var frames [3]bytes.Buffer
	for i := range frames {
		kind, payload := record.Data, []byte{byte('a' + i)}
		if i == 2 {
			kind, payload = record.End, nil
		}
		if e := tx.Write(&frames[i], kind, payload); e != nil {
			t.Fatal(e)
		}
	}
	for length := 0; length <= 3; length++ {
		permutations := 1
		for range length {
			permutations *= 3
		}
		for index := range permutations {
			var wire, out bytes.Buffer
			digits := index
			matched := 0
			for pos := range length {
				k := digits % 3
				digits /= 3
				wire.Write(frames[k].Bytes())
				if matched == pos && k == pos {
					matched++
				}
			}
			r := receive(&wire, pair().Send, &out)
			want := 3
			if matched == length {
				want = 4
			}
			if matched == 3 {
				want = 0
			}
			if r.code != want || out.String() != "ab"[:min(matched, 2)] {
				t.Fatalf("length %d sequence %d: %v, delivered %q", length, index, r, out.String())
			}
		}
	}
}

type shortOutput struct{}

func (shortOutput) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestShortOutput(t *testing.T) {
	var b bytes.Buffer
	if r := send(&b, pair().Send, bytes.NewReader([]byte("abc"))); r.err != nil {
		t.Fatal(r)
	}
	r := receive(&b, pair().Send, shortOutput{})
	if r.code != 1 || !errors.Is(r.err, io.ErrShortWrite) {
		t.Fatal(r)
	}
}

// Model a queue of failed accepts at the handshake boundary. These use
// in-memory streams and virtual time, with no listening socket.
type scriptedListener struct {
	remaining, closed int
	current           *attempt
}
type attempt struct {
	net.Conn
	owner  *scriptedListener
	writes int
}

func (a *attempt) Close() error                { a.owner.closed++; return a.Conn.Close() }
func (a *attempt) Write(b []byte) (int, error) { a.writes++; return a.Conn.Write(b) }
func (l *scriptedListener) Close() error       { return nil }
func (l *scriptedListener) Addr() net.Addr     { return &net.TCPAddr{} }
func (l *scriptedListener) Accept() (net.Conn, error) {
	if l.current != nil && l.current.writes != 0 {
		return nil, fmt.Errorf("unexpected reply to incomplete greeting")
	}
	if l.remaining == 0 {
		return nil, net.ErrClosed
	}
	l.remaining--
	a, b := net.Pipe()
	l.current = &attempt{Conn: a, owner: l}
	partial := l.remaining % 168
	go func() {
		defer b.Close()
		if partial > 0 {
			b.Write(make([]byte, partial))
		} else {
			time.Sleep(31 * time.Second)
		}
	}()
	return l.current, nil
}

func TestListenerLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const attempts = 336
		l := &scriptedListener{remaining: attempts}
		cfg := handshake.Config{Role: suite.Server, Local: &keyfile.Identity{}}
		var out, diag bytes.Buffer
		in := bytes.NewReader([]byte("input"))
		start := time.Now()
		code, err := serve(l, cfg, in, &out, &diag)
		if code != 5 || !errors.Is(err, net.ErrClosed) || l.closed != attempts || l.remaining != 0 {
			t.Fatal(code, err, l.closed)
		}
		if out.Len() != 0 || in.Len() != 5 || bytes.Count(diag.Bytes(), []byte("handshake M1")) != attempts {
			t.Fatal("stream used before handshake")
		}
		if elapsed := time.Since(start); elapsed != 60*time.Second {
			t.Fatal(elapsed)
		}
		// Let the last synthetic remote finish its sleep.
		time.Sleep(2 * time.Second)
	})
}

// A terminal can stay open while waiting for a reply. Exercise both orders
// of EOF, with one final response after the first half-close.
func TestInteractivePump(t *testing.T) {
	for _, localFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("local-EOF-first-%t", localFirst), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, peer := net.Pipe()
				defer local.Close()
				defer peer.Close()
				in, keyboard := io.Pipe()
				defer keyboard.Close()
				screen, out := io.Pipe()
				defer screen.Close()
				done := make(chan result, 1)
				go func() {
					code, err := pump(local, pair(), in, out)
					done <- result{code, err}
				}()
				reader, writer := pair().Send, pair().Receive
				input := func(text string) {
					t.Helper()
					want := record.Data
					if text == "" {
						keyboard.Close()
						want = record.End
					} else if _, err := io.WriteString(keyboard, text); err != nil {
						t.Fatal(err)
					}
					kind, got, err := reader.Read(peer)
					if err != nil || kind != want || string(got) != text {
						t.Fatal(kind, string(got), err)
					}
				}
				reply := func(text string) {
					t.Helper()
					kind := record.Data
					if text == "" {
						kind = record.End
					}
					if err := writer.Write(peer, kind, []byte(text)); err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(text))
					if _, err := io.ReadFull(screen, got); err != nil || string(got) != text {
						t.Fatal(string(got), err)
					}
				}
				input("request")
				reply("response")
				first, last := input, reply
				if !localFirst {
					first, last = reply, input
				}
				first("")
				synctest.Wait()
				select {
				case r := <-done:
					t.Fatalf("returned at first EOF: %+v", r)
				default:
				}
				last("final\x00bytes")
				last("")
				if k, _, err := reader.Read(peer); err != nil || k != record.Ack {
					t.Fatal(k, err)
				}
				if err := writer.Write(peer, record.Ack, nil); err != nil {
					t.Fatal(err)
				}
				if r := <-done; r.err != nil || r.code != 0 {
					t.Fatal(r)
				}
			})
		})
	}
}

type partialInput struct{}

func (partialInput) Read(p []byte) (int, error) {
	return copy(p, "last bytes"), io.ErrUnexpectedEOF
}

func TestInputErrorAfterData(t *testing.T) {
	var wire, out bytes.Buffer
	r := send(&wire, pair().Send, partialInput{})
	if r.code != 1 || !errors.Is(r.err, io.ErrUnexpectedEOF) {
		t.Fatal(r)
	}
	// An input failure must never manufacture a successful authenticated EOF.
	r = receive(&wire, pair().Send, &out)
	if r.code != 4 || !errors.Is(r.err, record.ErrTruncated) || out.String() != "last bytes" {
		t.Fatal(r, out.String())
	}
}

func TestFatalWhileStdoutBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		defer local.Close()
		defer peer.Close()
		in, keyboard := io.Pipe()
		defer keyboard.Close()
		screen, out := io.Pipe()
		defer screen.Close()
		done := make(chan result, 1)
		go func() {
			code, err := pump(local, pair(), in, out)
			done <- result{code, err}
		}()
		if err := pair().Receive.Write(peer, record.Data, []byte("output")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // stdout has no reader
		keyboard.CloseWithError(io.ErrClosedPipe)
		if r := <-done; r.code != 1 || !errors.Is(r.err, io.ErrClosedPipe) {
			t.Fatal(r)
		}
		// Release the remaining writer as process exit would in the CLI.
		screen.Close()
	})
}

// Observe the buffer only during each Read, without retaining a reference.
type interactiveSource struct {
	t     *testing.T
	reads int
}

func (in *interactiveSource) Read(b []byte) (int, error) {
	for _, x := range b {
		if x != 0 {
			in.t.Fatal("previous plaintext still present before a new read")
		}
	}
	in.reads++
	switch in.reads {
	case 1:
		for i := range b {
			b[i] = 0x5a
		}
		return len(b), nil
	case 2:
		return copy(b, "next"), nil
	default:
		return 0, io.EOF
	}
}

func TestSendRetiresInput(t *testing.T) {
	var wire, out bytes.Buffer
	in := &interactiveSource{t: t}
	if r := send(&wire, pair().Send, in); r.err != nil || in.reads != 3 {
		t.Fatal(r, in.reads)
	}
	want := append(bytes.Repeat([]byte{0x5a}, record.MaxPayload), "next"...)
	if r := receive(&wire, pair().Send, &out); r.err != nil || !bytes.Equal(out.Bytes(), want) {
		t.Fatal(r)
	}
}
