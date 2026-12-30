package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/record"
)

func TestArguments(t *testing.T) {
	fp := keyfile.Hash(nil).String()
	for _, c := range []struct{ args, command, addr string }{
		{"keygen -o id", "keygen", ""},
		{"keygen --psk -o secret", "psk", ""},
		{"keygen -o secret --psk", "psk", ""},
		{"fingerprint id", "fingerprint", ""},
		{"-l 123 --key id --peer " + fp, "listen", ":123"},
		{"--peer " + fp + " -l [::1]:22 --psk secret --key id", "listen", "[::1]:22"},
		{"::1 123 --key id --peer " + fp, "connect", "[::1]:123"},
		{"--peer " + fp + " [::1] --key id 123", "connect", "[::1]:123"},
		{"localhost 65535 --key id --peer " + fp + " --psk secret", "connect", "localhost:65535"},
	} {
		o, e := parse(strings.Fields(c.args))
		if e != nil || o.command != c.command || o.addr != c.addr {
			t.Error(c.args, o, e)
		}
	}
	opts := " --key id --peer " + fp
	for _, a := range []string{
		"", "--foo", "-l", "keygen", "keygen -o x -o y", "keygen -o id --coins x", "fingerprint", "fingerprint x y",
		"host 1 --key x", "host 1 --peer " + fp, "-l 1 --peer invalid --key a", "keygen --psk x -o id",
		"host 0" + opts, "host 65536" + opts, "host http" + opts, "-l 127.0.0.1" + opts, "-l x:bad" + opts,
		"host 1 --key a" + opts, "host 1 --psk" + opts, "[bad 1" + opts,
	} {
		if _, e := parse(strings.Fields(a)); e == nil {
			t.Errorf("accepted %q", a)
		}
	}
}

func pair() *handshake.Session {
	return &handshake.Session{Send: record.New(make([]byte, 64), 0), Receive: record.New(make([]byte, 64), 1)}
}

func TestStream(t *testing.T) {
	for _, n := range []int{0, 1, 124, 125, 65403, 65404, 65405, 1 << 20} {
		p := bytes.Repeat([]byte{0xff}, n)
		var wire, out bytes.Buffer
		if r := send(&wire, pair().Send, iotest.DataErrReader(bytes.NewReader(p))); r.err != nil {
			t.Fatal(r)
		}
		if r := receive(&wire, pair().Send, &out); r.err != nil || !bytes.Equal(out.Bytes(), p) || wire.Len() != 0 {
			t.Fatal(n, r)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestExitCodes(t *testing.T) {
	var b bytes.Buffer
	if e := pair().Send.Write(&b, record.Data, []byte("x")); e != nil {
		t.Fatal(e)
	}
	wire := b.Bytes()
	if r := receive(bytes.NewReader(wire), pair().Send, io.Discard); r.code != 4 {
		t.Fatal(r)
	}
	if r := receive(bytes.NewReader(wire), pair().Send, brokenWriter{}); r.code != 1 {
		t.Fatal(r)
	}
	if r := send(io.Discard, pair().Send, iotest.ErrReader(io.ErrClosedPipe)); r.code != 1 {
		t.Fatal(r)
	}
	if r := send(brokenWriter{}, pair().Send, strings.NewReader("x")); r.code != 5 {
		t.Fatal(r)
	}
	wire[len(wire)-1] ^= 1
	var out bytes.Buffer
	if r := receive(bytes.NewReader(wire), pair().Send, &out); r.code != 3 || out.Len() != 0 {
		t.Fatal(r)
	}
	b.Reset()
	if e := pair().Send.Write(&b, record.Handshake, []byte("x")); e != nil {
		t.Fatal(e)
	}
	if r := receive(&b, pair().Send, io.Discard); r.code != 3 {
		t.Fatal(r)
	}
}

func TestFatalWhileStdinBlocked(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	in, w := io.Pipe()
	defer w.Close()
	defer in.Close()
	done := make(chan result, 1)
	go func() { code, e := pump(a, pair(), in, io.Discard); done <- result{code, e} }()
	if _, e := b.Write([]byte{17}); e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-done:
		if r.code != 3 || !errors.Is(r.err, record.ErrInvalid) {
			t.Fatal(r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked on stdin")
	}
}

func FuzzArguments(f *testing.F) {
	f.Add("host 123 --key x --peer " + keyfile.Hash(nil).String())
	f.Add("keygen --psk -o x")
	f.Fuzz(func(t *testing.T, s string) {
		o, e := parse(strings.Fields(s))
		if e == nil && (o.command == "listen" || o.command == "connect") {
			if _, _, err := net.SplitHostPort(o.addr); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestTCPRecordErrors(t *testing.T) {
	for _, want := range []int{3, 4} {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		c, e := net.Dial("tcp", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		s, e := l.Accept()
		if e != nil {
			t.Fatal(e)
		}
		l.Close()
		s.SetDeadline(time.Now().Add(3 * time.Second))
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var wire, out bytes.Buffer
		if e = pair().Send.Write(&wire, record.Data, []byte("message")); e != nil {
			t.Fatal(e)
		}
		if want == 3 {
			wire.Bytes()[12] ^= 1
		}
		if _, e = c.Write(wire.Bytes()); e != nil {
			t.Fatal(e)
		}
		c.Close()
		r := receive(s, pair().Send, &out)
		s.Close()
		if r.code != want || want == 3 && out.Len() != 0 || want == 4 && out.String() != "message" {
			t.Fatal(want, r, out.String())
		}
	}
}

func TestRejectedArguments(t *testing.T) {
	fp := keyfile.Hash(nil).String()
	for _, args := range [][]string{
		{"host", "1", "--key", "id", "--peer", fp, "--psk", ""},
		{"host", "1", "--key", "id", "--peer", fp, "--psk", "one", "--psk", "two"},
		{"host", "1", "--key", "id", "--peer", fp, "--peer", fp},
		{"-l", "-l", "1", "--key", "id", "--peer", fp},
		{"keygen", "-o", ""},
		{"keygen", "--psk", "--psk", "-o", "id"},
		{"fingerprint", "--unknown"},
	} {
		if _, err := parse(args); err == nil {
			t.Error("accepted", args)
		}
	}
}
