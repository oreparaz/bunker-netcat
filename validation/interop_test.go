package validation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"testing/cryptotest"
	"time"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/record"
)

// The two pipes implement net.Conn with real I/O deadlines and EOF on child exit.
type peerPipe struct{ r, w *os.File }

func (p peerPipe) Read(b []byte) (int, error)         { return p.r.Read(b) }
func (p peerPipe) Write(b []byte) (int, error)        { return p.w.Write(b) }
func (p peerPipe) LocalAddr() net.Addr                { return &net.UnixAddr{Name: "go"} }
func (p peerPipe) RemoteAddr() net.Addr               { return &net.UnixAddr{Name: "fixture"} }
func (p peerPipe) Close() error                       { return errors.Join(p.w.Close(), p.r.Close()) }
func (p peerPipe) SetReadDeadline(d time.Time) error  { return p.r.SetReadDeadline(d) }
func (p peerPipe) SetWriteDeadline(d time.Time) error { return p.w.SetWriteDeadline(d) }
func (p peerPipe) SetDeadline(d time.Time) error {
	return errors.Join(p.SetReadDeadline(d), p.SetWriteDeadline(d))
}

// The Python peer runs a fixed conformance script across anonymous pipes.
// The only out-of-band data passed to the fixture is a public fingerprint.
func TestIndependentPeer(t *testing.T) {
	python := os.Getenv("BNC_REFERENCE_PYTHON")
	if testing.Short() || python == "" {
		t.Skip("set BNC_REFERENCE_PYTHON to run complete interoperability checks")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "interop.py")
	cmd.Stderr = os.Stderr
	in, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer w.Close()
	r, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer out.Close()
	c := peerPipe{r: r, w: w}
	cmd.Stdin, cmd.Stdout = in, out
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	defer func() {
		c.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	cryptotest.SetGlobalRandom(t, 42)
	local, err := keyfile.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Clear()
	fp := keyfile.Hash(local.Small)
	if _, err = c.Write(fp[:]); err != nil {
		t.Fatal(err)
	}
	var peer keyfile.Fingerprint
	if _, err = io.ReadFull(c, peer[:]); err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, 65)
	for i := range psk {
		psk[i] = byte(i)
	}
	for _, secret := range [][]byte{nil, psk} {
		for role := byte(0); role < 2; role++ {
			name := fmt.Sprintf("go-role-%d-psk-%d", role, len(secret))
			t.Log(name)
			cfg := handshake.Config{Role: role, Local: local, Peer: peer, PSK: secret}
			session, e := handshake.Run(c, cfg)
			if e != nil {
				t.Fatalf("%s: %v", name, e)
			}
			if e = c.SetDeadline(time.Now().Add(30 * time.Second)); e != nil {
				t.Fatal(e)
			}
			for sender := byte(0); sender < 2; sender++ {
				for i, size := range []int{1, 124, 125, 65404, 0} {
					kind := record.Data
					if size == 0 {
						kind = record.End
					}
					p := bytes.Repeat([]byte{sender*16 + byte(i)}, size)
					if sender == role {
						if err = session.Send.Write(c, kind, p); err != nil {
							t.Fatal(err)
						}
					} else {
						k, b, e := session.Receive.Read(c)
						if e != nil || k != kind || !bytes.Equal(b, p) {
							t.Fatalf("%s record %d: %v", name, i, e)
						}
					}
				}
			}
			if err := session.Finish(c); err != nil {
				t.Fatalf("%s receipts: %v", name, err)
			}
			session.Clear()
		}
	}
}
