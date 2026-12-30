package record

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestRecordDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := net.Pipe()
		defer r.Close()
		defer w.Close()
		tx, rx := chain(), chain()
		go func() {
			for range 2 {
				time.Sleep(time.Hour)
				if err := tx.Write(w, Data, []byte{1}); err != nil {
					return
				}
			}
			w.Write([]byte{8})
			time.Sleep(119 * time.Second)
			w.Write([]byte{0})
		}()
		for range 2 {
			if k, p, err := rx.Read(r); err != nil || k != Data || !bytes.Equal(p, []byte{1}) {
				t.Fatal(k, p, err)
			}
		}
		start := time.Now()
		if _, p, err := rx.Read(r); !errors.Is(err, os.ErrDeadlineExceeded) || p != nil || !rx.closed || time.Since(start) != 120*time.Second {
			t.Fatal(err, time.Since(start))
		}
	})
}

type deadlineReader struct {
	net.Conn
	*bytes.Reader
	calls, fail int
}

func (r *deadlineReader) Read(b []byte) (int, error) { return r.Reader.Read(b) }
func (r *deadlineReader) SetReadDeadline(at time.Time) error {
	r.calls++
	if r.calls == r.fail {
		return io.ErrClosedPipe
	}
	return nil
}

func TestDeadlineErrors(t *testing.T) {
	var wire bytes.Buffer
	if err := chain().Write(&wire, Data, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []int{1, 2} {
		r := &deadlineReader{Reader: bytes.NewReader(wire.Bytes()), fail: fail}
		rx := chain()
		if _, p, err := rx.Read(r); err != io.ErrClosedPipe || p != nil || !rx.closed || r.calls != fail {
			t.Fatal(fail, err, r.calls)
		}
	}
}
