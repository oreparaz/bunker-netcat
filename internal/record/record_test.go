package record

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"
	"testing/iotest"
)

func chain() *Chain { return New(make([]byte, 64), 0) }
func TestSizesAndRatchet(t *testing.T) {
	tx, rx := chain(), chain()
	var b bytes.Buffer
	for e := 8; e <= 16; e++ {
		for _, n := range []int{max(1, (1<<(e-1))-overhead+1), (1 << e) - overhead} {
			p := bytes.Repeat([]byte{byte(n)}, n)
			before := tx.ck
			if err := tx.Write(&b, Data, p); err != nil {
				t.Fatal(err)
			}
			if b.Len() != 1<<e || tx.ck == before {
				t.Fatal(n, b.Len())
			}
			k, got, err := rx.Read(iotest.OneByteReader(&b))
			if err != nil || k != Data || !bytes.Equal(got, p) || rx.ck != tx.ck {
				t.Fatal(n, err)
			}
		}
	}
	if err := tx.Write(&b, End, nil); err != nil {
		t.Fatal(err)
	}
	if k, p, err := rx.Read(&b); err != nil || k != End || len(p) != 0 {
		t.Fatal(err)
	}
	if tx.Write(&b, Ack, nil) != nil {
		t.Fatal("ACK write")
	}
	if k, p, err := rx.Read(&b); err != nil || k != Ack || len(p) != 0 {
		t.Fatal("ACK read", err)
	}
	if tx.Write(&b, Data, []byte{1}) == nil || rx.ck != [64]byte{} {
		t.Fatal("after EOF")
	}
	if _, _, e := rx.Read(&b); e != ErrInvalid {
		t.Fatal(e)
	}
}

func TestMalformed(t *testing.T) {
	var b bytes.Buffer
	if e := chain().Write(&b, Data, []byte("test")); e != nil {
		t.Fatal(e)
	}
	wire := b.Bytes()
	for i := range wire {
		if _, p, e := chain().Read(bytes.NewReader(wire[:i])); e != ErrTruncated || p != nil {
			t.Fatal(i, e)
		}
		wire[i] ^= 1
		c := chain()
		if _, p, e := c.Read(bytes.NewReader(wire)); e == nil || p != nil || !c.closed {
			t.Fatal(i, e)
		}
		wire[i] ^= 1
	}
	for _, c := range []*Chain{New(make([]byte, 64), 1), chain()} {
		if c.direction == 0 {
			c.counter = 1
		}
		if _, _, e := c.Read(bytes.NewReader(wire)); e != ErrInvalid {
			t.Fatal(e)
		}
	}
	for _, e := range []byte{0, 7, 17, 255} {
		if _, _, err := chain().Read(bytes.NewReader([]byte{e})); err != ErrInvalid {
			t.Fatal(e)
		}
	}
	for _, p := range [][]byte{{Data, 0, 0}, {Data, 0, 125}, {End, 0, 1}, {4, 0, 0}, {Ack, 0, 1}, {End, 0, 0, 1}} {
		body := make([]byte, 127)
		copy(body, p)
		if _, _, err := decode(8, body); err == nil {
			t.Fatal(p)
		}
	}
	c := chain()
	c.counter = math.MaxUint64
	if c.Write(io.Discard, End, nil) == nil {
		t.Fatal("counter wrapped")
	}
	if chain().Write(io.Discard, Data, make([]byte, MaxPayload+1)) == nil {
		t.Fatal("oversized data")
	}
	if _, _, e := chain().Read(iotest.ErrReader(io.ErrClosedPipe)); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal(e)
	}
}

func FuzzWire(f *testing.F) {
	var b bytes.Buffer
	chain().Write(&b, Data, []byte("test"))
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, wire []byte) {
		k, p, e := chain().Read(bytes.NewReader(wire))
		if e == nil && !valid(k, len(p)) {
			t.Fatal(k, len(p))
		}
	})
}

func FuzzPlaintext(f *testing.F) {
	f.Add(byte(8), make([]byte, 127))
	f.Fuzz(func(t *testing.T, e byte, b []byte) {
		k, p, err := decode(e, b)
		if err == nil && (!valid(k, len(p)) || exponent(len(p)) != e) {
			t.Fatal(k, len(p))
		}
	})
}
