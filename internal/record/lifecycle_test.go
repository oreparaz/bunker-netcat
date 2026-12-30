package record

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"testing"
)

// Independently compute the minimum allowed power of two. This checks size
// arithmetic at every input length without allocating a record per length.
func TestAllPayloadLengths(t *testing.T) {
	var buf [65536]byte
	for n := 0; n <= 65404; n++ {
		e := byte(8)
		for (1 << e) < n+132 {
			e++
		}
		if got := exponent(n); got != e {
			t.Fatalf("length %d: exponent %d, expected %d", n, got, e)
		}
		kind := Data
		if n == 0 {
			kind = End
		}
		buf[0] = kind
		binary.BigEndian.PutUint16(buf[1:3], uint16(n))
		k, b, err := decode(e, buf[:(1<<e)-129])
		if err != nil || k != kind || len(b) != n {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}

func TestChainLifetime(t *testing.T) {
	tx, rx := chain(), chain()
	tx.counter = math.MaxUint64 - 1
	rx.counter = tx.counter
	var wire bytes.Buffer
	if err := tx.Write(&wire, Data, []byte{42}); err != nil {
		t.Fatal(err)
	}
	if _, p, e := rx.Read(&wire); e != nil || !bytes.Equal(p, []byte{42}) {
		t.Fatal(e)
	}
	if e := tx.Write(&wire, End, nil); e != ErrInvalid || wire.Len() != 0 {
		t.Fatal(e)
	}
	if _, _, e := rx.Read(&wire); e != ErrInvalid {
		t.Fatal(e)
	}
	for _, c := range []*Chain{tx, rx} {
		if !c.closed || c.ck != [64]byte{} || c.counter != math.MaxUint64 {
			t.Fatal("chain not retired")
		}
		if e := c.Write(io.Discard, Data, []byte("retry")); e != ErrInvalid {
			t.Fatal("chain revived")
		}
	}
}

func TestLongStream(t *testing.T) {
	if testing.Short() {
		t.Skip("long stream")
	}
	tx, rx := chain(), chain()
	var wire bytes.Buffer
	var msg [8]byte
	for i := 0; i < 65537; i++ {
		binary.BigEndian.PutUint64(msg[:], uint64(i))
		if e := tx.Write(&wire, Data, msg[:]); e != nil {
			t.Fatal(e)
		}
		k, p, e := rx.Read(&wire)
		if e != nil || k != Data || !bytes.Equal(msg[:], p) || rx.ck != tx.ck || wire.Len() != 0 {
			t.Fatalf("record %d: %v", i, e)
		}
	}
	if e := tx.Write(&wire, End, nil); e != nil {
		t.Fatal(e)
	}
	if k, _, e := rx.Read(&wire); e != nil || k != End {
		t.Fatal(k, e)
	}
	if tx.counter != 65538 || rx.counter != tx.counter || tx.ck != [64]byte{} || rx.ck != [64]byte{} {
		t.Fatal("incorrect end state")
	}
}

type endWriter struct {
	t   *testing.T
	tx  *Chain
	err error
}

func (w endWriter) Write(p []byte) (int, error) {
	if !w.tx.closed || w.tx.ck != [64]byte{} {
		w.t.Fatal("chain retained while writing the end record")
	}
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

func TestRetireBeforeEndWrite(t *testing.T) {
	for _, err := range []error{nil, io.ErrClosedPipe} {
		tx := New(bytes.Repeat([]byte{0x5a}, 64), 0)
		if e := tx.Write(endWriter{t, tx, err}, End, nil); e != err {
			t.Fatal(e)
		}
		if tx.Write(io.Discard, Data, []byte{1}) != ErrInvalid {
			t.Fatal("retired chain allowed another record")
		}
	}
}
