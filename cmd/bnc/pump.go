package main

import (
	"errors"
	"io"
	"net"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/record"
)

type result struct {
	code int
	err  error
}

func network(e error) result {
	switch {
	case e == nil:
		return result{}
	case errors.Is(e, record.ErrInvalid):
		return result{3, e}
	case errors.Is(e, record.ErrTruncated):
		return result{4, e}
	default:
		return result{5, e}
	}
}

func send(w io.Writer, tx *record.Chain, in io.Reader) result {
	defer tx.Clear()
	buf := make([]byte, record.MaxPayload)
	defer clear(buf)
	for {
		n, e := in.Read(buf)
		if n > 0 {
			err := tx.Write(w, record.Data, buf[:n])
			clear(buf[:n]) // The next stdin read can block indefinitely.
			if err != nil {
				return network(err)
			}
		}
		if e == io.EOF {
			return network(tx.Write(w, record.End, nil))
		}
		if e != nil {
			return result{1, e}
		}
	}
}

func receive(r io.Reader, rx *record.Chain, out io.Writer) result {
	defer rx.Clear()
	for {
		k, b, e := rx.Read(r)
		if e != nil {
			return network(e)
		}
		switch k {
		case record.End:
			return result{}
		case record.Data:
			n, err := out.Write(b)
			clear(b)
			if err != nil {
				return result{1, err}
			}
			if n != len(b) {
				return result{1, io.ErrShortWrite}
			}
		default:
			clear(b)
			return network(record.ErrInvalid)
		}
	}
}

// Each goroutine owns its chain. An error is terminal for this one-session
// process. Do not wait for a blocked terminal or pipe on the other side.
func pump(conn net.Conn, s *handshake.Session, in io.Reader, out io.Writer) (int, error) {
	done := make(chan result, 2)
	go func() { done <- send(conn, s.Send, in) }()
	go func() { done <- receive(conn, s.Receive, out) }()
	for range 2 {
		r := <-done
		if r.err != nil {
			conn.Close()
			return r.code, r.err
		}
	}
	return 0, nil
}
