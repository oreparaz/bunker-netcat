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
	for {
		k, b, e := rx.Read(r)
		if e != nil {
			return network(e)
		}
		switch k {
		case record.End:
			// A backend may wait for EOF before producing its response.
			// Keep the read half open and reserve the wire for the final ACKs.
			if tcp, ok := out.(*net.TCPConn); ok {
				return network(tcp.CloseWrite())
			}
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

// Each worker returns its chain to pump. On failure, don't wait for a
// blocked terminal or pipe. The outstanding worker still owns its chain.
func pump(conn net.Conn, s *handshake.Session, in io.Reader, out io.Writer) (int, error) {
	type finished struct {
		chain *record.Chain
		result
	}
	done := make(chan finished)
	stop := make(chan struct{})
	defer close(stop)
	handoff := func(c *record.Chain, r result) {
		select {
		case done <- finished{c, r}:
		case <-stop:
			c.Clear()
		}
	}
	go func() { handoff(s.Send, send(conn, s.Send, in)) }()
	go func() { handoff(s.Receive, receive(conn, s.Receive, out)) }()
	for range 2 {
		r := <-done
		defer r.chain.Clear()
		if r.err != nil {
			conn.Close()
			return r.code, r.err
		}
	}
	r := network(s.Finish(conn))
	return r.code, r.err
}
