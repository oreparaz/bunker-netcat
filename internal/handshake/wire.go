package handshake

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"bunker-netcat/internal/record"
)

// transfer is the only handshake I/O path. Both roles supply the same message
// number, sender and expected length. Only the sender supplies a body.
func (h *state) transfer(number, from byte, size int, out []byte) ([]byte, error) {
	h.number = number
	send := h.Role == from
	body := out
	if !send {
		body = make([]byte, size)
	}
	if len(body) != size {
		return nil, fmt.Errorf("internal message length %d, expected %d", len(body), size)
	}
	if number <= 4 {
		if send {
			n, err := h.conn.Write(body)
			if err != nil {
				return nil, err
			}
			if n != size {
				return nil, io.ErrShortWrite
			}
		} else if _, err := io.ReadFull(h.conn, body); err != nil {
			return nil, err
		}
	} else {
		for rest := body; len(rest) > 0; {
			n := min(record.MaxPayload, len(rest))
			if send {
				if err := h.session.Send.Write(h.conn, record.Handshake, rest[:n]); err != nil {
					return nil, err
				}
			} else {
				kind, b, err := h.session.Receive.Read(h.conn)
				if err != nil {
					return nil, err
				}
				if kind != record.Handshake || len(b) != n {
					clear(b)
					return nil, errors.New("unexpected handshake fragment")
				}
				copy(rest[:n], b)
				clear(b)
			}
			rest = rest[n:]
		}
	}
	h.th.Add(binary.BigEndian.AppendUint64([]byte{from, number}, uint64(size)), body)
	return body, nil
}
