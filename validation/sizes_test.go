//go:build extended

package validation

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	"bunker-netcat/internal/record"
)

// Both sides process each legal payload length in order. The reference
// implementation checks the full frame, including authenticated EOF.
func TestEveryRecordSize(t *testing.T) {
	python := os.Getenv("BNC_REFERENCE_PYTHON")
	if python == "" || os.Getenv("BNC_LIBGCRYPT") == "" {
		t.Fatal("set BNC_REFERENCE_PYTHON and BNC_LIBGCRYPT")
	}
	cmd := exec.CommandContext(t.Context(), python, "sizes.py")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			out.Close()
			cmd.Wait()
		}
	}()
	var data, reverse [65404]byte
	for i := range data {
		data[i], reverse[i] = byte(i), ^byte(i)
	}
	tx := record.New(data[:64], 0)
	rx := record.New(data[64:128], 1)
	defer tx.Clear()
	defer rx.Clear()
	var total int64
	for n := 1; n <= len(data); n++ {
		if err := tx.Write(in, record.Data, data[:n]); err != nil {
			t.Fatalf("sending %d: %v", n, err)
		}
		kind, p, err := rx.Read(out)
		if err != nil || kind != record.Data || !bytes.Equal(p, reverse[:n]) {
			t.Fatalf("receiving %d: type %d length %d error %v", n, kind, len(p), err)
		}
		total += 2 * int64(n)
	}
	for _, expected := range []byte{record.End, record.Ack} {
		if err := tx.Write(in, expected, nil); err != nil {
			t.Fatal(err)
		}
		if kind, p, err := rx.Read(out); err != nil || kind != expected || len(p) != 0 {
			t.Fatalf("receiving control %d: type %d length %d error %v", expected, kind, len(p), err)
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	t.Logf("matched %d payload lengths per direction, %d total payload bytes and both ends and receipts", len(data), total)
}
