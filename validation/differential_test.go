package validation

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"bunker-netcat/internal/kem"
	"bunker-netcat/internal/record"
	"bunker-netcat/internal/serpent"
)

// The independent implementation runs in another process. Only public
// parameters and throwaway test vectors go through the pipes.
func TestOQS(t *testing.T) {
	if os.Getenv("BNC_LIBOQS") == "" {
		t.Skip("set BNC_LIBOQS to the liboqs shared library")
	}
	for name, k := range map[string]kem.KEM{
		"frodokem_1344_shake":      kem.Frodo,
		"classic_mceliece_8192128": kem.McEliece,
		"ml_kem_1024":              kem.ML,
	} {
		t.Run(name, func(t *testing.T) {
			sizes := k.Sizes()
			nativeSize := sizes.Private
			if name == "ml_kem_1024" {
				nativeSize = 3168
			} // liboqs uses the expanded FIPS 203 key
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "python3", "reference.py", name, fmt.Sprint(sizes.Public), fmt.Sprint(nativeSize), fmt.Sprint(sizes.Ciphertext))
			cmd.Stderr = os.Stderr
			in, e := cmd.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				in.Close()
				if cmd.ProcessState == nil {
					cancel()
					cmd.Wait()
				}
			}()
			read := func(n int) []byte {
				b := make([]byte, n)
				if _, e := io.ReadFull(out, b); e != nil {
					t.Fatal(e)
				}
				return b
			}
			ct, want, e := k.Encapsulate(read(sizes.Public))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = in.Write(ct); e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(want, read(32)) {
				t.Fatal("liboqs decapsulation")
			}
			pk, sk, e := k.Generate()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = in.Write(pk); e != nil {
				t.Fatal(e)
			}
			got, e := k.Decapsulate(sk, read(sizes.Ciphertext))
			if e != nil || !bytes.Equal(got, read(32)) {
				t.Fatal("Go decapsulation", e)
			}
			if e = cmd.Wait(); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestGcrypt(t *testing.T) {
	if os.Getenv("BNC_LIBGCRYPT") == "" {
		t.Skip("set BNC_LIBGCRYPT to libgcrypt")
	}
	var in, want bytes.Buffer
	for range 128 {
		var key [32]byte
		var p [16]byte
		rand.Read(key[:])
		rand.Read(p[:])
		in.Write(key[:])
		in.Write(p[:])
		block, e := serpent.NewCipher(key[:])
		if e != nil {
			t.Fatal(e)
		}
		block.Encrypt(p[:], p[:])
		want.Write(p[:])
	}
	cmd := exec.CommandContext(t.Context(), "python3", "reference.py", "serpent")
	cmd.Stdin = &in
	cmd.Stderr = os.Stderr
	got, e := cmd.Output()
	if e != nil || !bytes.Equal(got, want.Bytes()) {
		t.Fatal("libgcrypt mismatch", e)
	}
}

// Check entire consecutive wire records including both tags, both ciphers,
// the KDF, lengths, padding, counters, ratchet and authenticated EOF.
func TestReferenceRecords(t *testing.T) {
	if os.Getenv("BNC_LIBGCRYPT") == "" {
		t.Skip("set BNC_LIBGCRYPT to libgcrypt")
	}
	cmd := exec.CommandContext(t.Context(), "python3", "records.py")
	cmd.Stderr = os.Stderr
	want, e := cmd.Output()
	if e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	chain := record.New(key, 1)
	for i, n := range []int{1, 124, 125, 4096, 65404, 0} {
		kind := record.Data
		if n == 0 {
			kind = record.End
		}
		if e := chain.Write(&buf, kind, bytes.Repeat([]byte{byte(i)}, n)); e != nil {
			t.Fatal(e)
		}
	}
	if err := chain.Write(&buf, record.Ack, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, buf.Bytes()) {
		t.Fatal("reference record mismatch")
	}
}
