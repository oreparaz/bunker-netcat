package main

import (
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/suite"
)

func TestTunnelArguments(t *testing.T) {
	auth := " --key id --peer " + keyfile.Hash(nil).String()
	for _, tc := range []struct{ args, local, forward string }{
		{"-l 9040 --forward localhost:22", "", "localhost:22"},
		{"--forward [::1]:22 -l [::]:9040", "", "[::1]:22"},
		{"host 9040 --local 127.0.0.1:2222", "127.0.0.1:2222", ""},
		{"--local [::1]:2222 host 9040", "[::1]:2222", ""},
	} {
		o, err := parse(strings.Fields(tc.args + auth))
		if err != nil || o.local != tc.local || o.forward != tc.forward {
			t.Error(tc.args, o, err)
		}
	}
	for _, args := range []string{
		"-l 9040 --local 127.0.0.1:1", "host 9040 --forward localhost:22",
		"-l 9040 --forward host:22 --local 127.0.0.1:1",
		"-l 9040 --forward host:1 --forward host:2",
		"-l 9040 --forward :22", "-l 9040 --forward host:0",
		"-l 9040 --forward bad", "-l 9040 --forward host:65536",
		"host 9040 --local 0.0.0.0:22", "host 9040 --local [::]:22",
		"host 9040 --local 192.0.2.1:22", "host 9040 --local :22",
		"host 9040 --local 127.0.0.1:http", "host 9040 --local example.org:22",
	} {
		if _, err := parse(strings.Fields(args + auth)); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

// A stalled greeting must neither serialize admission nor keep shared
// credentials in use after the listener has been closed.
func TestTunnelAdmission(t *testing.T) {
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		_, err := serveTunnels(l, "127.0.0.1:1", handshake.Config{
			Role: suite.Server, Local: &keyfile.Identity{},
		})
		done <- err
	}()
	dial := func() *net.TCPConn {
		t.Helper()
		c, err := net.DialTimeout("tcp", l.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c.(*net.TCPConn)
	}
	first, second := dial(), dial()
	for i := 2; i < maxTunnels; i++ {
		dial()
	}
	// The next connection exceeds the limit. It must be rejected without
	// waiting for any of the stalled greetings to time out.
	// A reset can surface either at connect time or on the first read.
	excess, err := net.DialTimeout("tcp", l.Addr().String(), 3*time.Second)
	if err == nil {
		defer excess.Close()
		excess.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err = excess.Read(make([]byte, 1))
	}
	if !errors.Is(err, syscall.ECONNRESET) && err != io.EOF {
		t.Fatalf("excess connection was not rejected promptly: %v", err)
	}
	if err := first.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("failed handshake not closed promptly: %v", err)
	}
	l.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled handshake prevented shutdown")
	}
	if _, err := second.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
}
