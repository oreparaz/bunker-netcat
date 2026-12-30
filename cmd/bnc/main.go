// Command bnc transfers mutually authenticated byte streams over TCP.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/keyfile"
	"bunker-netcat/internal/suite"
)

const usage = `Usage:
  bnc keygen [--psk] -o FILE
  bnc fingerprint FILE
  bnc -l [ADDR:]PORT [--forward HOST:PORT] --key FILE --peer FINGERPRINT [--psk FILE]
  bnc HOST PORT [--local LOOPBACK:PORT] --key FILE --peer FINGERPRINT [--psk FILE]

--forward and --local keep listening, with a fresh session per connection.
--local requires a loopback address, e.g. 127.0.0.1:2222.
Experimental bnc/2. Verify peer fingerprints out of band. Protect private files.`

type options struct {
	command, path, addr, psk string
	forward, local           string
	peer                     keyfile.Fingerprint
}

func parse(args []string) (options, error) {
	var o options
	bad := errors.New(usage)
	if len(args) == 0 {
		return o, bad
	}
	switch args[0] {
	case "-h", "--help":
		if len(args) != 1 {
			return o, bad
		}
		o.command = "help"
		return o, nil
	case "fingerprint":
		if len(args) != 2 || args[1] == "" || strings.HasPrefix(args[1], "-") {
			return o, bad
		}
		o.command = "fingerprint"
		o.path = args[1]
		return o, nil
	case "keygen":
		o.command = "keygen"
		args = args[1:]
	default:
		o.command = "connect"
	}
	gen := o.command == "keygen"
	seen := map[string]bool{}
	var positional []string
	for len(args) > 0 {
		flag := args[0]
		args = args[1:]
		if !strings.HasPrefix(flag, "-") {
			positional = append(positional, flag)
			continue
		}
		if seen[flag] {
			return o, bad
		}
		seen[flag] = true
		if flag == "-l" && !gen {
			o.command = "listen"
			continue
		}
		if flag == "--psk" && gen {
			o.command = "psk"
			continue
		}
		if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return o, bad
		}
		value := args[0]
		args = args[1:]
		switch {
		case gen && flag == "-o", !gen && flag == "--key":
			o.path = value
		case !gen && flag == "--peer":
			fp, e := keyfile.ParseFingerprint(value)
			if e != nil {
				return o, e
			}
			o.peer = fp
		case !gen && flag == "--forward":
			o.forward = value
		case !gen && flag == "--local":
			o.local = value
		case !gen && flag == "--psk":
			o.psk = value
		default:
			return o, bad
		}
	}
	if o.path == "" {
		return o, bad
	}
	if gen {
		if len(positional) != 0 {
			return o, bad
		}
		return o, nil
	}
	if !seen["--peer"] {
		return o, bad
	}
	if o.forward != "" {
		if o.command != "listen" {
			return o, bad
		}
		if err := checkEndpoint(o.forward, false); err != nil {
			return o, err
		}
	}
	if o.local != "" {
		if o.command != "connect" {
			return o, bad
		}
		if err := checkEndpoint(o.local, true); err != nil {
			return o, err
		}
	}
	var host, port string
	if o.command == "listen" && len(positional) == 1 {
		port = positional[0]
		if strings.Contains(port, ":") {
			var err error
			host, port, err = net.SplitHostPort(port)
			if err != nil {
				return o, err
			}
		}
	} else if o.command == "connect" && len(positional) == 2 && positional[0] != "" {
		host, port = positional[0], positional[1]
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		if host == "" {
			return o, bad
		}
	} else {
		return o, bad
	}
	if !validPort(port) {
		return o, errors.New("port must be in 1..65535")
	}
	if strings.ContainsAny(host, "[]") {
		return o, bad
	}
	o.addr = net.JoinHostPort(host, port)
	return o, nil
}

func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

func checkEndpoint(addr string, loopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || !validPort(port) {
		return errors.New("expected HOST:PORT with a port in 1..65535")
	}
	if loopback && !net.ParseIP(host).IsLoopback() {
		return errors.New("--local requires a loopback IP address")
	}
	return nil
}

func main() {
	signal.Ignore(syscall.SIGPIPE)
	code, err := run(os.Args[1:], os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bnc:", err)
	}
	os.Exit(code)
}

func run(args []string, in io.Reader, out io.Writer) (int, error) {
	o, err := parse(args)
	if err != nil {
		return 1, err
	}
	switch o.command {
	case "help":
		_, err = fmt.Fprintln(out, usage)
		return local(err)
	case "psk":
		return local(keyfile.NewPSK(o.path))
	case "keygen":
		id, err := keyfile.Generate()
		if err != nil {
			return 1, err
		}
		err = id.Save(o.path)
		id.Clear()
		if err != nil {
			return 1, err
		}
		_, err = fmt.Fprintln(out, keyfile.Hash(id.Small))
		return local(err)
	}
	id, err := keyfile.Load(o.path)
	if err != nil {
		return 1, err
	}
	if o.command == "fingerprint" {
		id.Clear()
		_, err = fmt.Fprintln(out, keyfile.Hash(id.Small))
		return local(err)
	}
	defer id.Clear()
	cfg := handshake.Config{Local: id, Peer: o.peer}
	if o.psk != "" {
		cfg.PSK, err = keyfile.LoadPSK(o.psk)
		if err != nil {
			return 1, err
		}
		defer clear(cfg.PSK)
	}
	if o.command == "listen" {
		cfg.Role = suite.Server
		if o.forward != "" {
			return tunnel(o.addr, o.forward, cfg)
		}
		l, err := net.Listen("tcp", o.addr)
		if err != nil {
			return 5, err
		}
		defer l.Close()
		return serve(l, cfg, in, out)
	}
	if o.local != "" {
		return tunnel(o.local, o.addr, cfg)
	}
	conn, err := net.DialTimeout("tcp", o.addr, 30*time.Second)
	if err != nil {
		return 5, err
	}
	defer conn.Close()
	session, err := handshake.Run(conn, cfg)
	if err != nil {
		return 2, err
	}
	id.Clear()
	clear(cfg.PSK)
	return pump(conn, session, in, out)
}

func local(err error) (int, error) {
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// Serial handshakes keep one owner for the credentials and the connection.
// A stalled greeting can hold the listener for 30 seconds. If that becomes
// a problem, bound concurrent attempts and close all losers before clearing keys.
func serve(l net.Listener, cfg handshake.Config, in io.Reader, out io.Writer) (int, error) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return 5, err
		}
		s, err := handshake.Run(conn, cfg)
		if err != nil {
			conn.Close()
			// Retry silently so a blocked stderr cannot hold up admission.
			continue
		}
		l.Close()
		defer conn.Close()
		cfg.Local.Clear()
		clear(cfg.PSK)
		return pump(conn, s, in, out)
	}
}
