// Command bnc transfers a single mutually authenticated byte stream.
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
  bnc -l [ADDR:]PORT --key FILE --peer FINGERPRINT [--psk FILE]
  bnc HOST PORT --key FILE --peer FINGERPRINT [--psk FILE]

Experimental bnc/2. Verify peer fingerprints out of band. Protect private files.`

type options struct {
	command, path, addr, psk string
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
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return o, errors.New("port must be in 1..65535")
	}
	if strings.ContainsAny(host, "[]") {
		return o, bad
	}
	o.addr = net.JoinHostPort(host, port)
	return o, nil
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
		l, err := net.Listen("tcp", o.addr)
		if err != nil {
			return 5, err
		}
		defer l.Close()
		cfg.Role = suite.Server
		return serve(l, cfg, in, out)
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
