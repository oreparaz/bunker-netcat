package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"bunker-netcat/internal/handshake"
	"bunker-netcat/internal/suite"
)

// Bound both pending handshakes and established connections. Each handshake
// exchanges megabytes of data, so never spawn unbounded work on accept.
const maxTunnels = 16

func tunnel(bind, target string, cfg handshake.Config) (int, error) {
	addr, err := net.ResolveTCPAddr("tcp", bind)
	if err != nil {
		return 5, err
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return 5, err
	}
	defer l.Close()
	return serveTunnels(l, target, cfg)
}

func serveTunnels(l *net.TCPListener, target string, cfg handshake.Config) (int, error) {
	// All handshakes borrow the same read-only credentials. Stop active
	// sockets and join the workers before run clears those credentials.
	var workers sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	defer workers.Wait()
	defer cancel()
	slots := make(chan struct{}, maxTunnels)
	for {
		conn, err := l.AcceptTCP()
		if err != nil {
			return 5, err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				if err := relay(ctx, conn, target, cfg); err != nil {
					fmt.Fprintln(os.Stderr, "bnc: tunnel:", err)
				}
			})
		default:
			conn.SetLinger(0)
			conn.Close()
		}
	}
}

func relay(ctx context.Context, accepted *net.TCPConn, target string, cfg handshake.Config) error {
	defer accepted.Close()
	stopAccepted := context.AfterFunc(ctx, func() { accepted.Close() })
	defer stopAccepted()

	dialer := net.Dialer{Timeout: 30 * time.Second}
	var wire, plain *net.TCPConn
	var session *handshake.Session
	if cfg.Role == suite.Server {
		wire = accepted
		// Never contact the fixed backend before authenticating client readiness.
		var err error
		session, err = handshake.Run(wire, cfg)
		if err != nil {
			return nil // Silent rejection, as in the one-shot listener.
		}
	} else {
		plain = accepted
	}

	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		if session != nil {
			session.Clear()
		} else {
			plain.SetLinger(0)
		}
		return err
	}
	defer conn.Close()
	stopDialed := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopDialed()
	if cfg.Role == suite.Server {
		plain = conn.(*net.TCPConn)
	} else {
		wire = conn.(*net.TCPConn)
		session, err = handshake.Run(wire, cfg)
		if err != nil {
			plain.SetLinger(0)
			return err
		}
	}
	_, err = pump(wire, session, plain, plain)
	if err != nil {
		// Don't turn a truncated stream into a normal EOF on the plain leg.
		plain.SetLinger(0)
	}
	return err
}
