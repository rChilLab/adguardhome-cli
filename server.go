package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	maxInflight    = 1024 // also limits the damage of a DNS loop
	maxTCPConns    = 128
	tcpIdleTimeout = 10 * time.Second
)

// server accepts DNS queries over UDP and TCP.
type server struct {
	res *resolver
	log *slog.Logger
	udp *net.UDPConn
	tcp *net.TCPListener

	inflight chan struct{}
	tcpConns chan struct{}
}

func listen(c *config, res *resolver, log *slog.Logger) (*server, error) {
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(c.listen))
	if err != nil {
		return nil, err
	}
	// With port 0 (tests), use the same port for TCP.
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(udp.LocalAddr().(*net.UDPAddr).AddrPort()))
	if err != nil {
		udp.Close()
		return nil, err
	}
	return &server{
		res: res, log: log, udp: udp, tcp: tcp,
		inflight: make(chan struct{}, maxInflight),
		tcpConns: make(chan struct{}, maxTCPConns),
	}, nil
}

// serve runs until ctx ends or a listener fails.
func (s *server) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancelCause(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { s.res.watch(ctx) })
	if s.res.cfg.unifiNames {
		wg.Go(func() { s.res.names.run(ctx, s.log) })
	}
	wg.Go(func() { cancel(s.serveUDP(ctx)) })
	wg.Go(func() { cancel(s.serveTCP(ctx)) })
	<-ctx.Done()
	s.udp.Close()
	s.tcp.Close()
	wg.Wait()
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (s *server) serveUDP(ctx context.Context) error {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		select {
		case s.inflight <- struct{}{}:
		default:
			continue // overloaded: drop, the client retries
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-s.inflight }()
			q, resp := s.handle(ctx, msg)
			if resp == nil {
				return
			}
			if _, err := s.udp.WriteToUDPAddrPort(q.fitUDP(resp), addr); err != nil {
				s.log.Debug("UDP response failed", "err", err)
			}
		}()
	}
}

func (s *server) serveTCP(ctx context.Context) error {
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			s.log.Warn("TCP accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case s.tcpConns <- struct{}{}:
			go func() {
				defer func() { <-s.tcpConns }()
				s.serveConn(ctx, conn)
			}()
		default:
			conn.Close()
		}
	}
}

func (s *server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	for {
		conn.SetDeadline(time.Now().Add(tcpIdleTimeout))
		msg, err := readTCP(conn)
		if err != nil {
			return
		}
		_, resp := s.handle(ctx, msg)
		if resp == nil {
			return
		}
		conn.SetDeadline(time.Now().Add(tcpIdleTimeout))
		if writeTCP(conn, resp) != nil {
			return
		}
	}
}

// readTCP and writeTCP transfer messages with a length field (RFC 1035, 4.2.2).
func readTCP(conn net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(conn, msg)
	return msg, err
}

func writeTCP(conn net.Conn, msg []byte) error {
	out := binary.BigEndian.AppendUint16(make([]byte, 0, len(msg)+2), uint16(len(msg)))
	_, err := conn.Write(append(out, msg...))
	return err
}

// handle returns nil if no response is possible.
func (s *server) handle(ctx context.Context, msg []byte) (*query, []byte) {
	q, err := parseQuery(msg)
	switch {
	case q == nil:
		return nil, nil
	case errors.Is(err, errNotImp):
		return q, q.reply(rcodeNotImp)
	case err != nil:
		return q, q.reply(rcodeFormErr)
	}
	return q, s.res.resolve(ctx, q)
}
