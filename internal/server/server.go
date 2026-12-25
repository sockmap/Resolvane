package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	maxQueryLength  = 4096
	maxPending      = 1024
	maxStreams      = 128
	streamIdle      = 10 * time.Second
	streamWrite     = 5 * time.Second
	readErrorPause  = 5 * time.Millisecond
	socketBufferLen = 1 << 20
)

type Handler func(ctx context.Context, client netip.Addr, packet []byte, stream bool) []byte

type Server struct {
	handler Handler
	allowed []netip.Prefix
	pending chan struct{}
	streams chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	group   sync.WaitGroup
	mutex   sync.Mutex
	closers map[interface{ Close() error }]bool
	closed  bool
}

func New(handler Handler, allowed []netip.Prefix) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		handler: handler,
		allowed: allowed,
		pending: make(chan struct{}, maxPending),
		streams: make(chan struct{}, maxStreams),
		ctx:     ctx,
		cancel:  cancel,
		closers: map[interface{ Close() error }]bool{},
	}
}

func (s *Server) Listen(address netip.AddrPort) error {
	packets, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(address))
	if err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
	if err != nil {
		packets.Close()
		return err
	}
	_ = packets.SetReadBuffer(socketBufferLen)
	if !s.track(packets) || !s.track(listener) {
		return net.ErrClosed
	}
	s.group.Go(func() { s.servePackets(packets) })
	s.group.Go(func() { s.serveStreams(listener) })
	return nil
}

func (s *Server) track(closer interface{ Close() error }) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		closer.Close()
		return false
	}
	s.closers[closer] = true
	return true
}

func (s *Server) release(closer interface{ Close() error }) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	delete(s.closers, closer)
	closer.Close()
}

func (s *Server) Close() {
	s.mutex.Lock()
	s.closed = true
	for closer := range s.closers {
		closer.Close()
	}
	s.mutex.Unlock()
	s.cancel()
	s.group.Wait()
}

func (s *Server) permits(client netip.Addr) bool {
	client = client.Unmap()
	if client.IsLoopback() {
		return true
	}
	for _, network := range s.allowed {
		if network.Contains(client.WithZone("")) {
			return true
		}
	}
	return false
}

func (s *Server) servePackets(packets *net.UDPConn) {
	buffer := make([]byte, maxQueryLength)
	for {
		length, client, err := packets.ReadFromUDPAddrPort(buffer)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(readErrorPause)
			continue
		}
		if !s.permits(client.Addr()) {
			continue
		}
		select {
		case s.pending <- struct{}{}:
		default:
			continue
		}
		packet := append([]byte(nil), buffer[:length]...)
		s.group.Go(func() {
			defer func() { <-s.pending }()
			if reply := s.handler(s.ctx, client.Addr(), packet, false); reply != nil {
				_, _ = packets.WriteToUDPAddrPort(reply, client)
			}
		})
	}
}

func (s *Server) serveStreams(listener *net.TCPListener) {
	for {
		connection, err := listener.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(readErrorPause)
			continue
		}
		client := connection.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		if !s.permits(client) {
			connection.Close()
			continue
		}
		select {
		case s.streams <- struct{}{}:
		default:
			connection.Close()
			continue
		}
		s.group.Go(func() {
			defer func() { <-s.streams }()
			s.serveStream(connection, client)
		})
	}
}

func (s *Server) serveStream(connection net.Conn, client netip.Addr) {
	if !s.track(connection) {
		return
	}
	defer s.release(connection)
	for {
		if connection.SetReadDeadline(time.Now().Add(streamIdle)) != nil {
			return
		}
		packet, err := wire.ReadFrame(connection)
		if err != nil {
			return
		}
		reply := s.handler(s.ctx, client, packet, true)
		if reply == nil || connection.SetWriteDeadline(time.Now().Add(streamWrite)) != nil {
			return
		}
		if wire.WriteFrame(connection, reply) != nil {
			return
		}
	}
}
