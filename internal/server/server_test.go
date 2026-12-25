package server

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sockmap/Resolvane/internal/testkit"
	"github.com/sockmap/Resolvane/internal/wire"
)

func echo(_ context.Context, _ netip.Addr, packet []byte, stream bool) []byte {
	if len(packet) == 0 {
		return nil
	}
	mark := byte('u')
	if stream {
		mark = 't'
	}
	return append([]byte{mark}, packet...)
}

func startServer(t *testing.T, handler Handler) (*Server, netip.AddrPort) {
	t.Helper()
	server := New(handler, nil)
	t.Cleanup(server.Close)
	for range 20 {
		address := testkit.FreeAddress(t)
		if server.Listen(address) == nil {
			return server, address
		}
	}
	t.Fatal("no address could be bound")
	return nil, netip.AddrPort{}
}

func dial(t *testing.T, network string, address netip.AddrPort) net.Conn {
	t.Helper()
	connection, err := net.Dial(network, address.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	return connection
}

func TestPacketsAndStreams(t *testing.T) {
	_, address := startServer(t, echo)
	packets := dial(t, "udp", address)
	buffer := make([]byte, 100)
	for range 3 {
		if _, err := packets.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		length, err := packets.Read(buffer)
		if err != nil || string(buffer[:length]) != "uhi" {
			t.Fatalf("udp reply = %q, %v", buffer[:length], err)
		}
	}
	stream := dial(t, "tcp", address)
	for _, text := range []string{"one", "two"} {
		if err := wire.WriteFrame(stream, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"tone", "ttwo"} {
		if frame, err := wire.ReadFrame(stream); err != nil || string(frame) != want {
			t.Fatalf("tcp reply = %q, %v", frame, err)
		}
	}
}

func TestOversizedPacketDoesNotStopTheServer(t *testing.T) {
	_, address := startServer(t, echo)
	connection := dial(t, "udp", address)
	if _, err := connection.Write(make([]byte, 20000)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 30000)
	for {
		length, err := connection.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(buffer[:length], []byte("uafter")) {
			return
		}
	}
}

func TestSilentHandlerClosesTheStream(t *testing.T) {
	_, address := startServer(t, echo)
	stream := dial(t, "tcp", address)
	if err := wire.WriteFrame(stream, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.ReadFrame(stream); err == nil {
		t.Error("connection stayed open")
	}
}

func TestStreamLimit(t *testing.T) {
	_, address := startServer(t, echo)
	for range maxStreams {
		stream := dial(t, "tcp", address)
		if err := wire.WriteFrame(stream, []byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := wire.ReadFrame(stream); err != nil {
			t.Fatal(err)
		}
	}
	extra := dial(t, "tcp", address)
	_ = wire.WriteFrame(extra, []byte("x"))
	if _, err := wire.ReadFrame(extra); err == nil {
		t.Error("a connection over the limit was served")
	}
}

func TestPermits(t *testing.T) {
	server := New(echo, []netip.Prefix{netip.MustParsePrefix("192.168.5.0/24")})
	defer server.Close()
	for text, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "::ffff:127.0.0.1": true, "192.168.5.9": true, "::ffff:192.168.5.9": true,
		"192.168.6.1": false, "8.8.8.8": false, "fe80::1": false,
	} {
		if got := server.permits(netip.MustParseAddr(text)); got != want {
			t.Errorf("permits(%s) = %v", text, got)
		}
	}
}

func TestCloseStopsEverything(t *testing.T) {
	entered := make(chan struct{}, 1)
	server, address := startServer(t, func(ctx context.Context, _ netip.Addr, _ []byte, _ bool) []byte {
		entered <- struct{}{}
		<-ctx.Done()
		return nil
	})
	dial(t, "tcp", address)
	connection := dial(t, "udp", address)
	if _, err := connection.Write([]byte("wait")); err != nil {
		t.Fatal(err)
	}
	<-entered
	var group sync.WaitGroup
	group.Go(server.Close)
	finished := make(chan struct{})
	go func() { group.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("close did not finish")
	}
	if err := server.Listen(address); err == nil {
		t.Error("a closed server accepted a listener")
	}
}
