package upstream

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sockmap/Resolvane/internal/testkit"
	"github.com/sockmap/Resolvane/internal/wire"
)

var question = Query{Question: wire.Question{Name: testkit.Name("host.example"), Type: wire.TypeA, Class: wire.ClassIN}}

func poolOf(t *testing.T, timeout time.Duration, specs ...Spec) *Pool {
	t.Helper()
	pool := NewPool(specs, timeout)
	t.Cleanup(pool.Close)
	return pool
}

func spec(scheme string, address netip.AddrPort) Spec {
	return Spec{Scheme: scheme, Address: address}
}

func tlsSpec(t *testing.T, address netip.AddrPort, serverName string, authority []byte) Spec {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, authority, 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSpec("tls://"+address.String(), serverName, path)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func requireAddress(t *testing.T, reply *wire.Message, err error, want string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Answers) != 1 || reply.Answers[0].DataString() != want {
		t.Fatalf("answers = %+v, want %s", reply.Answers, want)
	}
}

func TestUDPAndTCP(t *testing.T) {
	for _, scheme := range []string{SchemeUDP, SchemeTCP} {
		server := testkit.Start(t, func(query *wire.Message, transport string) [][]byte {
			time.Sleep(20 * time.Millisecond)
			return testkit.Answer("192.0.2.1", 60)(query, transport)
		})
		pool := poolOf(t, time.Second, spec(scheme, server.Address))
		reply, err := pool.Exchange(t.Context(), question)
		requireAddress(t, reply, err, "192.0.2.1")
		if status := pool.Status()[0]; !status.Healthy || status.Answered != 1 || status.LatencyMS < 10 {
			t.Errorf("%s status = %+v", scheme, status)
		}
	}
}

func TestTruncatedReplyIsRetriedOverTCP(t *testing.T) {
	server := testkit.Start(t, func(query *wire.Message, transport string) [][]byte {
		if transport == "udp" {
			return [][]byte{testkit.Reply(query, func(reply *wire.Message) { reply.Truncated = true })}
		}
		return testkit.Answer("192.0.2.2", 60)(query, transport)
	})
	reply, err := poolOf(t, time.Second, spec(SchemeUDP, server.Address)).Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.2")
	if server.Connections.Load() != 1 {
		t.Errorf("connections = %d", server.Connections.Load())
	}
}

func forgeries(query *wire.Message) [][]byte {
	forged := func(change func(*wire.Message)) []byte {
		return testkit.Reply(query, func(reply *wire.Message) {
			reply.Answers = []wire.Resource{wire.AddressRecord(query.Questions[0].Name, netip.MustParseAddr("203.0.113.66"), 60)}
			change(reply)
		})
	}
	return [][]byte{
		forged(func(reply *wire.Message) { reply.ID++ }),
		forged(func(reply *wire.Message) { reply.Response = false }),
		forged(func(reply *wire.Message) { reply.Questions = nil }),
		forged(func(reply *wire.Message) {
			reply.Questions = []wire.Question{{Name: testkit.Name("other.example"), Type: wire.TypeA, Class: wire.ClassIN}}
		}),
		forged(func(reply *wire.Message) {
			reply.Questions = []wire.Question{{Name: query.Questions[0].Name, Type: wire.TypeAAAA, Class: wire.ClassIN}}
		}),
		{1, 2, 3},
	}
}

func TestForgedRepliesAreIgnored(t *testing.T) {
	server := testkit.Start(t, func(query *wire.Message, transport string) [][]byte {
		return append(forgeries(query), testkit.Answer("192.0.2.3", 60)(query, transport)...)
	})
	pool := poolOf(t, time.Second, spec(SchemeUDP, server.Address))
	reply, err := pool.Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.3")
	if got := pool.Status()[0].Stray; got != 6 {
		t.Errorf("stray replies = %d", got)
	}
}

func TestReplyFloodMovesToTCP(t *testing.T) {
	server := testkit.Start(t, func(query *wire.Message, transport string) [][]byte {
		if transport == "udp" {
			return append(forgeries(query), forgeries(query)...)
		}
		return testkit.Answer("192.0.2.4", 60)(query, transport)
	})
	reply, err := poolOf(t, time.Second, spec(SchemeUDP, server.Address)).Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.4")
}

func TestReplyFromAnotherAddressIsIgnored(t *testing.T) {
	stranger, streams, _ := testkit.ListenBoth(t)
	defer stranger.Close()
	defer streams.Close()
	packets, listener, address := testkit.ListenBoth(t)
	defer packets.Close()
	defer listener.Close()
	go func() {
		buffer := make([]byte, 2048)
		length, client, err := packets.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		query, err := wire.Parse(buffer[:length])
		if err != nil {
			return
		}
		_, _ = stranger.WriteToUDPAddrPort(testkit.Answer("203.0.113.66", 60)(query, "udp")[0], client)
		time.Sleep(50 * time.Millisecond)
		_, _ = packets.WriteToUDPAddrPort(testkit.Answer("192.0.2.5", 60)(query, "udp")[0], client)
	}()
	reply, err := poolOf(t, time.Second, spec(SchemeUDP, address)).Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.5")
}

func TestIDsAndPortsAreRandom(t *testing.T) {
	packets, streams, address := testkit.ListenBoth(t)
	defer packets.Close()
	streams.Close()
	const total = 200
	ids, ports, steps := map[uint16]bool{}, map[uint16]bool{}, 0
	pool := poolOf(t, time.Second, spec(SchemeUDP, address))
	var previous uint16
	buffer := make([]byte, 2048)
	for range total {
		done := make(chan error, 1)
		go func() {
			_, err := pool.Exchange(context.Background(), question)
			done <- err
		}()
		length, client, err := packets.ReadFromUDPAddrPort(buffer)
		if err != nil {
			t.Fatal(err)
		}
		query, err := wire.Parse(buffer[:length])
		if err != nil {
			t.Fatal(err)
		}
		if client.Port() == previous+1 {
			steps++
		}
		previous = client.Port()
		ids[query.ID], ports[client.Port()] = true, true
		if _, err := packets.WriteToUDPAddrPort(testkit.Answer("192.0.2.1", 1)(query, "udp")[0], client); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if len(ids) < total-10 || len(ports) < total-10 || steps > 5 {
		t.Errorf("%d ids, %d ports, %d sequential ports in %d queries", len(ids), len(ports), steps, total)
	}
}

func TestFailover(t *testing.T) {
	silent := testkit.Start(t, testkit.Silent)
	healthy := testkit.Start(t, testkit.Answer("192.0.2.6", 60))
	pool := poolOf(t, 150*time.Millisecond, spec(SchemeUDP, silent.Address), spec(SchemeUDP, healthy.Address))
	reply, err := pool.Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.6")
	started := time.Now()
	reply, err = pool.Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.6")
	if silent.Queries.Load() != 1 || time.Since(started) > 140*time.Millisecond {
		t.Errorf("the failed server was asked again: %d queries", silent.Queries.Load())
	}
	status := pool.Status()
	if status[0].Healthy || status[0].LastError != "timed out" || !status[1].Healthy {
		t.Errorf("status = %+v", status)
	}
	time.Sleep(firstCooldown)
	if _, err := pool.Exchange(t.Context(), question); err != nil {
		t.Fatal(err)
	}
	if silent.Queries.Load() != 2 {
		t.Error("the first server was not tried again after its pause")
	}
}

func TestServerFailureFallsThrough(t *testing.T) {
	code := func(value wire.RCode) testkit.Handler {
		return func(query *wire.Message, _ string) [][]byte {
			return [][]byte{testkit.Reply(query, func(reply *wire.Message) { reply.RCode = value })}
		}
	}
	broken := testkit.Start(t, code(wire.RCodeServerFailure))
	refusing := testkit.Start(t, code(wire.RCodeRefused))
	healthy := testkit.Start(t, testkit.Answer("192.0.2.7", 60))
	reply, err := poolOf(t, time.Second, spec(SchemeUDP, broken.Address), spec(SchemeUDP, healthy.Address)).Exchange(t.Context(), question)
	requireAddress(t, reply, err, "192.0.2.7")
	reply, err = poolOf(t, time.Second, spec(SchemeUDP, broken.Address), spec(SchemeUDP, refusing.Address)).Exchange(t.Context(), question)
	if err != nil || reply.RCode != wire.RCodeRefused {
		t.Errorf("last failure = %+v, %v", reply, err)
	}
}

func TestAllFailed(t *testing.T) {
	silent := testkit.Start(t, testkit.Silent)
	pool := poolOf(t, 100*time.Millisecond, spec(SchemeUDP, silent.Address), spec(SchemeTCP, silent.Address))
	if _, err := pool.Exchange(t.Context(), question); !errors.Is(err, ErrAllFailed) {
		t.Errorf("err = %v", err)
	}
}

func TestCancelledCallerIsNotAServerFailure(t *testing.T) {
	silent := testkit.Start(t, testkit.Silent)
	pool := poolOf(t, 5*time.Second, spec(SchemeUDP, silent.Address))
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := pool.Exchange(ctx, question); err == nil {
		t.Error("cancelled exchange succeeded")
	}
	if status := pool.Status()[0]; !status.Healthy || status.Failed != 0 {
		t.Errorf("status = %+v", status)
	}
}

func TestTLSVerifiesAndReusesConnections(t *testing.T) {
	var sizes sync.Map
	server, authority := testkit.StartTLS(t, "dns.test", func(query *wire.Message, transport string) [][]byte {
		packed, err := query.Pack(wire.MaxMessageLength)
		sizes.Store(len(packed), err)
		return testkit.Answer("192.0.2.8", 60)(query, transport)
	})
	pool := poolOf(t, 2*time.Second, tlsSpec(t, server.Address, "dns.test", authority))
	for range 5 {
		reply, err := pool.Exchange(t.Context(), question)
		requireAddress(t, reply, err, "192.0.2.8")
	}
	if got := server.Connections.Load(); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
	sizes.Range(func(size, err any) bool {
		if size.(int)%paddingBlock != 0 || err != nil {
			t.Errorf("query of %v bytes is not padded: %v", size, err)
		}
		return true
	})
}

func TestTLSRejectsBadCertificates(t *testing.T) {
	server, authority := testkit.StartTLS(t, "dns.test", testkit.Answer("192.0.2.9", 60))
	wrongName := tlsSpec(t, server.Address, "other.test", authority)
	unknownIssuer, err := ParseSpec("tls://"+server.Address.String(), "dns.test", "")
	if err != nil {
		t.Fatal(err)
	}
	for label, bad := range map[string]Spec{"wrong name": wrongName, "unknown issuer": unknownIssuer} {
		pool := poolOf(t, 2*time.Second, bad)
		if _, err := pool.Exchange(t.Context(), question); err == nil {
			t.Errorf("%s was accepted", label)
		}
		if reason := pool.Status()[0].LastError; !strings.HasPrefix(reason, "certificate was not accepted") {
			t.Errorf("%s reported %q", label, reason)
		}
	}
	if server.Queries.Load() != 0 {
		t.Error("a query was sent before the certificate was checked")
	}
}

func TestClosedIdleConnectionIsReplaced(t *testing.T) {
	packets, listener, address := testkit.ListenBoth(t)
	packets.Close()
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			answerOnce(connection)
		}
	}()
	pool := poolOf(t, time.Second, spec(SchemeTCP, address))
	for range 3 {
		reply, err := pool.Exchange(t.Context(), question)
		requireAddress(t, reply, err, "192.0.2.10")
		time.Sleep(20 * time.Millisecond)
	}
}

func answerOnce(connection net.Conn) {
	defer connection.Close()
	frame, err := wire.ReadFrame(connection)
	if err != nil {
		return
	}
	if query, err := wire.Parse(frame); err == nil {
		_ = wire.WriteFrame(connection, testkit.Answer("192.0.2.10", 60)(query, "tcp")[0])
	}
}

func TestParseSpec(t *testing.T) {
	for text, want := range map[string]string{
		"udp://9.9.9.9":        "udp://9.9.9.9:53",
		"tcp://9.9.9.9:5353":   "tcp://9.9.9.9:5353",
		"udp://[2620:fe::fe]":  "udp://[2620:fe::fe]:53",
		"udp://2620:fe::fe":    "udp://[2620:fe::fe]:53",
		"udp://[2620::1]:5300": "udp://[2620::1]:5300",
	} {
		parsed, err := ParseSpec(text, "", "")
		if err != nil || parsed.String() != want {
			t.Errorf("%s became %s, %v", text, parsed, err)
		}
	}
	for _, bad := range [][3]string{
		{"9.9.9.9"}, {"https://9.9.9.9"}, {"udp://dns.example"}, {"udp://0.0.0.0"}, {"udp://9.9.9.9:0"},
		{"tls://9.9.9.9"}, {"udp://9.9.9.9", "dns.example"}, {"udp://224.0.0.1"}, {"tls://9.9.9.9", "x", "missing.pem"},
	} {
		if parsed, err := ParseSpec(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("%v was accepted as %s", bad, parsed)
		}
	}
}
