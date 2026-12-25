package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	firstPort = 42000
	portCount = 80
)

func ListenBoth(t testing.TB) (*net.UDPConn, *net.TCPListener, netip.AddrPort) {
	t.Helper()
	start := mathrand.IntN(portCount)
	for offset := range portCount {
		port := firstPort + (start+offset)%portCount
		address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
		packets, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
		if err != nil {
			continue
		}
		streams, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(address))
		if err != nil {
			packets.Close()
			continue
		}
		return packets, streams, address
	}
	t.Fatal("no free port in the test range")
	return nil, nil, netip.AddrPort{}
}

func FreeAddress(t testing.TB) netip.AddrPort {
	t.Helper()
	packets, streams, address := ListenBoth(t)
	packets.Close()
	streams.Close()
	return address
}

type Handler func(query *wire.Message, transport string) [][]byte

type Server struct {
	Address     netip.AddrPort
	Queries     atomic.Int64
	Connections atomic.Int64
}

func Start(t testing.TB, handler Handler) *Server {
	t.Helper()
	return start(t, handler, nil)
}

func StartTLS(t testing.TB, serverName string, handler Handler) (*Server, []byte) {
	t.Helper()
	certificate, authority := selfSigned(t, serverName)
	return start(t, handler, &tls.Config{Certificates: []tls.Certificate{certificate}}), authority
}

func start(t testing.TB, handler Handler, config *tls.Config) *Server {
	t.Helper()
	packets, streams, address := ListenBoth(t)
	server := &Server{Address: address}
	t.Cleanup(func() {
		packets.Close()
		streams.Close()
	})
	go server.servePackets(packets, handler)
	go server.serveStreams(streams, handler, config)
	return server
}

func (s *Server) servePackets(packets *net.UDPConn, handler Handler) {
	buffer := make([]byte, wire.MaxMessageLength)
	for {
		length, client, err := packets.ReadFromUDPAddrPort(buffer)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		query, err := wire.Parse(buffer[:length])
		if err != nil {
			continue
		}
		s.Queries.Add(1)
		go func() {
			for _, reply := range handler(query, "udp") {
				_, _ = packets.WriteToUDPAddrPort(reply, client)
			}
		}()
	}
}

func (s *Server) serveStreams(streams net.Listener, handler Handler, config *tls.Config) {
	for {
		connection, err := streams.Accept()
		if err != nil {
			return
		}
		s.Connections.Add(1)
		if config != nil {
			connection = tls.Server(connection, config)
		}
		go s.serveConnection(connection, handler)
	}
}

func (s *Server) serveConnection(connection net.Conn, handler Handler) {
	defer connection.Close()
	for {
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		frame, err := wire.ReadFrame(connection)
		if err != nil {
			return
		}
		query, err := wire.Parse(frame)
		if err != nil {
			return
		}
		s.Queries.Add(1)
		replies := handler(query, "tcp")
		if replies == nil {
			return
		}
		for _, reply := range replies {
			if wire.WriteFrame(connection, reply) != nil {
				return
			}
		}
	}
}

func Reply(query *wire.Message, change func(reply *wire.Message)) []byte {
	reply := &wire.Message{Header: query.Header, Questions: query.Questions}
	reply.Response = true
	reply.RecursionAvailable = true
	if change != nil {
		change(reply)
	}
	packed, err := reply.Pack(wire.MaxMessageLength)
	if err != nil {
		panic(err)
	}
	return packed
}

func Answer(address string, ttl uint32) Handler {
	return func(query *wire.Message, _ string) [][]byte {
		return [][]byte{Reply(query, func(reply *wire.Message) {
			reply.Answers = []wire.Resource{wire.AddressRecord(query.Questions[0].Name, netip.MustParseAddr(address), ttl)}
		})}
	}
}

func Silent(*wire.Message, string) [][]byte { return nil }

func Name(text string) wire.Name {
	name, err := wire.ParseName(text)
	if err != nil {
		panic(err)
	}
	return name
}

func selfSigned(t testing.TB, serverName string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: serverName},
		DNSNames:              []string{serverName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
