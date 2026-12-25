package upstream

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	payloadSize      = 1232
	paddingBlock     = 128
	lowestSourcePort = 10000
	sourcePortTries  = 16
	maxStrayReplies  = 8
)

var (
	ErrMismatch     = errors.New("reply does not match the question")
	ErrStrayReplies = errors.New("too many replies that do not match the question")
)

type Query struct {
	Question         wire.Question
	DNSSECOK         bool
	CheckingDisabled bool
}

func randomUint16() uint16 {
	var value [2]byte
	_, _ = rand.Read(value[:])
	return binary.BigEndian.Uint16(value[:])
}

func randomSourcePort() int {
	for {
		if port := int(randomUint16()); port >= lowestSourcePort {
			return port
		}
	}
}

func (q Query) message(encrypted bool) ([]byte, uint16, error) {
	edns := wire.EDNS{PayloadSize: payloadSize, DNSSECOK: q.DNSSECOK}
	message := wire.Message{
		Header:      wire.Header{ID: randomUint16(), RecursionDesired: true, CheckingDisabled: q.CheckingDisabled},
		Questions:   []wire.Question{q.Question},
		Additionals: []wire.Resource{edns.Resource()},
	}
	packed, err := message.Pack(wire.MaxMessageLength)
	if err != nil || !encrypted {
		return packed, message.ID, err
	}
	padding := (paddingBlock - (len(packed)+4)%paddingBlock) % paddingBlock
	edns.Options = wire.AppendOption(nil, wire.OptionPadding, make([]byte, padding))
	message.Additionals[0] = edns.Resource()
	packed, err = message.Pack(wire.MaxMessageLength)
	return packed, message.ID, err
}

func (q Query) accept(id uint16, data []byte) (*wire.Message, error) {
	reply, err := wire.Parse(data)
	if err != nil {
		return nil, err
	}
	if reply.ID != id || !reply.Response || reply.Opcode != 0 || len(reply.Questions) != 1 {
		return nil, ErrMismatch
	}
	asked := reply.Questions[0]
	if !asked.Name.Equal(q.Question.Name) || asked.Type != q.Question.Type || asked.Class != q.Question.Class {
		return nil, ErrMismatch
	}
	return reply, nil
}

func (u *Upstream) exchange(ctx context.Context, query Query) (*wire.Message, error) {
	packed, id, err := query.message(u.spec.Encrypted())
	if err != nil {
		return nil, err
	}
	if u.spec.Scheme != SchemeUDP {
		return u.overStream(ctx, query, packed, id)
	}
	reply, err := u.overPacket(ctx, query, packed, id)
	if errors.Is(err, ErrStrayReplies) || err == nil && reply.Truncated {
		return u.overStream(ctx, query, packed, id)
	}
	return reply, err
}

func (u *Upstream) overPacket(ctx context.Context, query Query, packed []byte, id uint16) (*wire.Message, error) {
	connection, err := dialRandomPort(u.spec.Address)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	release, err := bindDeadline(ctx, connection)
	if err != nil {
		return nil, err
	}
	defer release()
	if _, err := connection.Write(packed); err != nil {
		return nil, err
	}
	buffer := make([]byte, wire.MaxMessageLength)
	for range maxStrayReplies {
		length, err := connection.Read(buffer)
		if err != nil {
			return nil, err
		}
		if reply, err := query.accept(id, buffer[:length]); err == nil {
			return reply, nil
		}
		u.stray.Add(1)
	}
	return nil, ErrStrayReplies
}

func dialRandomPort(server netip.AddrPort) (*net.UDPConn, error) {
	remote := net.UDPAddrFromAddrPort(server)
	var local net.UDPAddr
	if server.Addr().IsLoopback() {
		local.IP = remote.IP
	}
	var lastFailure error
	for range sourcePortTries {
		local.Port = randomSourcePort()
		connection, err := net.DialUDP("udp", &local, remote)
		if err == nil {
			return connection, nil
		}
		lastFailure = err
	}
	return nil, lastFailure
}

func bindDeadline(ctx context.Context, connection net.Conn) (func(), error) {
	if deadline, limited := ctx.Deadline(); limited {
		if err := connection.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.SetDeadline(time.Unix(1, 0)) })
	return func() { stop() }, nil
}
