package upstream

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	maxIdleStreams    = 4
	streamIdleTimeout = 8 * time.Second
)

type idleStream struct {
	connection net.Conn
	since      time.Time
}

func (u *Upstream) overStream(ctx context.Context, query Query, packed []byte, id uint16) (*wire.Message, error) {
	for {
		connection, reused, err := u.stream(ctx)
		if err != nil {
			return nil, err
		}
		reply, err := roundTrip(ctx, connection, query, packed, id)
		if err == nil {
			u.keep(connection)
			return reply, nil
		}
		connection.Close()
		if !reused || ctx.Err() != nil {
			return nil, err
		}
	}
}

func roundTrip(ctx context.Context, connection net.Conn, query Query, packed []byte, id uint16) (*wire.Message, error) {
	release, err := bindDeadline(ctx, connection)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := wire.WriteFrame(connection, packed); err != nil {
		return nil, err
	}
	frame, err := wire.ReadFrame(connection)
	if err != nil {
		return nil, err
	}
	return query.accept(id, frame)
}

func (u *Upstream) stream(ctx context.Context) (net.Conn, bool, error) {
	if connection := u.takeIdle(); connection != nil {
		return connection, true, nil
	}
	address := u.spec.Address.String()
	if !u.spec.Encrypted() {
		connection, err := new(net.Dialer).DialContext(ctx, "tcp", address)
		return connection, false, err
	}
	connection, err := (&tls.Dialer{Config: u.tlsConfig}).DialContext(ctx, "tcp", address)
	return connection, false, err
}

func (u *Upstream) takeIdle() net.Conn {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	for len(u.idle) > 0 {
		last := u.idle[len(u.idle)-1]
		u.idle = u.idle[:len(u.idle)-1]
		if time.Since(last.since) < streamIdleTimeout {
			return last.connection
		}
		last.connection.Close()
	}
	return nil
}

func (u *Upstream) keep(connection net.Conn) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	if u.closed || len(u.idle) >= maxIdleStreams {
		connection.Close()
		return
	}
	u.idle = append(u.idle, idleStream{connection, time.Now()})
}

func (u *Upstream) close() {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.closed = true
	for _, stream := range u.idle {
		stream.connection.Close()
	}
	u.idle = nil
}
