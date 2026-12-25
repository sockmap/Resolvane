package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	firstCooldown    = time.Second
	maxCooldown      = 30 * time.Second
	maxCooldownShift = 5
)

var ErrAllFailed = errors.New("no upstream gave a usable answer")

type Upstream struct {
	spec      Spec
	tlsConfig *tls.Config
	stray     atomic.Uint64

	mutex     sync.Mutex
	idle      []idleStream
	closed    bool
	answered  uint64
	failed    uint64
	streak    int
	downUntil time.Time
	latency   time.Duration
	lastError string
}

type Status struct {
	Address    string  `json:"address"`
	Encrypted  bool    `json:"encrypted"`
	ServerName string  `json:"server_name"`
	Healthy    bool    `json:"healthy"`
	Answered   uint64  `json:"answered"`
	Failed     uint64  `json:"failed"`
	Stray      uint64  `json:"stray_replies"`
	LatencyMS  float64 `json:"latency_ms"`
	LastError  string  `json:"last_error"`
}

type Pool struct {
	upstreams []*Upstream
	timeout   time.Duration
}

func NewPool(specs []Spec, timeout time.Duration) *Pool {
	pool := &Pool{timeout: timeout}
	for _, spec := range specs {
		member := &Upstream{spec: spec}
		if spec.Encrypted() {
			member.tlsConfig = &tls.Config{
				ServerName:         spec.ServerName,
				RootCAs:            spec.Roots,
				MinVersion:         tls.VersionTLS12,
				ClientSessionCache: tls.NewLRUClientSessionCache(maxIdleStreams),
			}
		}
		pool.upstreams = append(pool.upstreams, member)
	}
	return pool
}

func (p *Pool) TotalTimeout() time.Duration {
	return p.timeout * time.Duration(len(p.upstreams))
}

func (p *Pool) Exchange(ctx context.Context, query Query) (*wire.Message, error) {
	var refused *wire.Message
	failures := []error{ErrAllFailed}
	for _, member := range p.ordered(time.Now()) {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err())
			break
		}
		started := time.Now()
		attempt, cancel := context.WithTimeout(ctx, p.timeout)
		reply, err := member.exchange(attempt, query)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				member.recordFailure(time.Now(), describe(err))
			}
			failures = append(failures, fmt.Errorf("%s: %w", member.spec, err))
			continue
		}
		member.recordAnswer(time.Since(started))
		if usable(reply) {
			return reply, nil
		}
		refused = reply
	}
	if refused != nil {
		return refused, nil
	}
	return nil, errors.Join(failures...)
}

func usable(reply *wire.Message) bool {
	edns, err := reply.EDNS()
	if err != nil || edns != nil && edns.ExtendedRCode != 0 {
		return false
	}
	return reply.RCode == wire.RCodeSuccess || reply.RCode == wire.RCodeNameError
}

func describe(err error) string {
	var certificate *tls.CertificateVerificationError
	var network net.Error
	switch {
	case errors.As(err, &certificate):
		return "certificate was not accepted: " + certificate.Err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timed out"
	}
	return err.Error()
}

func (p *Pool) ordered(now time.Time) []*Upstream {
	waits := make(map[*Upstream]time.Duration, len(p.upstreams))
	for _, member := range p.upstreams {
		waits[member] = member.cooldown(now)
	}
	members := slices.Clone(p.upstreams)
	slices.SortStableFunc(members, func(a, b *Upstream) int { return int(waits[a] - waits[b]) })
	return members
}

func (u *Upstream) cooldown(now time.Time) time.Duration {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	return max(0, u.downUntil.Sub(now))
}

func (u *Upstream) recordAnswer(latency time.Duration) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.answered++
	u.streak = 0
	u.downUntil = time.Time{}
	u.latency = latency
	u.lastError = ""
}

func (u *Upstream) recordFailure(now time.Time, reason string) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.failed++
	u.downUntil = now.Add(min(maxCooldown, firstCooldown<<min(u.streak, maxCooldownShift)))
	u.streak++
	u.lastError = reason
}

func (p *Pool) Status() []Status {
	statuses := make([]Status, len(p.upstreams))
	now := time.Now()
	for index, member := range p.upstreams {
		healthy := member.cooldown(now) == 0
		member.mutex.Lock()
		statuses[index] = Status{
			Address:    member.spec.String(),
			Encrypted:  member.spec.Encrypted(),
			ServerName: member.spec.ServerName,
			Healthy:    healthy,
			Answered:   member.answered,
			Failed:     member.failed,
			Stray:      member.stray.Load(),
			LatencyMS:  float64(member.latency.Microseconds()) / 1000,
			LastError:  member.lastError,
		}
		member.mutex.Unlock()
	}
	return statuses
}

func (p *Pool) Close() {
	for _, member := range p.upstreams {
		member.close()
	}
}
