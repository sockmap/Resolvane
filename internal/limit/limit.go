package limit

import (
	"net/netip"
	"sync"
	"time"
)

const maxClients = 4096

type bucket struct {
	tokens  float64
	updated time.Time
}

type Limiter struct {
	perSecond float64
	burst     float64
	now       func() time.Time
	mutex     sync.Mutex
	clients   map[netip.Prefix]bucket
}

func New(perSecond, burst int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		perSecond: float64(perSecond),
		burst:     float64(burst),
		now:       now,
		clients:   map[netip.Prefix]bucket{},
	}
}

func (l *Limiter) Allow(client netip.Addr) bool {
	if l.perSecond <= 0 {
		return true
	}
	key := clientKey(client)
	now := l.now()
	l.mutex.Lock()
	defer l.mutex.Unlock()
	state, known := l.clients[key]
	if !known {
		if len(l.clients) >= maxClients && !l.makeRoom(now) {
			return false
		}
		state = bucket{tokens: l.burst, updated: now}
	}
	state.tokens = l.refilled(state, now)
	state.updated = now
	allowed := state.tokens >= 1
	if allowed {
		state.tokens--
	}
	l.clients[key] = state
	return allowed
}

func (l *Limiter) refilled(state bucket, now time.Time) float64 {
	return min(l.burst, state.tokens+max(0, now.Sub(state.updated).Seconds())*l.perSecond)
}

func (l *Limiter) makeRoom(now time.Time) bool {
	for key, state := range l.clients {
		if l.refilled(state, now) >= l.burst {
			delete(l.clients, key)
		}
	}
	return len(l.clients) < maxClients
}

func clientKey(client netip.Addr) netip.Prefix {
	client = client.Unmap().WithZone("")
	bits := 32
	if client.Is6() {
		bits = 64
	}
	key, _ := client.Prefix(bits)
	return key
}
