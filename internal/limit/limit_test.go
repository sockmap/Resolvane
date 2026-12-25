package limit

import (
	"net/netip"
	"testing"
	"time"
)

func newLimiter(perSecond, burst int) (*Limiter, *time.Time) {
	now := time.Unix(1_700_000_000, 0)
	return New(perSecond, burst, func() time.Time { return now }), &now
}

func countAllowed(limiter *Limiter, client string, attempts int) int {
	allowed := 0
	for range attempts {
		if limiter.Allow(netip.MustParseAddr(client)) {
			allowed++
		}
	}
	return allowed
}

func TestBurstThenRefill(t *testing.T) {
	limiter, now := newLimiter(10, 5)
	if got := countAllowed(limiter, "127.0.0.1", 20); got != 5 {
		t.Errorf("burst allowed %d", got)
	}
	*now = now.Add(300 * time.Millisecond)
	if got := countAllowed(limiter, "127.0.0.1", 20); got != 3 {
		t.Errorf("after 300 ms allowed %d", got)
	}
	*now = now.Add(time.Hour)
	if got := countAllowed(limiter, "127.0.0.1", 20); got != 5 {
		t.Errorf("tokens grew past the burst: %d", got)
	}
}

func TestClientsAreSeparate(t *testing.T) {
	limiter, _ := newLimiter(1, 2)
	countAllowed(limiter, "127.0.0.1", 5)
	if got := countAllowed(limiter, "127.0.0.2", 5); got != 2 {
		t.Errorf("second client allowed %d", got)
	}
	if got := countAllowed(limiter, "::ffff:127.0.0.1", 5); got != 0 {
		t.Errorf("mapped address escaped its limit: %d", got)
	}
	countAllowed(limiter, "fd00::1", 5)
	if got := countAllowed(limiter, "fd00::2", 5); got != 0 {
		t.Errorf("same /64 escaped its limit: %d", got)
	}
}

func TestTableStaysBounded(t *testing.T) {
	limiter, now := newLimiter(1, 1)
	address := netip.MustParseAddr("10.0.0.0")
	for range maxClients {
		limiter.Allow(address)
		address = address.Next()
	}
	if limiter.Allow(address) || len(limiter.clients) != maxClients {
		t.Errorf("table holds %d busy clients", len(limiter.clients))
	}
	*now = now.Add(2 * time.Second)
	if !limiter.Allow(address) || len(limiter.clients) != 1 {
		t.Errorf("idle clients were not removed: %d", len(limiter.clients))
	}
}

func TestZeroDisables(t *testing.T) {
	limiter, _ := newLimiter(0, 0)
	if got := countAllowed(limiter, "127.0.0.1", 100); got != 100 {
		t.Errorf("allowed %d", got)
	}
}
