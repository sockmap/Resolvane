package cache

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

type clock struct{ now time.Time }

func (c *clock) advance(by time.Duration) { c.now = c.now.Add(by) }

func newCache(options Options) (*Cache, *clock) {
	fake := &clock{now: time.Unix(1_700_000_000, 0)}
	if options.MaxEntries == 0 {
		options.MaxEntries = 100
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = 1 << 20
	}
	if options.MaxTTL == 0 {
		options.MaxTTL = 24 * time.Hour
	}
	if options.MaxNegativeTTL == 0 {
		options.MaxNegativeTTL = time.Hour
	}
	options.Now = func() time.Time { return fake.now }
	return New(options), fake
}

func name(text string) wire.Name {
	parsed, err := wire.ParseName(text)
	if err != nil {
		panic(err)
	}
	return parsed
}

func keyFor(text string) Key {
	return Key{Name: name(text), Type: wire.TypeA, Class: wire.ClassIN}
}

func positive(text string, ttls ...uint32) *wire.Message {
	message := &wire.Message{Questions: []wire.Question{{Name: name(text), Type: wire.TypeA, Class: wire.ClassIN}}}
	for index, ttl := range ttls {
		address := netip.AddrFrom4([4]byte{192, 0, 2, byte(index)})
		message.Answers = append(message.Answers, wire.AddressRecord(name(text), address, ttl))
	}
	return message
}

func negative(text string, code wire.RCode, ttl, minimum uint32) *wire.Message {
	message := positive(text)
	message.RCode = code
	message.Authorities = []wire.Resource{wire.SOARecord(name("example"), name("ns.example"), name("m.example"), ttl, minimum)}
	return message
}

func TestExpiryFollowsLowestTTL(t *testing.T) {
	cache, clock := newCache(Options{})
	cache.Put(keyFor("a.example"), positive("a.example", 100, 30))
	clock.advance(29 * time.Second)
	message, found := cache.Get(keyFor("A.EXAMPLE"))
	if !found || message.Answers[0].TTL != 71 || message.Answers[1].TTL != 1 {
		t.Fatalf("after 29 s: %v %+v", found, message)
	}
	clock.advance(time.Second)
	if _, found := cache.Get(keyFor("a.example")); found {
		t.Error("entry outlived its lowest TTL")
	}
	if stats := cache.Stats(); stats.Entries != 0 || stats.Bytes != 0 || stats.Hits != 1 || stats.Misses != 1 {
		t.Errorf("stats = %+v", stats)
	}
}

func TestStoredMessageIsNotChangedByReads(t *testing.T) {
	cache, clock := newCache(Options{})
	cache.Put(keyFor("a.example"), positive("a.example", 100))
	clock.advance(10 * time.Second)
	first, _ := cache.Get(keyFor("a.example"))
	first.Answers[0].TTL = 5
	second, _ := cache.Get(keyFor("a.example"))
	if second.Answers[0].TTL != 90 {
		t.Errorf("ttl = %d, want 90", second.Answers[0].TTL)
	}
}

func TestLifetimeRules(t *testing.T) {
	truncated := positive("a.example", 60)
	truncated.Truncated = true
	failure := positive("a.example", 60)
	failure.RCode = wire.RCodeServerFailure
	alias := negative("a.example", wire.RCodeSuccess, 300, 300)
	alias.Answers = []wire.Resource{{Name: name("a.example"), Type: wire.TypeCNAME, Class: wire.ClassIN, TTL: 20, Data: []byte(name("b.example"))}}
	cases := map[string]struct {
		message *wire.Message
		want    time.Duration
	}{
		"positive":                  {positive("a.example", 60), time.Minute},
		"zero ttl":                  {positive("a.example", 60, 0), 0},
		"ttl with the top bit":      {positive("a.example", 1<<31), 0},
		"capped":                    {positive("a.example", 1<<31-1), 24 * time.Hour},
		"nxdomain by minimum":       {negative("a.example", wire.RCodeNameError, 900, 45), 45 * time.Second},
		"nxdomain by soa ttl":       {negative("a.example", wire.RCodeNameError, 20, 45), 20 * time.Second},
		"nodata":                    {negative("a.example", wire.RCodeSuccess, 900, 60), time.Minute},
		"negative capped":           {negative("a.example", wire.RCodeNameError, 1<<30, 1<<30), time.Hour},
		"nxdomain without soa":      {&wire.Message{Header: wire.Header{RCode: wire.RCodeNameError}}, 0},
		"nodata without soa":        {positive("a.example"), 0},
		"alias without a target":    {alias, 20 * time.Second},
		"truncated":                 {truncated, 0},
		"server failure not stored": {failure, 0},
	}
	cache, _ := newCache(Options{})
	for label, test := range cases {
		if got := cache.lifetime(test.message); got != test.want {
			t.Errorf("%s: %v, want %v", label, got, test.want)
		}
		if stored := cache.Put(keyFor("a.example"), test.message); stored != (test.want > 0) {
			t.Errorf("%s: stored = %v", label, stored)
		}
	}
}

func TestLeastRecentlyUsedIsEvicted(t *testing.T) {
	cache, _ := newCache(Options{MaxEntries: 2})
	cache.Put(keyFor("a.example"), positive("a.example", 60))
	cache.Put(keyFor("b.example"), positive("b.example", 60))
	cache.Get(keyFor("a.example"))
	cache.Put(keyFor("c.example"), positive("c.example", 60))
	_, hasA := cache.Get(keyFor("a.example"))
	_, hasB := cache.Get(keyFor("b.example"))
	if !hasA || hasB || cache.Stats().Evictions != 1 {
		t.Errorf("a=%v b=%v stats=%+v", hasA, hasB, cache.Stats())
	}
}

func TestByteLimit(t *testing.T) {
	one := sizeOf(positive("h0.example", 60))
	cache, _ := newCache(Options{MaxBytes: 3 * one})
	for index := range 9 {
		host := fmt.Sprintf("h%d.example", index)
		cache.Put(keyFor(host), positive(host, 60))
	}
	if stats := cache.Stats(); stats.Entries != 3 || stats.Bytes != 3*one {
		t.Errorf("stats = %+v, one entry is %d bytes", stats, one)
	}
	if cache.Put(keyFor("big.example"), positive("big.example", make([]uint32, 100)...)) {
		t.Error("an entry over the whole limit was stored")
	}
	cache.Flush()
	if stats := cache.Stats(); stats.Entries != 0 || stats.Bytes != 0 {
		t.Errorf("after flush: %+v", stats)
	}
}

func TestKeysKeepVariantsApart(t *testing.T) {
	cache, _ := newCache(Options{})
	cache.Put(keyFor("a.example"), positive("a.example", 60))
	variant := keyFor("a.example")
	variant.DNSSECOK = true
	if _, found := cache.Get(variant); found {
		t.Error("a DNSSEC query received a plain answer")
	}
}

func TestConcurrentUse(t *testing.T) {
	cache := New(Options{MaxEntries: 50, MaxBytes: 1 << 20, MaxTTL: time.Hour, MaxNegativeTTL: time.Hour})
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for index := range 2000 {
				host := fmt.Sprintf("h%d.example", index%80)
				cache.Put(keyFor(host), positive(host, 60))
				cache.Get(keyFor(host))
			}
		})
	}
	group.Wait()
	if stats := cache.Stats(); stats.Entries != 50 {
		t.Errorf("entries = %d", stats.Entries)
	}
}
