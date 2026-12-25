package resolver

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sockmap/Resolvane/internal/cache"
	"github.com/sockmap/Resolvane/internal/filter"
	"github.com/sockmap/Resolvane/internal/guard"
	"github.com/sockmap/Resolvane/internal/history"
	"github.com/sockmap/Resolvane/internal/limit"
	"github.com/sockmap/Resolvane/internal/stats"
	"github.com/sockmap/Resolvane/internal/testkit"
	"github.com/sockmap/Resolvane/internal/upstream"
	"github.com/sockmap/Resolvane/internal/wire"
)

var client = netip.MustParseAddr("127.0.0.1")

type bench struct {
	*Resolver
	server *testkit.Server
}

func setup(t testing.TB, handler testkit.Handler, change func(*Options)) bench {
	t.Helper()
	server := testkit.Start(t, handler)
	rules, err := filter.New(filter.Options{
		Block: []string{"ads.example", "cloaked.example"},
		Allow: []string{"fine.ads.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pool := upstream.NewPool([]upstream.Spec{{Scheme: upstream.SchemeUDP, Address: server.Address}}, 500*time.Millisecond)
	t.Cleanup(pool.Close)
	options := Options{
		Filter:    rules,
		Cache:     cache.New(cache.Options{MaxEntries: 100, MaxBytes: 1 << 20, MaxTTL: time.Hour, MaxNegativeTTL: time.Hour}),
		Upstreams: pool,
		Limiter:   limit.New(0, 0, nil),
		Rebinding: guard.NewRebinding(true, []string{"home.example"}),
		History:   history.New(true, 50),
		Stats:     stats.New(nil),
		BlockMode: ModeZero,
		BlockTTL:  60,
	}
	if change != nil {
		change(&options)
	}
	return bench{New(options), server}
}

func queryFor(name string, kind wire.Type) *wire.Message {
	return &wire.Message{
		Header:    wire.Header{ID: 77, RecursionDesired: true},
		Questions: []wire.Question{{Name: testkit.Name(name), Type: kind, Class: wire.ClassIN}},
	}
}

func (b bench) ask(t testing.TB, query *wire.Message, stream bool) *wire.Message {
	t.Helper()
	packed, err := query.Pack(wire.MaxMessageLength)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := wire.Parse(b.Handle(t.Context(), client, packed, stream))
	if err != nil {
		t.Fatal(err)
	}
	if reply.ID != query.ID || !reply.Response || !reply.RecursionAvailable {
		t.Errorf("reply header = %+v", reply.Header)
	}
	return reply
}

func (b bench) askName(t testing.TB, name string, kind wire.Type) *wire.Message {
	return b.ask(t, queryFor(name, kind), false)
}

func data(reply *wire.Message) string {
	var parts []string
	for _, record := range reply.Answers {
		parts = append(parts, record.DataString())
	}
	return strings.Join(parts, " ")
}

func alias(from, to string) wire.Resource {
	return wire.Resource{Name: testkit.Name(from), Type: wire.TypeCNAME, Class: wire.ClassIN, TTL: 60, Data: []byte(testkit.Name(to))}
}

func address(name, value string) wire.Resource {
	return wire.AddressRecord(testkit.Name(name), netip.MustParseAddr(value), 60)
}

func fixedReply(change func(*wire.Message)) testkit.Handler {
	return func(query *wire.Message, _ string) [][]byte { return [][]byte{testkit.Reply(query, change)} }
}

func TestForwardThenCache(t *testing.T) {
	bench := setup(t, testkit.Answer("192.0.2.1", 60), nil)
	if got := data(bench.askName(t, "www.example", wire.TypeA)); got != "192.0.2.1" {
		t.Fatalf("answer = %q", got)
	}
	reply := bench.askName(t, "WwW.Example", wire.TypeA)
	if data(reply) != "192.0.2.1" || reply.Questions[0].Name.String() != "WwW.Example" || reply.Answers[0].Name.String() != "WwW.Example" {
		t.Errorf("cached reply = %+v", reply)
	}
	if got := bench.server.Queries.Load(); got != 1 {
		t.Errorf("upstream saw %d queries", got)
	}
	outcomes := bench.Stats.Snapshot().Outcomes
	if outcomes[stats.Forwarded] != 1 || outcomes[stats.Cached] != 1 {
		t.Errorf("outcomes = %v", outcomes)
	}
}

func TestNegativeAnswersAreCached(t *testing.T) {
	bench := setup(t, fixedReply(func(reply *wire.Message) {
		reply.RCode = wire.RCodeNameError
		reply.Authorities = []wire.Resource{wire.SOARecord(testkit.Name("example"), testkit.Name("ns.example"), testkit.Name("m.example"), 60, 60)}
	}), nil)
	for range 3 {
		if reply := bench.askName(t, "gone.example", wire.TypeA); reply.RCode != wire.RCodeNameError || len(reply.Authorities) != 1 {
			t.Fatalf("reply = %+v", reply)
		}
	}
	if got := bench.server.Queries.Load(); got != 1 {
		t.Errorf("upstream saw %d queries", got)
	}
}

func TestBlocking(t *testing.T) {
	bench := setup(t, testkit.Answer("192.0.2.1", 60), nil)
	if got := data(bench.askName(t, "x.ADS.example", wire.TypeA)); got != "0.0.0.0" {
		t.Errorf("A = %q", got)
	}
	if got := data(bench.askName(t, "ads.example", wire.TypeAAAA)); got != "::" {
		t.Errorf("AAAA = %q", got)
	}
	if reply := bench.askName(t, "ads.example", wire.TypeMX); reply.RCode != wire.RCodeSuccess || len(reply.Answers) != 0 || len(reply.Authorities) != 1 {
		t.Errorf("MX = %+v", reply)
	}
	if bench.server.Queries.Load() != 0 {
		t.Error("a blocked name reached the upstream")
	}
	if got := data(bench.askName(t, "fine.ads.example", wire.TypeA)); got != "192.0.2.1" {
		t.Errorf("allowed name = %q", got)
	}
	newest := bench.History.Newest(4)
	if newest[3].Outcome != "blocked" || newest[3].Rule != "ads.example" || newest[3].Domain != "x.ads.example" || newest[0].Rule != "fine.ads.example" {
		t.Errorf("history = %+v", newest)
	}
}

func TestBlockingWithNameError(t *testing.T) {
	bench := setup(t, testkit.Silent, func(options *Options) { options.BlockMode = ModeNameError })
	query := queryFor("ads.example", wire.TypeA)
	query.Additionals = []wire.Resource{wire.EDNS{PayloadSize: 4096}.Resource()}
	reply := bench.ask(t, query, false)
	if reply.RCode != wire.RCodeNameError {
		t.Errorf("rcode = %v", reply.RCode)
	}
	edns, err := reply.EDNS()
	if err != nil || edns == nil || binary.BigEndian.Uint16(edns.Options[4:]) != wire.ExtendedErrorBlocked {
		t.Errorf("extended error missing: %+v %v", edns, err)
	}
}

func TestPauseLetsNamesThrough(t *testing.T) {
	bench := setup(t, testkit.Answer("192.0.2.1", 60), nil)
	bench.Pause(time.Minute)
	if got := data(bench.askName(t, "ads.example", wire.TypeA)); got != "192.0.2.1" || bench.PauseLeft() <= 0 {
		t.Errorf("paused = %q", got)
	}
	bench.Pause(0)
	if got := data(bench.askName(t, "ads.example", wire.TypeA)); got != "0.0.0.0" {
		t.Errorf("a cached answer slipped past the filter after the pause: %q", got)
	}
}

func TestCloakedTrackerIsBlocked(t *testing.T) {
	bench := setup(t, func(query *wire.Message, _ string) [][]byte {
		name := query.Questions[0].Name.String()
		return [][]byte{testkit.Reply(query, func(reply *wire.Message) {
			reply.Answers = []wire.Resource{alias(name, "middle.example"), alias("middle.example", "t.cloaked.example"), address("t.cloaked.example", "192.0.2.9")}
		})}
	}, nil)
	for range 2 {
		if got := data(bench.askName(t, "metrics.shop.example", wire.TypeA)); got != "0.0.0.0" {
			t.Errorf("cloaked tracker = %q", got)
		}
	}
	if got := data(bench.askName(t, "fine.ads.example", wire.TypeA)); !strings.Contains(got, "192.0.2.9") {
		t.Errorf("an allow rule for the asked name must win: %q", got)
	}
}

func TestUnrelatedRecordsAreRemoved(t *testing.T) {
	bench := setup(t, fixedReply(func(reply *wire.Message) {
		reply.Answers = []wire.Resource{
			address("bank.example", "203.0.113.66"), address("end.example", "192.0.2.4"), alias("start.example", "end.example"),
			{Name: testkit.Name("start.example"), Type: wire.TypeTXT, Class: wire.ClassIN, TTL: 60, Data: []byte("\x01x")},
		}
		reply.Authorities = []wire.Resource{{Name: testkit.Name("example"), Type: wire.TypeNS, Class: wire.ClassIN, TTL: 60, Data: []byte(testkit.Name("evil.example"))}}
		reply.Additionals = []wire.Resource{address("evil.example", "203.0.113.66")}
	}), nil)
	reply := bench.askName(t, "start.example", wire.TypeA)
	if got := data(reply); got != "192.0.2.4 end.example" || len(reply.Authorities) != 0 || len(reply.Additionals) != 0 {
		t.Errorf("reply = %+v", reply)
	}
}

func TestAliasLoopEnds(t *testing.T) {
	bench := setup(t, fixedReply(func(reply *wire.Message) {
		reply.Answers = []wire.Resource{alias("a.example", "b.example"), alias("b.example", "a.example")}
	}), nil)
	if reply := bench.askName(t, "a.example", wire.TypeA); len(reply.Answers) != 2 {
		t.Errorf("reply = %+v", reply)
	}
}

func TestRebindingIsStopped(t *testing.T) {
	bench := setup(t, testkit.Answer("192.168.1.1", 60), nil)
	for range 2 {
		if reply := bench.askName(t, "attacker.example", wire.TypeA); len(reply.Answers) != 0 || reply.RCode != wire.RCodeSuccess {
			t.Errorf("private answer passed: %+v", reply)
		}
	}
	if got := data(bench.askName(t, "nas.home.example", wire.TypeA)); got != "192.168.1.1" {
		t.Errorf("exempt name = %q", got)
	}
	if got := bench.Stats.Snapshot().Outcomes[stats.Rebinding]; got != 2 {
		t.Errorf("rebinding count = %d", got)
	}
}

func TestLocalNamesNeverLeave(t *testing.T) {
	bench := setup(t, testkit.Answer("192.0.2.1", 60), nil)
	if data(bench.askName(t, "app.localhost", wire.TypeA)) != "127.0.0.1" || data(bench.askName(t, "localhost", wire.TypeAAAA)) != "::1" {
		t.Error("localhost is wrong")
	}
	for _, name := range []string{"printer.local", "abc.onion", "1.0.168.192.in-addr.arpa", "5.20.172.in-addr.arpa", "use-application-dns.net", "x.invalid"} {
		if reply := bench.askName(t, name, wire.TypePTR); reply.RCode != wire.RCodeNameError {
			t.Errorf("%s = %v", name, reply.RCode)
		}
	}
	if bench.server.Queries.Load() != 0 {
		t.Error("a local name reached the upstream")
	}
	bench.askName(t, "5.33.172.in-addr.arpa", wire.TypePTR)
	if bench.server.Queries.Load() != 1 {
		t.Error("a public reverse name was kept back")
	}
}

func TestLargeReplyIsTruncatedForPackets(t *testing.T) {
	bench := setup(t, fixedReply(func(reply *wire.Message) {
		for index := range 60 {
			reply.Answers = append(reply.Answers, wire.AddressRecord(testkit.Name("big.example"), netip.AddrFrom4([4]byte{192, 0, 2, byte(index)}), 60))
		}
	}), nil)
	if reply := bench.askName(t, "big.example", wire.TypeA); !reply.Truncated || len(reply.Answers) != 0 {
		t.Errorf("small client got %d answers, truncated %v", len(reply.Answers), reply.Truncated)
	}
	query := queryFor("big.example", wire.TypeA)
	query.Additionals = []wire.Resource{wire.EDNS{PayloadSize: 65000}.Resource()}
	if reply := bench.ask(t, query, false); reply.Truncated || len(reply.Answers) != 60 {
		t.Errorf("EDNS client got %d answers, truncated %v", len(reply.Answers), reply.Truncated)
	}
	if reply := bench.ask(t, queryFor("big.example", wire.TypeA), true); reply.Truncated || len(reply.Answers) != 60 {
		t.Errorf("stream client got %d answers, truncated %v", len(reply.Answers), reply.Truncated)
	}
}

func TestUpstreamFailure(t *testing.T) {
	bench := setup(t, testkit.Silent, nil)
	if reply := bench.askName(t, "www.example", wire.TypeA); reply.RCode != wire.RCodeServerFailure {
		t.Errorf("rcode = %v", reply.RCode)
	}
}

func TestIdenticalQueriesShareOneLookup(t *testing.T) {
	bench := setup(t, func(query *wire.Message, transport string) [][]byte {
		time.Sleep(100 * time.Millisecond)
		return testkit.Answer("192.0.2.1", 0)(query, transport)
	}, nil)
	var group sync.WaitGroup
	for range 50 {
		group.Go(func() {
			if got := data(bench.askName(t, "busy.example", wire.TypeA)); got != "192.0.2.1" {
				t.Errorf("answer = %q", got)
			}
		})
	}
	group.Wait()
	if got := bench.server.Queries.Load(); got > 2 {
		t.Errorf("upstream saw %d queries", got)
	}
}

func TestRejectedQueries(t *testing.T) {
	bench := setup(t, testkit.Answer("192.0.2.1", 60), nil)
	with := func(change func(*wire.Message)) *wire.Message {
		query := queryFor("www.example", wire.TypeA)
		change(query)
		return query
	}
	option := wire.EDNS{PayloadSize: 1232}.Resource()
	cases := map[string]struct {
		query *wire.Message
		want  wire.RCode
	}{
		"status opcode":  {with(func(query *wire.Message) { query.Opcode = 2 }), wire.RCodeNotImplemented},
		"no question":    {with(func(query *wire.Message) { query.Questions = nil }), wire.RCodeFormatError},
		"two questions":  {with(func(query *wire.Message) { query.Questions = append(query.Questions, query.Questions[0]) }), wire.RCodeFormatError},
		"two OPT":        {with(func(query *wire.Message) { query.Additionals = []wire.Resource{option, option} }), wire.RCodeFormatError},
		"chaos class":    {with(func(query *wire.Message) { query.Questions[0].Class = 3 }), wire.RCodeRefused},
		"zone transfer":  {with(func(query *wire.Message) { query.Questions[0].Type = wire.TypeAXFR }), wire.RCodeRefused},
		"any":            {with(func(query *wire.Message) { query.Questions[0].Type = wire.TypeANY }), wire.RCodeNotImplemented},
		"carries answer": {with(func(query *wire.Message) { query.Answers = []wire.Resource{address("a.example", "192.0.2.1")} }), wire.RCodeFormatError},
	}
	for label, test := range cases {
		if got := bench.ask(t, test.query, false).RCode; got != test.want {
			t.Errorf("%s = %v, want %v", label, got, test.want)
		}
	}
	version := with(func(query *wire.Message) {
		query.Additionals = []wire.Resource{wire.EDNS{PayloadSize: 1232, Version: 1}.Resource()}
	})
	if edns, _ := bench.ask(t, version, false).EDNS(); edns == nil || edns.ExtendedRCode != 1 {
		t.Errorf("unknown EDNS version = %+v", edns)
	}
	if bench.server.Queries.Load() != 0 {
		t.Error("a rejected query reached the upstream")
	}
}

func TestMalformedPackets(t *testing.T) {
	bench := setup(t, testkit.Silent, nil)
	for _, packet := range [][]byte{nil, {1, 2, 3}, {0, 1, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0}} {
		if reply := bench.Handle(t.Context(), client, packet, false); reply != nil {
			t.Errorf("%v received %v", packet, reply)
		}
	}
	broken := []byte{9, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}
	reply, err := wire.Parse(bench.Handle(t.Context(), client, broken, false))
	if err != nil || reply.RCode != wire.RCodeFormatError || reply.ID != 0x0909 {
		t.Errorf("pointer loop = %+v, %v", reply, err)
	}
}

func TestRateLimit(t *testing.T) {
	bench := setup(t, testkit.Answer("192.0.2.1", 60), func(options *Options) { options.Limiter = limit.New(1, 3, nil) })
	refused := 0
	for range 10 {
		if bench.askName(t, "www.example", wire.TypeA).RCode == wire.RCodeRefused {
			refused++
		}
	}
	if refused != 7 {
		t.Errorf("refused %d of 10", refused)
	}
}

func FuzzHandle(f *testing.F) {
	bench := setup(f, testkit.Silent, func(options *Options) {
		rules, err := filter.New(filter.Options{Block: []string{"a", "example", "com"}})
		if err != nil {
			f.Fatal(err)
		}
		options.Filter = rules
		options.Upstreams = upstream.NewPool(nil, time.Millisecond)
	})
	packed, err := queryFor("www.example", wire.TypeA).Pack(wire.MaxMessageLength)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(packed, false)
	f.Fuzz(func(t *testing.T, packet []byte, stream bool) {
		reply := bench.Handle(t.Context(), client, packet, stream)
		if reply == nil {
			return
		}
		parsed, err := wire.Parse(reply)
		if err != nil || !parsed.Response || parsed.ID != binary.BigEndian.Uint16(packet) {
			t.Fatalf("invalid reply %v: %v", reply, err)
		}
		if !stream && len(reply) > maxPayload {
			t.Fatalf("packet reply of %d bytes", len(reply))
		}
	})
}

func BenchmarkCachedAnswer(b *testing.B) {
	bench := setup(b, testkit.Answer("192.0.2.1", 3600), nil)
	packed, err := queryFor("www.example", wire.TypeA).Pack(wire.MaxMessageLength)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		bench.Handle(b.Context(), client, packed, false)
	}
}
