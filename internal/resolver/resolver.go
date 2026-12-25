package resolver

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sockmap/Resolvane/internal/cache"
	"github.com/sockmap/Resolvane/internal/filter"
	"github.com/sockmap/Resolvane/internal/guard"
	"github.com/sockmap/Resolvane/internal/history"
	"github.com/sockmap/Resolvane/internal/limit"
	"github.com/sockmap/Resolvane/internal/stats"
	"github.com/sockmap/Resolvane/internal/upstream"
	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	minPayload                          = 512
	maxPayload                          = 1232
	extendedErrorNoUpstream             = 22
	extendedErrorNotSupported           = 21
	localTTL                            = 3600
	ModeZero                            = "zero"
	ModeNameError                       = "nxdomain"
	responsibleName           wire.Name = "\x09resolvane\x07invalid\x00"
)

type Options struct {
	Filter    *filter.Filter
	Cache     *cache.Cache
	Upstreams *upstream.Pool
	Limiter   *limit.Limiter
	Rebinding *guard.Rebinding
	History   *history.History
	Stats     *stats.Stats
	BlockMode string
	BlockTTL  uint32
}

type Resolver struct {
	Options
	flights     flights
	pausedUntil atomic.Int64
}

func New(options Options) *Resolver {
	return &Resolver{Options: options, flights: flights{active: map[cache.Key]*flight{}}}
}

func (r *Resolver) Pause(duration time.Duration) {
	if duration <= 0 {
		r.pausedUntil.Store(0)
		return
	}
	r.pausedUntil.Store(time.Now().Add(duration).UnixNano())
}

func (r *Resolver) PauseLeft() time.Duration {
	return max(0, time.Until(time.Unix(0, r.pausedUntil.Load())))
}

type result struct {
	message  *wire.Message
	outcome  stats.Outcome
	decision filter.Decision
	extended uint16
	note     string
}

func (r *Resolver) Handle(ctx context.Context, client netip.Addr, packet []byte, stream bool) []byte {
	started := time.Now()
	header, err := wire.ParseHeader(packet)
	if err != nil || header.Response {
		return nil
	}
	if !r.Limiter.Allow(client) {
		r.Stats.Count(stats.Limited)
		return bareReply(header, wire.RCodeRefused)
	}
	query, err := wire.Parse(packet)
	if err != nil {
		r.Stats.Count(stats.Rejected)
		return bareReply(header, wire.RCodeFormatError)
	}
	edns, code := inspect(query)
	if code != wire.RCodeSuccess {
		r.Stats.Count(stats.Rejected)
		return finish(query, edns, result{message: &wire.Message{Header: wire.Header{RCode: code}}, extended: extendedErrorNotSupported}, stream)
	}
	answered := r.resolve(ctx, query, edns != nil && edns.DNSSECOK)
	r.Stats.Count(answered.outcome)
	r.History.Record(history.Entry{
		Time:     started,
		Domain:   query.Questions[0].Name.Fold().String(),
		Type:     query.Questions[0].Type.String(),
		Outcome:  string(answered.outcome),
		Rule:     answered.decision.Rule,
		List:     answered.decision.List,
		Duration: float64(time.Since(started).Microseconds()) / 1000,
	})
	return finish(query, edns, answered, stream)
}

func inspect(query *wire.Message) (*wire.EDNS, wire.RCode) {
	if query.Opcode != 0 {
		return nil, wire.RCodeNotImplemented
	}
	edns, err := query.EDNS()
	if err != nil || len(query.Questions) != 1 || len(query.Answers) > 0 || query.Truncated {
		return nil, wire.RCodeFormatError
	}
	if edns != nil && edns.Version != 0 {
		return edns, wire.RCodeBadVersion
	}
	question := query.Questions[0]
	switch question.Type {
	case wire.TypeOPT:
		return edns, wire.RCodeFormatError
	case wire.TypeANY:
		return edns, wire.RCodeNotImplemented
	case wire.TypeAXFR, wire.TypeIXFR, wire.TypeMAILA, wire.TypeMAILB:
		return edns, wire.RCodeRefused
	}
	if question.Class != wire.ClassIN {
		return edns, wire.RCodeRefused
	}
	return edns, wire.RCodeSuccess
}

func (r *Resolver) resolve(ctx context.Context, query *wire.Message, dnssec bool) result {
	question := query.Questions[0]
	domain := question.Name.Fold().String()
	if isLocalhost(domain) {
		return result{message: r.fixed(question, "127.0.0.1", "::1", localTTL), outcome: stats.Local}
	}
	if staysLocal(domain) && !r.Rebinding.Exempt(domain) {
		return result{message: negative(question, wire.RCodeNameError, localTTL), outcome: stats.Local}
	}
	filtering := r.PauseLeft() == 0
	var decision filter.Decision
	if filtering {
		if decision = r.Filter.Check(domain); decision.Blocked {
			return r.blocked(question, decision)
		}
	}
	answered := r.lookup(ctx, query, dnssec)
	answered.decision = decision
	if answered.outcome == stats.Failed {
		return answered
	}
	if r.Rebinding.Suspicious(domain, answered.message) {
		return result{
			message: negative(question, wire.RCodeSuccess, r.BlockTTL), outcome: stats.Rebinding,
			extended: wire.ExtendedErrorFiltered, note: "private address in a public answer",
		}
	}
	if filtering && !decision.Allowed {
		if alias, found := r.blockedAlias(question, answered.message); found {
			return r.blocked(question, alias)
		}
	}
	return answered
}

func (r *Resolver) blockedAlias(question wire.Question, message *wire.Message) (filter.Decision, bool) {
	names := aliasChain(question, message.Answers)[1:]
	for _, record := range message.Answers {
		if target, found := record.ServiceTarget(); found && target != wire.Root {
			names = append(names, target)
		}
	}
	for _, name := range names {
		if decision := r.Filter.Check(name.Fold().String()); decision.Blocked {
			return decision, true
		}
	}
	return filter.Decision{}, false
}

func (r *Resolver) lookup(ctx context.Context, query *wire.Message, dnssec bool) result {
	question := query.Questions[0]
	key := cache.Key{
		Name: question.Name, Type: question.Type, Class: question.Class,
		DNSSECOK: dnssec, CheckingDisabled: query.CheckingDisabled,
	}
	if message, found := r.Cache.Get(key); found {
		return result{message: message, outcome: stats.Cached}
	}
	message, err := r.flights.join(ctx, key, func() (*wire.Message, error) { return r.fetch(key, question) })
	if err != nil {
		return result{
			message: &wire.Message{Header: wire.Header{RCode: wire.RCodeServerFailure}}, outcome: stats.Failed,
			extended: extendedErrorNoUpstream, note: "no upstream answered",
		}
	}
	if message.RCode != wire.RCodeSuccess && message.RCode != wire.RCodeNameError {
		return result{message: message, outcome: stats.Failed}
	}
	return result{message: message, outcome: stats.Forwarded}
}

func (r *Resolver) fetch(key cache.Key, question wire.Question) (*wire.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.Upstreams.TotalTimeout())
	defer cancel()
	reply, err := r.Upstreams.Exchange(ctx, upstream.Query{
		Question: question, DNSSECOK: key.DNSSECOK, CheckingDisabled: key.CheckingDisabled,
	})
	if err != nil {
		return nil, err
	}
	cleaned := clean(question, reply, key.DNSSECOK)
	r.Cache.Put(key, cleaned)
	return cleaned, nil
}

func (r *Resolver) blocked(question wire.Question, decision filter.Decision) result {
	message := negative(question, wire.RCodeNameError, r.BlockTTL)
	if r.BlockMode == ModeZero {
		message = r.fixed(question, "0.0.0.0", "::", r.BlockTTL)
	}
	return result{
		message: message, outcome: stats.Blocked, decision: decision,
		extended: wire.ExtendedErrorBlocked, note: "blocked by " + decision.List,
	}
}

func (r *Resolver) fixed(question wire.Question, four, six string, ttl uint32) *wire.Message {
	address, found := fixedAddress(question.Type, four, six)
	if !found {
		return negative(question, wire.RCodeSuccess, ttl)
	}
	return &wire.Message{Answers: []wire.Resource{wire.AddressRecord(question.Name, address, ttl)}}
}

func negative(question wire.Question, code wire.RCode, ttl uint32) *wire.Message {
	return &wire.Message{
		Header:      wire.Header{RCode: code},
		Authorities: []wire.Resource{wire.SOARecord(question.Name, responsibleName, responsibleName, ttl, ttl)},
	}
}
