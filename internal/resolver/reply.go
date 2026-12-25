package resolver

import "github.com/sockmap/Resolvane/internal/wire"

func bareReply(query wire.Header, code wire.RCode) []byte {
	reply := wire.Message{Header: replyHeader(query, code)}
	packed, err := reply.Pack(minPayload)
	if err != nil {
		return nil
	}
	return packed
}

func replyHeader(query wire.Header, code wire.RCode) wire.Header {
	return wire.Header{
		ID:                 query.ID,
		Response:           true,
		Opcode:             query.Opcode,
		RecursionDesired:   query.RecursionDesired,
		RecursionAvailable: true,
		CheckingDisabled:   query.CheckingDisabled,
		RCode:              code,
	}
}

func finish(query *wire.Message, edns *wire.EDNS, answered result, stream bool) []byte {
	reply := wire.Message{
		Header:      replyHeader(query.Header, answered.message.RCode),
		Questions:   query.Questions,
		Answers:     withAskedName(query, answered.message.Answers),
		Authorities: answered.message.Authorities,
	}
	reply.Truncated = answered.message.Truncated
	limit := minPayload
	if edns != nil {
		limit = min(max(int(edns.PayloadSize), minPayload), maxPayload)
		options := wire.EDNS{
			PayloadSize:   maxPayload,
			ExtendedRCode: uint8(answered.message.RCode >> 4),
			DNSSECOK:      edns.DNSSECOK,
		}
		if answered.extended != 0 {
			options.Options = wire.ExtendedError(answered.extended, answered.note)
		}
		reply.Additionals = []wire.Resource{options.Resource()}
	}
	if stream {
		limit = wire.MaxMessageLength
	}
	packed, err := reply.PackTruncating(limit)
	if err != nil {
		return bareReply(query.Header, wire.RCodeServerFailure)
	}
	return packed
}

func withAskedName(query *wire.Message, answers []wire.Resource) []wire.Resource {
	if len(query.Questions) != 1 {
		return nil
	}
	asked := query.Questions[0].Name
	named := make([]wire.Resource, len(answers))
	for index, record := range answers {
		if record.Name.Equal(asked) {
			record.Name = asked
		}
		named[index] = record
	}
	return named
}
