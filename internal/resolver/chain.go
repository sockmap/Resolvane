package resolver

import (
	"slices"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	typeRRSIG     wire.Type = 46
	maxAliasChain           = 16
)

func aliasChain(question wire.Question, answers []wire.Resource) []wire.Name {
	targets := map[wire.Name]wire.Name{}
	for _, record := range answers {
		if target, isAlias := record.Target(); isAlias && record.Type == wire.TypeCNAME {
			targets[record.Name.Fold()] = target.Fold()
		}
	}
	chain := []wire.Name{question.Name.Fold()}
	for len(chain) <= maxAliasChain {
		target, found := targets[chain[len(chain)-1]]
		if !found || slices.Contains(chain, target) {
			break
		}
		chain = append(chain, target)
	}
	return chain
}

func relevantAnswers(question wire.Question, answers []wire.Resource, chain []wire.Name) []wire.Resource {
	var kept []wire.Resource
	for _, record := range answers {
		if record.Class != question.Class {
			continue
		}
		owner := record.Name.Fold()
		inChain := slices.Contains(chain, owner)
		switch record.Type {
		case question.Type, wire.TypeCNAME:
			if inChain {
				kept = append(kept, record)
			}
		case wire.TypeDNAME, typeRRSIG:
			if inChain || slices.ContainsFunc(chain, func(name wire.Name) bool { return isWithin(name, owner) }) {
				kept = append(kept, record)
			}
		}
	}
	return kept
}

func isWithin(name, zone wire.Name) bool {
	if zone == wire.Root {
		return false
	}
	for rest := name; rest != wire.Root; rest = rest.Parent() {
		if rest == zone {
			return true
		}
	}
	return false
}

func clean(question wire.Question, reply *wire.Message, keepProofs bool) *wire.Message {
	cleaned := &wire.Message{
		Header:    wire.Header{RCode: reply.RCode, Truncated: reply.Truncated},
		Questions: []wire.Question{question},
	}
	cleaned.Answers = relevantAnswers(question, reply.Answers, aliasChain(question, reply.Answers))
	for _, record := range reply.Authorities {
		if keepProofs || record.Type == wire.TypeSOA {
			cleaned.Authorities = append(cleaned.Authorities, record)
		}
	}
	return cleaned
}
