package guard

import (
	"net/netip"
	"strings"

	"github.com/sockmap/Resolvane/internal/wire"
)

var privateNetworks = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.168.0.0/16", "255.255.255.255/32",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "fec0::/10",
)

var clientNetworks = prefixes(
	"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::1/128", "fc00::/7", "fe80::/10",
)

var embeddingNetworks = []struct {
	prefix netip.Prefix
	offset int
}{
	{netip.MustParsePrefix("::/96"), 12},
	{netip.MustParsePrefix("64:ff9b::/96"), 12},
	{netip.MustParsePrefix("2002::/16"), 2},
}

func prefixes(texts ...string) []netip.Prefix {
	parsed := make([]netip.Prefix, len(texts))
	for index, text := range texts {
		parsed[index] = netip.MustParsePrefix(text)
	}
	return parsed
}

func IsPrivate(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	for _, network := range privateNetworks {
		if network.Contains(address) {
			return true
		}
	}
	if !address.Is6() {
		return false
	}
	bytes := address.As16()
	for _, embedding := range embeddingNetworks {
		if embedding.prefix.Contains(address) {
			inner, _ := netip.AddrFromSlice(bytes[embedding.offset : embedding.offset+4])
			return IsPrivate(inner)
		}
	}
	return false
}

func IsLocalNetwork(network netip.Prefix) bool {
	for _, allowed := range clientNetworks {
		if allowed.Bits() <= network.Bits() && allowed.Contains(network.Addr()) {
			return true
		}
	}
	return false
}

type Rebinding struct {
	enabled bool
	allowed map[string]bool
}

func NewRebinding(enabled bool, allowed []string) *Rebinding {
	rebinding := &Rebinding{enabled: enabled, allowed: map[string]bool{}}
	for _, domain := range allowed {
		rebinding.allowed[domain] = true
	}
	return rebinding
}

func (r *Rebinding) Exempt(domain string) bool {
	for rest := strings.ToLower(domain); rest != ""; _, rest, _ = strings.Cut(rest, ".") {
		if r.allowed[rest] {
			return true
		}
	}
	return false
}

func (r *Rebinding) Suspicious(domain string, reply *wire.Message) bool {
	if !r.enabled || r.Exempt(domain) {
		return false
	}
	for _, records := range [][]wire.Resource{reply.Answers, reply.Authorities, reply.Additionals} {
		for _, record := range records {
			addresses, err := record.Addresses()
			if err != nil {
				return true
			}
			for _, address := range addresses {
				if IsPrivate(address) {
					return true
				}
			}
		}
	}
	return false
}
