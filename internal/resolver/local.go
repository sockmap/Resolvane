package resolver

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/sockmap/Resolvane/internal/wire"
)

const firefoxCanary = "use-application-dns.net"

var neverForwarded = localZones()

func localZones() map[string]bool {
	zones := map[string]bool{
		firefoxCanary: true, "invalid": true, "local": true, "onion": true,
		"0.in-addr.arpa": true, "10.in-addr.arpa": true, "127.in-addr.arpa": true,
		"168.192.in-addr.arpa": true, "254.169.in-addr.arpa": true, "255.255.255.255.in-addr.arpa": true,
		"c.f.ip6.arpa": true, "d.f.ip6.arpa": true,
		"8.e.f.ip6.arpa": true, "9.e.f.ip6.arpa": true, "a.e.f.ip6.arpa": true, "b.e.f.ip6.arpa": true,
		strings.Repeat("0.", 32) + "ip6.arpa": true, "1." + strings.Repeat("0.", 31) + "ip6.arpa": true,
	}
	for second := 16; second < 32; second++ {
		zones[strconv.Itoa(second)+".172.in-addr.arpa"] = true
	}
	for second := 64; second < 128; second++ {
		zones[strconv.Itoa(second)+".100.in-addr.arpa"] = true
	}
	return zones
}

func isLocalhost(domain string) bool {
	return domain == "localhost" || strings.HasSuffix(domain, ".localhost")
}

func staysLocal(domain string) bool {
	for rest := domain; rest != ""; _, rest, _ = strings.Cut(rest, ".") {
		if neverForwarded[rest] {
			return true
		}
	}
	return false
}

func fixedAddress(kind wire.Type, four, six string) (netip.Addr, bool) {
	switch kind {
	case wire.TypeA:
		return netip.MustParseAddr(four), true
	case wire.TypeAAAA:
		return netip.MustParseAddr(six), true
	}
	return netip.Addr{}, false
}
