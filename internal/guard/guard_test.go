package guard

import (
	"net/netip"
	"testing"

	"github.com/sockmap/Resolvane/internal/wire"
)

func TestIsPrivate(t *testing.T) {
	cases := map[string]bool{
		"0.0.0.0": true, "0.1.2.3": true, "10.255.0.1": true, "100.64.0.1": true, "100.128.0.1": false,
		"127.0.0.53": true, "169.254.169.254": true, "172.15.255.255": false, "172.16.0.1": true, "172.32.0.1": false,
		"192.168.1.1": true, "192.169.0.1": false, "8.8.8.8": false, "255.255.255.255": true,
		"::": true, "::1": true, "fd12::1": true, "fe80::1%eth0": true, "2606:4700::1111": false,
		"::ffff:192.168.0.1": true, "::ffff:8.8.8.8": false, "::7f00:1": true,
		"64:ff9b::a00:1": true, "64:ff9b::808:808": false, "2002:c0a8:101::1": true, "2002:808:808::1": false,
	}
	for text, want := range cases {
		if got := IsPrivate(netip.MustParseAddr(text)); got != want {
			t.Errorf("IsPrivate(%s) = %v", text, got)
		}
	}
}

func TestIsLocalNetwork(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.0/24": true, "10.0.0.0/8": true, "10.0.0.0/7": false, "0.0.0.0/0": false, "::/0": false,
		"fd00::/64": true, "8.8.8.0/24": false, "192.0.0.0/8": false, "127.0.0.1/32": true,
	}
	for text, want := range cases {
		if got := IsLocalNetwork(netip.MustParsePrefix(text)); got != want {
			t.Errorf("IsLocalNetwork(%s) = %v", text, got)
		}
	}
}

func TestSuspicious(t *testing.T) {
	address := func(text string) *wire.Message {
		return &wire.Message{Answers: []wire.Resource{wire.AddressRecord(wire.Root, netip.MustParseAddr(text), 1)}}
	}
	hint := &wire.Message{Answers: []wire.Resource{{Type: wire.TypeHTTPS, Data: []byte{0, 1, 0, 0, 4, 0, 4, 192, 168, 0, 1}}}}
	broken := &wire.Message{Answers: []wire.Resource{{Type: wire.TypeHTTPS, Data: []byte{0, 1, 0, 0, 4, 0, 4, 192}}}}
	extra := &wire.Message{Additionals: address("10.0.0.1").Answers}
	guard := NewRebinding(true, []string{"home.example"})
	cases := []struct {
		label  string
		domain string
		reply  *wire.Message
		want   bool
	}{
		{"public", "a.test", address("8.8.8.8"), false},
		{"private", "a.test", address("192.168.0.1"), true},
		{"exempt", "NAS.home.example", address("192.168.0.1"), false},
		{"lookalike", "nothome.example", address("192.168.0.1"), true},
		{"service hint", "a.test", hint, true},
		{"broken service record", "a.test", broken, true},
		{"additional section", "a.test", extra, true},
	}
	for _, test := range cases {
		if got := guard.Suspicious(test.domain, test.reply); got != test.want {
			t.Errorf("%s: %v", test.label, got)
		}
	}
	if NewRebinding(false, nil).Suspicious("a.test", address("10.0.0.1")) {
		t.Error("disabled guard still reports")
	}
}
