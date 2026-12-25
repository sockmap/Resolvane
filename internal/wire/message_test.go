package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func sampleMessage(t testing.TB) *Message {
	host := mustName(t, "www.example.com")
	zone := mustName(t, "example.com")
	mail := mustName(t, "mail.example.com")
	return &Message{
		Header:    Header{ID: 0xBEEF, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []Question{{Name: host, Type: TypeA, Class: ClassIN}},
		Answers: []Resource{
			{Name: host, Type: TypeCNAME, Class: ClassIN, TTL: 300, Data: []byte(zone)},
			AddressRecord(zone, netip.MustParseAddr("192.0.2.7"), 60),
			AddressRecord(zone, netip.MustParseAddr("2001:db8::7"), 60),
			{Name: zone, Type: TypeMX, Class: ClassIN, TTL: 5, Data: append([]byte{0, 10}, mail...)},
			{Name: zone, Type: TypeTXT, Class: ClassIN, TTL: 5, Data: []byte("\x05hello\x05world")},
			{Name: zone, Type: TypeSRV, Class: ClassIN, TTL: 5, Data: append([]byte{0, 1, 0, 2, 0, 80}, mail...)},
		},
		Authorities: []Resource{SOARecord(zone, mail, zone, 900, 120)},
		Additionals: []Resource{EDNS{PayloadSize: 1232, DNSSECOK: true}.Resource()},
	}
}

func TestMessageRoundTrip(t *testing.T) {
	original := sampleMessage(t)
	packed, err := original.Pack(MaxMessageLength)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(packed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, parsed) {
		t.Errorf("round trip changed the message\n got %+v\nwant %+v", parsed, original)
	}
	if count := bytes.Count(packed, []byte("\x07example")); count != 2 {
		t.Errorf("example appears %d times, only the SRV target may repeat it", count)
	}
}

func TestIndependentParserReadsOurMessages(t *testing.T) {
	packed, err := sampleMessage(t).Pack(MaxMessageLength)
	if err != nil {
		t.Fatal(err)
	}
	var other dnsmessage.Message
	if err := other.Unpack(packed); err != nil {
		t.Fatal(err)
	}
	if other.ID != 0xBEEF || !other.Response || len(other.Answers) != 6 {
		t.Fatalf("unexpected header or counts: %+v", other.Header)
	}
	if alias := other.Answers[0].Body.(*dnsmessage.CNAMEResource); alias.CNAME.String() != "example.com." {
		t.Errorf("cname = %s", alias.CNAME)
	}
	if address := other.Answers[1].Body.(*dnsmessage.AResource); address.A != [4]byte{192, 0, 2, 7} {
		t.Errorf("a = %v", address.A)
	}
	if mail := other.Answers[3].Body.(*dnsmessage.MXResource); mail.Pref != 10 || mail.MX.String() != "mail.example.com." {
		t.Errorf("mx = %+v", mail)
	}
	if service := other.Answers[5].Body.(*dnsmessage.SRVResource); service.Port != 80 || service.Target.String() != "mail.example.com." {
		t.Errorf("srv = %+v", service)
	}
	if start := other.Authorities[0].Body.(*dnsmessage.SOAResource); start.MinTTL != 120 || start.NS.String() != "mail.example.com." {
		t.Errorf("soa = %+v", start)
	}
}

func independentMessage(t testing.TB) []byte {
	name := dnsmessage.MustNewName("deep.host.example.org.")
	target := dnsmessage.MustNewName("other.example.org.")
	header := func(kind dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name, Type: kind, Class: dnsmessage.ClassINET, TTL: 77}
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 4242, Response: true, RCode: dnsmessage.RCodeNameError},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeALL, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: header(dnsmessage.TypeNS), Body: &dnsmessage.NSResource{NS: target}},
			{Header: header(dnsmessage.TypePTR), Body: &dnsmessage.PTRResource{PTR: target}},
			{Header: header(dnsmessage.TypeMX), Body: &dnsmessage.MXResource{Pref: 3, MX: target}},
			{Header: header(dnsmessage.TypeTXT), Body: &dnsmessage.TXTResource{TXT: []string{"one", "two"}}},
			{Header: header(dnsmessage.TypeSOA), Body: &dnsmessage.SOAResource{NS: target, MBox: name, Serial: 9, MinTTL: 11}},
		},
	}
	packed, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func TestWeReadIndependentMessages(t *testing.T) {
	parsed, err := Parse(independentMessage(t))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ID != 4242 || parsed.RCode != RCodeNameError || parsed.Questions[0].Type != TypeANY {
		t.Errorf("header or question differs: %+v", parsed)
	}
	want := []string{"other.example.org", "other.example.org", "3 other.example.org", `"one" "two"`,
		"other.example.org deep.host.example.org 9 0 0 0 11"}
	for index, record := range parsed.Answers {
		if got := record.DataString(); got != want[index] {
			t.Errorf("answer %d = %q, want %q", index, got, want[index])
		}
	}
	if minimum, found := parsed.Answers[4].SOAMinimum(); !found || minimum != 11 {
		t.Errorf("soa minimum = %d %v", minimum, found)
	}
}

func TestEveryTruncationIsRejected(t *testing.T) {
	packed, err := sampleMessage(t).Pack(MaxMessageLength)
	if err != nil {
		t.Fatal(err)
	}
	for length := range packed {
		if _, err := Parse(packed[:length]); err == nil {
			t.Errorf("a message cut to %d of %d bytes was accepted", length, len(packed))
		}
	}
	if _, err := Parse(append(packed, 0)); !errors.Is(err, ErrTrailing) {
		t.Errorf("trailing byte: %v", err)
	}
}

func TestParseRejectsBadRecords(t *testing.T) {
	build := func(kind Type, data ...byte) []byte {
		message := make([]byte, headerLength)
		message[7] = 1
		message = append(message, 0)
		message = binary.BigEndian.AppendUint16(message, uint16(kind))
		message = append(message, 0, 1, 0, 0, 0, 0)
		message = binary.BigEndian.AppendUint16(message, uint16(len(data)))
		return append(message, data...)
	}
	cases := map[string][]byte{
		"short A":              build(TypeA, 1, 2, 3),
		"long AAAA":            build(TypeAAAA, make([]byte, 17)...),
		"empty CNAME":          build(TypeCNAME),
		"CNAME with extra":     build(TypeCNAME, 1, 'a', 0, 9),
		"CNAME to itself":      build(TypeCNAME, 0xC0, 23),
		"MX without a name":    build(TypeMX, 0, 1),
		"SOA with one name":    build(TypeSOA, append([]byte{0}, make([]byte, 19)...)...),
		"name leaves its data": build(TypeNS, 3, 'a'),
	}
	for label, data := range cases {
		if message, err := Parse(data); err == nil {
			t.Errorf("%s was accepted as %+v", label, message)
		}
	}
	if _, err := Parse(build(TypeA, 1, 2, 3, 4)); err != nil {
		t.Errorf("valid record: %v", err)
	}
	inflated := build(TypeA, 1, 2, 3, 4)
	inflated[6], inflated[7] = 0xFF, 0xFF
	if _, err := Parse(inflated); !errors.Is(err, ErrShort) {
		t.Errorf("inflated record count: %v", err)
	}
}

func TestPackTruncating(t *testing.T) {
	message := sampleMessage(t)
	for range 50 {
		message.Answers = append(message.Answers, message.Answers[4])
	}
	packed, err := message.PackTruncating(512)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(packed)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Truncated || len(parsed.Answers) != 0 || len(parsed.Additionals) != 1 || len(packed) > 512 {
		t.Errorf("bad truncated reply: %+v", parsed)
	}
	whole, err := message.PackTruncating(MaxMessageLength)
	if err != nil || len(whole) <= 512 {
		t.Fatalf("full reply: %d bytes, %v", len(whole), err)
	}
}

func TestPackKeepsPointersInRange(t *testing.T) {
	message := &Message{}
	for index := range 700 {
		name := mustName(t, strings.Repeat("z", 20)+string(rune('a'+index%26))+string(rune('a'+index/26))+".far.example")
		message.Answers = append(message.Answers, Resource{Name: name, Type: TypeTXT, Class: ClassIN, Data: []byte("\x1Eabcdefghijklmnopqrstuvwxyz0123")})
	}
	packed, err := message.Pack(MaxMessageLength)
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) <= maxPointerValue {
		t.Fatalf("test needs a message over 16 KiB, got %d", len(packed))
	}
	parsed, err := Parse(packed)
	if err != nil || !reflect.DeepEqual(parsed.Answers, message.Answers) {
		t.Fatalf("large message did not survive: %v", err)
	}
}

func TestPackRejectsInvalidContent(t *testing.T) {
	bad := []Resource{
		{Name: "", Type: TypeA},
		{Name: "\x03ab\x00", Type: TypeA},
		{Name: "\x40", Type: TypeA},
		{Name: "\x01a", Type: TypeA},
		{Name: "\x01a\x00\x00", Type: TypeA},
		{Name: Root, Type: TypeCNAME, Data: []byte{5}},
		{Name: Root, Type: TypeMX, Data: []byte{5}},
		{Name: Root, Type: TypeTXT, Data: make([]byte, 65536)},
	}
	for index, record := range bad {
		if _, err := (&Message{Answers: []Resource{record}}).Pack(MaxMessageLength); err == nil {
			t.Errorf("record %d was packed", index)
		}
	}
}

func TestEDNS(t *testing.T) {
	message := sampleMessage(t)
	edns, err := message.EDNS()
	if err != nil || edns == nil || edns.PayloadSize != 1232 || !edns.DNSSECOK || edns.Version != 0 {
		t.Fatalf("edns = %+v, %v", edns, err)
	}
	message.Additionals = append(message.Additionals, message.Additionals[0])
	if _, err := message.EDNS(); !errors.Is(err, ErrMultipleOPT) {
		t.Errorf("duplicate OPT: %v", err)
	}
	if got := ExtendedError(ExtendedErrorBlocked, "ad"); !bytes.Equal(got, []byte{0, 15, 0, 4, 0, 15, 'a', 'd'}) {
		t.Errorf("extended error = %v", got)
	}
}

func TestServiceHints(t *testing.T) {
	record := Resource{Type: TypeHTTPS, Data: []byte{0, 1, 0, 0, 1, 0, 3, 2, 'h', '2', 0, 4, 0, 8, 10, 0, 0, 1, 1, 1, 1, 1}}
	addresses, err := record.Addresses()
	if err != nil || len(addresses) != 2 || addresses[0].String() != "10.0.0.1" {
		t.Errorf("hints = %v, %v", addresses, err)
	}
	for _, data := range [][]byte{{0, 1}, {0, 1, 0, 0, 4, 0, 3, 1, 1, 1}, {0, 1, 0, 0, 4, 0, 9, 1}, {0, 1, 0, 0, 6, 0, 0}} {
		if _, err := (Resource{Type: TypeSVCB, Data: data}).Addresses(); err == nil {
			t.Errorf("malformed service data %v was accepted", data)
		}
	}
}

func TestParseType(t *testing.T) {
	for text, want := range map[string]Type{"a": TypeA, "HTTPS": TypeHTTPS, "type99": 99} {
		if got, valid := ParseType(text); !valid || got != want {
			t.Errorf("ParseType(%q) = %v %v", text, got, valid)
		}
	}
	for _, text := range []string{"", "nope", "TYPE", "TYPE70000"} {
		if _, valid := ParseType(text); valid {
			t.Errorf("ParseType(%q) was accepted", text)
		}
	}
}
