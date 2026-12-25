package wire

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

var stricterThanReference = []error{
	ErrTrailing, ErrPointer, ErrRData, ErrNameTooLong, ErrShort, ErrLabelType,
}

func FuzzParse(f *testing.F) {
	packed, err := sampleMessage(f).Pack(MaxMessageLength)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(packed)
	f.Add(independentMessage(f))
	f.Add(atOffset(0xC0, 12))
	f.Fuzz(func(t *testing.T, data []byte) {
		message, err := Parse(data)
		if err != nil {
			requireKnownRejection(t, data, err)
			return
		}
		compareWithReference(t, data, message)
		requireStableRoundTrip(t, message)
	})
}

func requireKnownRejection(t *testing.T, data []byte, rejection error) {
	var other dnsmessage.Message
	if other.Unpack(data) != nil {
		return
	}
	for _, known := range stricterThanReference {
		if errors.Is(rejection, known) {
			return
		}
	}
	t.Fatalf("the reference accepts a message we reject with %v", rejection)
}

func requireStableRoundTrip(t *testing.T, message *Message) {
	packed, err := message.Pack(MaxMessageLength)
	if errors.Is(err, ErrTooLarge) {
		return
	}
	if err != nil {
		t.Fatalf("a parsed message does not pack: %v", err)
	}
	again, err := Parse(packed)
	if err != nil {
		t.Fatalf("our own output does not parse: %v", err)
	}
	if !reflect.DeepEqual(message, again) {
		t.Fatalf("round trip differs\n got %+v\nwant %+v", again, message)
	}
	for _, records := range [][]Resource{message.Answers, message.Authorities, message.Additionals} {
		for _, record := range records {
			_ = record.DataString()
			_, _ = record.Addresses()
			_, _ = record.Target()
			_, _ = record.ServiceTarget()
		}
	}
	_, _ = message.EDNS()
}

func compareWithReference(t *testing.T, data []byte, message *Message) {
	var other dnsmessage.Message
	if other.Unpack(data) != nil {
		return
	}
	if message.ID != other.ID || message.Response != other.Response || message.Truncated != other.Truncated ||
		uint16(message.RCode) != uint16(other.RCode) || uint16(message.Opcode) != uint16(other.OpCode) {
		t.Fatalf("header differs: %+v and %+v", message.Header, other.Header)
	}
	if len(message.Questions) != len(other.Questions) || len(message.Answers) != len(other.Answers) ||
		len(message.Authorities) != len(other.Authorities) || len(message.Additionals) != len(other.Additionals) {
		t.Fatal("section sizes differ")
	}
	for index, question := range message.Questions {
		if !sameName(question.Name, other.Questions[index].Name) || uint16(question.Type) != uint16(other.Questions[index].Type) {
			t.Fatalf("question %d differs: %v and %v", index, question, other.Questions[index])
		}
	}
	for index, record := range message.Answers {
		header := other.Answers[index].Header
		if !sameName(record.Name, header.Name) || record.TTL != header.TTL || uint16(record.Type) != uint16(header.Type) {
			t.Fatalf("answer %d differs: %v and %v", index, record, header)
		}
		if alias, isAlias := other.Answers[index].Body.(*dnsmessage.CNAMEResource); isAlias {
			target, valid := record.Target()
			if !valid || !sameName(target, alias.CNAME) {
				t.Fatalf("alias %d differs: %v and %v", index, target, alias.CNAME)
			}
		}
	}
}

func sameName(name Name, other dnsmessage.Name) bool {
	if name == Root {
		return other.String() == "."
	}
	var plain strings.Builder
	for rest := name; rest != Root; rest = rest.Parent() {
		plain.WriteString(string(rest[1 : 1+int(rest[0])]))
		plain.WriteByte('.')
	}
	return plain.String() == other.String()
}

func FuzzParseName(f *testing.F) {
	f.Add("example.com")
	f.Add(`a\.b\000.test.`)
	f.Fuzz(func(t *testing.T, text string) {
		name, err := ParseName(text)
		if err != nil {
			return
		}
		again, err := ParseName(name.String())
		if err != nil || again != name {
			t.Fatalf("%q became %q and then %q: %v", text, name, again, err)
		}
		if checkName(name) != nil {
			t.Fatalf("%q produced an invalid name %q", text, name)
		}
	})
}
