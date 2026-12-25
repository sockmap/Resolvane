package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const MaxMessageLength = 65535

var (
	ErrTrailing = errors.New("unexpected bytes after the last record")
	ErrRData    = errors.New("record data does not match its type")
	ErrTooLarge = errors.New("message does not fit in the size limit")
)

type Header struct {
	ID                 uint16
	Response           bool
	Opcode             uint8
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	AuthenticData      bool
	CheckingDisabled   bool
	RCode              RCode
}

type Question struct {
	Name  Name
	Type  Type
	Class Class
}

type Resource struct {
	Name  Name
	Type  Type
	Class Class
	TTL   uint32
	Data  []byte
}

type Message struct {
	Header
	Questions   []Question
	Answers     []Resource
	Authorities []Resource
	Additionals []Resource
}

const (
	flagResponse           = 1 << 15
	flagAuthoritative      = 1 << 10
	flagTruncated          = 1 << 9
	flagRecursionDesired   = 1 << 8
	flagRecursionAvailable = 1 << 7
	flagAuthenticData      = 1 << 5
	flagCheckingDisabled   = 1 << 4
)

func ParseHeader(data []byte) (Header, error) {
	if len(data) < headerLength {
		return Header{}, ErrShort
	}
	flags := binary.BigEndian.Uint16(data[2:])
	return Header{
		ID:                 binary.BigEndian.Uint16(data),
		Response:           flags&flagResponse != 0,
		Opcode:             uint8(flags >> 11 & 0xF),
		Authoritative:      flags&flagAuthoritative != 0,
		Truncated:          flags&flagTruncated != 0,
		RecursionDesired:   flags&flagRecursionDesired != 0,
		RecursionAvailable: flags&flagRecursionAvailable != 0,
		AuthenticData:      flags&flagAuthenticData != 0,
		CheckingDisabled:   flags&flagCheckingDisabled != 0,
		RCode:              RCode(flags & 0xF),
	}, nil
}

func (h Header) flags() uint16 {
	flags := uint16(h.Opcode&0xF)<<11 | uint16(h.RCode&0xF)
	for _, bit := range []struct {
		set   bool
		value uint16
	}{
		{h.Response, flagResponse},
		{h.Authoritative, flagAuthoritative},
		{h.Truncated, flagTruncated},
		{h.RecursionDesired, flagRecursionDesired},
		{h.RecursionAvailable, flagRecursionAvailable},
		{h.AuthenticData, flagAuthenticData},
		{h.CheckingDisabled, flagCheckingDisabled},
	} {
		if bit.set {
			flags |= bit.value
		}
	}
	return flags
}

func Parse(data []byte) (*Message, error) {
	if len(data) > MaxMessageLength {
		return nil, ErrTooLarge
	}
	header, err := ParseHeader(data)
	if err != nil {
		return nil, err
	}
	message := &Message{Header: header}
	at := headerLength
	for index := range int(binary.BigEndian.Uint16(data[4:])) {
		var question Question
		question, at, err = readQuestion(data, at)
		if err != nil {
			return nil, fmt.Errorf("question %d: %w", index, err)
		}
		message.Questions = append(message.Questions, question)
	}
	for _, section := range []struct {
		label   string
		count   uint16
		records *[]Resource
	}{
		{"answer", binary.BigEndian.Uint16(data[6:]), &message.Answers},
		{"authority", binary.BigEndian.Uint16(data[8:]), &message.Authorities},
		{"additional", binary.BigEndian.Uint16(data[10:]), &message.Additionals},
	} {
		for index := range int(section.count) {
			var record Resource
			record, at, err = readResource(data, at)
			if err != nil {
				return nil, fmt.Errorf("%s %d: %w", section.label, index, err)
			}
			*section.records = append(*section.records, record)
		}
	}
	if at != len(data) {
		return nil, ErrTrailing
	}
	return message, nil
}

func readQuestion(data []byte, at int) (Question, int, error) {
	name, at, err := readName(data, at)
	if err != nil {
		return Question{}, 0, err
	}
	if len(data)-at < 4 {
		return Question{}, 0, ErrShort
	}
	return Question{
		Name:  name,
		Type:  Type(binary.BigEndian.Uint16(data[at:])),
		Class: Class(binary.BigEndian.Uint16(data[at+2:])),
	}, at + 4, nil
}

func readResource(data []byte, at int) (Resource, int, error) {
	name, at, err := readName(data, at)
	if err != nil {
		return Resource{}, 0, err
	}
	if len(data)-at < 10 {
		return Resource{}, 0, ErrShort
	}
	record := Resource{
		Name:  name,
		Type:  Type(binary.BigEndian.Uint16(data[at:])),
		Class: Class(binary.BigEndian.Uint16(data[at+2:])),
		TTL:   binary.BigEndian.Uint32(data[at+4:]),
	}
	length := int(binary.BigEndian.Uint16(data[at+8:]))
	at += 10
	if len(data)-at < length {
		return Resource{}, 0, ErrShort
	}
	end := at + length
	record.Data, err = readRData(data[:end], at, record.Type)
	if err != nil {
		return Resource{}, 0, err
	}
	return record, end, nil
}

func readRData(data []byte, at int, kind Type) ([]byte, error) {
	length := len(data) - at
	if kind == TypeA && length != 4 || kind == TypeAAAA && length != 16 {
		return nil, ErrRData
	}
	layout, hasNames := rdataLayouts[kind]
	if !hasNames {
		return append([]byte(nil), data[at:]...), nil
	}
	if length < layout.prefix+layout.suffix {
		return nil, ErrRData
	}
	expanded := append([]byte(nil), data[at:at+layout.prefix]...)
	at += layout.prefix
	for range layout.names {
		name, next, err := readName(data, at)
		if err != nil {
			return nil, err
		}
		expanded = append(expanded, name...)
		at = next
	}
	if len(data)-at != layout.suffix {
		return nil, ErrRData
	}
	return append(expanded, data[at:]...), nil
}

type packer struct {
	out     []byte
	offsets map[Name]int
}

func (m *Message) Pack(limit int) ([]byte, error) {
	limit = min(limit, MaxMessageLength)
	counts := [4]int{len(m.Questions), len(m.Answers), len(m.Authorities), len(m.Additionals)}
	pack := packer{out: make([]byte, headerLength, 512), offsets: make(map[Name]int)}
	binary.BigEndian.PutUint16(pack.out, m.ID)
	binary.BigEndian.PutUint16(pack.out[2:], m.flags())
	for index, count := range counts {
		if count > 0xFFFF {
			return nil, ErrTooLarge
		}
		binary.BigEndian.PutUint16(pack.out[4+2*index:], uint16(count))
	}
	for _, question := range m.Questions {
		if err := pack.name(question.Name, true); err != nil {
			return nil, err
		}
		pack.out = binary.BigEndian.AppendUint16(pack.out, uint16(question.Type))
		pack.out = binary.BigEndian.AppendUint16(pack.out, uint16(question.Class))
	}
	for _, section := range [][]Resource{m.Answers, m.Authorities, m.Additionals} {
		for _, record := range section {
			if err := pack.resource(record); err != nil {
				return nil, err
			}
			if len(pack.out) > limit {
				return nil, ErrTooLarge
			}
		}
	}
	if len(pack.out) > limit {
		return nil, ErrTooLarge
	}
	return pack.out, nil
}

func (m *Message) PackTruncating(limit int) ([]byte, error) {
	packed, err := m.Pack(limit)
	if !errors.Is(err, ErrTooLarge) {
		return packed, err
	}
	short := Message{Header: m.Header, Questions: m.Questions}
	short.Truncated = true
	for _, record := range m.Additionals {
		if record.Type == TypeOPT {
			short.Additionals = append(short.Additionals, record)
		}
	}
	packed, err = short.Pack(limit)
	if !errors.Is(err, ErrTooLarge) {
		return packed, err
	}
	short.Additionals = nil
	return short.Pack(limit)
}

func (p *packer) name(name Name, compress bool) error {
	if err := checkName(name); err != nil {
		return err
	}
	for rest := name; ; rest = rest.Parent() {
		if rest == Root {
			p.out = append(p.out, 0)
			return nil
		}
		offset, seen := p.offsets[rest]
		if seen && compress {
			p.out = binary.BigEndian.AppendUint16(p.out, pointerMask<<8|uint16(offset))
			return nil
		}
		if !seen && len(p.out) <= maxPointerValue {
			p.offsets[rest] = len(p.out)
		}
		p.out = append(p.out, rest[:1+int(rest[0])]...)
	}
}

func checkName(name Name) error {
	if len(name) > maxNameLength {
		return ErrNameTooLong
	}
	for at := 0; at < len(name); {
		length := int(name[at])
		if length > maxLabelLength {
			return ErrLabel
		}
		at += 1 + length
		if length == 0 {
			if at != len(name) {
				return ErrLabel
			}
			return nil
		}
	}
	return ErrLabel
}

func (p *packer) resource(record Resource) error {
	if err := p.name(record.Name, true); err != nil {
		return err
	}
	p.out = binary.BigEndian.AppendUint16(p.out, uint16(record.Type))
	p.out = binary.BigEndian.AppendUint16(p.out, uint16(record.Class))
	p.out = binary.BigEndian.AppendUint32(p.out, record.TTL)
	lengthAt := len(p.out)
	p.out = append(p.out, 0, 0)
	if err := p.rdata(record); err != nil {
		return err
	}
	length := len(p.out) - lengthAt - 2
	if length > 0xFFFF {
		return ErrTooLarge
	}
	binary.BigEndian.PutUint16(p.out[lengthAt:], uint16(length))
	return nil
}

func (p *packer) rdata(record Resource) error {
	layout, hasNames := rdataLayouts[record.Type]
	if !hasNames {
		p.out = append(p.out, record.Data...)
		return nil
	}
	if len(record.Data) < layout.prefix+layout.suffix {
		return ErrRData
	}
	p.out = append(p.out, record.Data[:layout.prefix]...)
	rest := record.Data[layout.prefix:]
	for range layout.names {
		name, remaining, err := splitName(rest)
		if err != nil {
			return err
		}
		if err := p.name(name, layout.compress); err != nil {
			return err
		}
		rest = remaining
	}
	if len(rest) != layout.suffix {
		return ErrRData
	}
	p.out = append(p.out, rest...)
	return nil
}

func splitName(data []byte) (Name, []byte, error) {
	for at := 0; at < len(data); {
		length := int(data[at])
		if length > maxLabelLength {
			return "", nil, ErrRData
		}
		at += 1 + length
		if length == 0 {
			return Name(data[:at]), data[at:], nil
		}
	}
	return "", nil, ErrRData
}
