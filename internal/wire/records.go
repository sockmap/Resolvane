package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	OptionPadding       uint16 = 12
	OptionExtendedError uint16 = 15

	ExtendedErrorBlocked  uint16 = 15
	ExtendedErrorFiltered uint16 = 17

	svcParamIPv4Hint = 4
	svcParamIPv6Hint = 6
	ednsDNSSECOK     = 1 << 15
)

var ErrMultipleOPT = errors.New("more than one OPT record")

type EDNS struct {
	PayloadSize   uint16
	ExtendedRCode uint8
	Version       uint8
	DNSSECOK      bool
	Options       []byte
}

func (m *Message) EDNS() (*EDNS, error) {
	var found *EDNS
	for _, record := range m.Additionals {
		if record.Type != TypeOPT {
			continue
		}
		if found != nil {
			return nil, ErrMultipleOPT
		}
		if record.Name != Root {
			return nil, ErrRData
		}
		found = &EDNS{
			PayloadSize:   uint16(record.Class),
			ExtendedRCode: uint8(record.TTL >> 24),
			Version:       uint8(record.TTL >> 16),
			DNSSECOK:      record.TTL&ednsDNSSECOK != 0,
			Options:       record.Data,
		}
	}
	return found, nil
}

func (e EDNS) Resource() Resource {
	ttl := uint32(e.ExtendedRCode)<<24 | uint32(e.Version)<<16
	if e.DNSSECOK {
		ttl |= ednsDNSSECOK
	}
	return Resource{Name: Root, Type: TypeOPT, Class: Class(e.PayloadSize), TTL: ttl, Data: e.Options}
}

func AppendOption(options []byte, code uint16, value []byte) []byte {
	options = binary.BigEndian.AppendUint16(options, code)
	options = binary.BigEndian.AppendUint16(options, uint16(len(value)))
	return append(options, value...)
}

func ExtendedError(code uint16, text string) []byte {
	return AppendOption(nil, OptionExtendedError, append(binary.BigEndian.AppendUint16(nil, code), text...))
}

func AddressRecord(name Name, address netip.Addr, ttl uint32) Resource {
	kind := TypeA
	if address.Is6() {
		kind = TypeAAAA
	}
	return Resource{Name: name, Type: kind, Class: ClassIN, TTL: ttl, Data: address.AsSlice()}
}

func SOARecord(owner, primary, mailbox Name, ttl, minimum uint32) Resource {
	data := append([]byte(primary), mailbox...)
	for _, value := range []uint32{1, 3600, 600, 86400, minimum} {
		data = binary.BigEndian.AppendUint32(data, value)
	}
	return Resource{Name: owner, Type: TypeSOA, Class: ClassIN, TTL: ttl, Data: data}
}

func (r Resource) SOAMinimum() (uint32, bool) {
	if r.Type != TypeSOA || len(r.Data) < 22 {
		return 0, false
	}
	return binary.BigEndian.Uint32(r.Data[len(r.Data)-4:]), true
}

func (r Resource) Target() (Name, bool) {
	if r.Type != TypeCNAME && r.Type != TypeDNAME {
		return "", false
	}
	name, rest, err := splitName(r.Data)
	return name, err == nil && len(rest) == 0
}

func (r Resource) Addresses() ([]netip.Addr, error) {
	switch r.Type {
	case TypeA, TypeAAAA:
		address, valid := netip.AddrFromSlice(r.Data)
		if !valid {
			return nil, ErrRData
		}
		return []netip.Addr{address}, nil
	case TypeSVCB, TypeHTTPS:
		return serviceHints(r.Data)
	}
	return nil, nil
}

func (r Resource) ServiceTarget() (Name, bool) {
	if r.Type != TypeSVCB && r.Type != TypeHTTPS || len(r.Data) < 3 {
		return "", false
	}
	name, _, err := splitName(r.Data[2:])
	return name, err == nil
}

func serviceHints(data []byte) ([]netip.Addr, error) {
	if len(data) < 3 {
		return nil, ErrRData
	}
	_, params, err := splitName(data[2:])
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for len(params) > 0 {
		if len(params) < 4 {
			return nil, ErrRData
		}
		key := binary.BigEndian.Uint16(params)
		length := int(binary.BigEndian.Uint16(params[2:]))
		params = params[4:]
		if length > len(params) {
			return nil, ErrRData
		}
		value := params[:length]
		params = params[length:]
		size := 0
		switch key {
		case svcParamIPv4Hint:
			size = 4
		case svcParamIPv6Hint:
			size = 16
		default:
			continue
		}
		if length == 0 || length%size != 0 {
			return nil, ErrRData
		}
		for ; len(value) > 0; value = value[size:] {
			address, _ := netip.AddrFromSlice(value[:size])
			addresses = append(addresses, address)
		}
	}
	return addresses, nil
}

func (r Resource) DataString() string {
	switch r.Type {
	case TypeA, TypeAAAA:
		if address, valid := netip.AddrFromSlice(r.Data); valid {
			return address.String()
		}
	case TypeTXT:
		if text, valid := textStrings(r.Data); valid {
			return text
		}
	}
	if layout, hasNames := rdataLayouts[r.Type]; hasNames {
		if text, valid := layoutString(r.Data, layout); valid {
			return text
		}
	}
	return fmt.Sprintf("\\# %d %x", len(r.Data), r.Data)
}

func textStrings(data []byte) (string, bool) {
	var parts []string
	for len(data) > 0 {
		length := int(data[0])
		if 1+length > len(data) {
			return "", false
		}
		parts = append(parts, strconv.QuoteToASCII(string(data[1:1+length])))
		data = data[1+length:]
	}
	return strings.Join(parts, " "), true
}

func layoutString(data []byte, layout rdataLayout) (string, bool) {
	if len(data) < layout.prefix {
		return "", false
	}
	var parts []string
	for at := 0; at+2 <= layout.prefix; at += 2 {
		parts = append(parts, strconv.Itoa(int(binary.BigEndian.Uint16(data[at:]))))
	}
	rest := data[layout.prefix:]
	for range layout.names {
		name, remaining, err := splitName(rest)
		if err != nil {
			return "", false
		}
		parts = append(parts, name.String())
		rest = remaining
	}
	for ; len(rest) >= 4; rest = rest[4:] {
		parts = append(parts, strconv.FormatUint(uint64(binary.BigEndian.Uint32(rest)), 10))
	}
	return strings.Join(parts, " "), true
}
