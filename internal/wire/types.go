package wire

import (
	"strconv"
	"strings"
)

type Type uint16
type Class uint16
type RCode uint16

const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeMD    Type = 3
	TypeMF    Type = 4
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypeMB    Type = 7
	TypeMG    Type = 8
	TypeMR    Type = 9
	TypePTR   Type = 12
	TypeMINFO Type = 14
	TypeMX    Type = 15
	TypeTXT   Type = 16
	TypeRP    Type = 17
	TypeAFSDB Type = 18
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeKX    Type = 36
	TypeDNAME Type = 39
	TypeOPT   Type = 41
	TypeDS    Type = 43
	TypeSVCB  Type = 64
	TypeHTTPS Type = 65
	TypeCAA   Type = 257
	TypeIXFR  Type = 251
	TypeAXFR  Type = 252
	TypeMAILB Type = 253
	TypeMAILA Type = 254
	TypeANY   Type = 255

	ClassIN Class = 1

	RCodeSuccess        RCode = 0
	RCodeFormatError    RCode = 1
	RCodeServerFailure  RCode = 2
	RCodeNameError      RCode = 3
	RCodeNotImplemented RCode = 4
	RCodeRefused        RCode = 5
	RCodeBadVersion     RCode = 16
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypePTR: "PTR",
	TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA", TypeSRV: "SRV", TypeDNAME: "DNAME",
	TypeOPT: "OPT", TypeDS: "DS", TypeSVCB: "SVCB", TypeHTTPS: "HTTPS", TypeCAA: "CAA",
	TypeIXFR: "IXFR", TypeAXFR: "AXFR", TypeANY: "ANY",
}

var rcodeNames = map[RCode]string{
	RCodeSuccess: "NOERROR", RCodeFormatError: "FORMERR", RCodeServerFailure: "SERVFAIL",
	RCodeNameError: "NXDOMAIN", RCodeNotImplemented: "NOTIMP", RCodeRefused: "REFUSED",
	RCodeBadVersion: "BADVERS",
}

func (t Type) String() string {
	if name, known := typeNames[t]; known {
		return name
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func (r RCode) String() string {
	if name, known := rcodeNames[r]; known {
		return name
	}
	return "RCODE" + strconv.Itoa(int(r))
}

func ParseType(text string) (Type, bool) {
	upper := strings.ToUpper(text)
	for value, name := range typeNames {
		if name == upper {
			return value, true
		}
	}
	number, found := strings.CutPrefix(upper, "TYPE")
	if !found {
		return 0, false
	}
	value, err := strconv.ParseUint(number, 10, 16)
	return Type(value), err == nil
}

type rdataLayout struct {
	prefix   int
	names    int
	suffix   int
	compress bool
}

var rdataLayouts = map[Type]rdataLayout{
	TypeNS:    {names: 1, compress: true},
	TypeMD:    {names: 1, compress: true},
	TypeMF:    {names: 1, compress: true},
	TypeCNAME: {names: 1, compress: true},
	TypeSOA:   {names: 2, suffix: 20, compress: true},
	TypeMB:    {names: 1, compress: true},
	TypeMG:    {names: 1, compress: true},
	TypeMR:    {names: 1, compress: true},
	TypePTR:   {names: 1, compress: true},
	TypeMINFO: {names: 2, compress: true},
	TypeMX:    {prefix: 2, names: 1, compress: true},
	TypeRP:    {names: 2},
	TypeAFSDB: {prefix: 2, names: 1},
	TypeSRV:   {prefix: 6, names: 1},
	TypeKX:    {prefix: 2, names: 1},
	TypeDNAME: {names: 1},
}
