package wire

import (
	"errors"
	"strings"
)

const (
	maxNameLength   = 255
	maxLabelLength  = 63
	maxPointerHops  = 127
	headerLength    = 12
	pointerMask     = 0xC0
	maxPointerValue = 0x3FFF
)

var (
	ErrShort       = errors.New("message ends too early")
	ErrNameTooLong = errors.New("name is longer than 255 bytes")
	ErrLabel       = errors.New("label is empty or longer than 63 bytes")
	ErrLabelType   = errors.New("unsupported label type")
	ErrPointer     = errors.New("compression pointer does not point backwards")
	ErrEscape      = errors.New("invalid escape in name")
)

type Name string

const Root Name = "\x00"

func ParseName(text string) (Name, error) {
	if text == "." {
		return Root, nil
	}
	var wire, label []byte
	finishLabel := func() error {
		if len(label) == 0 || len(label) > maxLabelLength {
			return ErrLabel
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
		label = label[:0]
		return nil
	}
	for at := 0; at < len(text); at++ {
		switch text[at] {
		case '.':
			if err := finishLabel(); err != nil {
				return "", err
			}
		case '\\':
			value, consumed, err := unescape(text[at+1:])
			if err != nil {
				return "", err
			}
			label = append(label, value)
			at += consumed
		default:
			label = append(label, text[at])
		}
	}
	if len(label) > 0 || len(wire) == 0 {
		if err := finishLabel(); err != nil {
			return "", err
		}
	}
	wire = append(wire, 0)
	if len(wire) > maxNameLength {
		return "", ErrNameTooLong
	}
	return Name(wire), nil
}

func unescape(rest string) (byte, int, error) {
	if rest == "" {
		return 0, 0, ErrEscape
	}
	if rest[0] < '0' || rest[0] > '9' {
		return rest[0], 1, nil
	}
	if len(rest) < 3 {
		return 0, 0, ErrEscape
	}
	value := 0
	for _, digit := range []byte(rest[:3]) {
		if digit < '0' || digit > '9' {
			return 0, 0, ErrEscape
		}
		value = value*10 + int(digit-'0')
	}
	if value > 255 {
		return 0, 0, ErrEscape
	}
	return byte(value), 3, nil
}

func (n Name) String() string {
	if n == Root || n == "" {
		return "."
	}
	var text strings.Builder
	text.Grow(len(n))
	for rest := n; len(rest) > 0 && rest[0] != 0; rest = rest.Parent() {
		if text.Len() > 0 {
			text.WriteByte('.')
		}
		for _, value := range []byte(rest[1 : 1+int(rest[0])]) {
			writeEscaped(&text, value)
		}
	}
	return text.String()
}

func writeEscaped(text *strings.Builder, value byte) {
	switch {
	case value == '.' || value == '\\':
		text.WriteByte('\\')
		text.WriteByte(value)
	case value <= ' ' || value >= 0x7F:
		text.WriteByte('\\')
		text.WriteByte('0' + value/100)
		text.WriteByte('0' + value/10%10)
		text.WriteByte('0' + value%10)
	default:
		text.WriteByte(value)
	}
}

func (n Name) Parent() Name {
	if len(n) == 0 || n[0] == 0 {
		return Root
	}
	return n[1+int(n[0]):]
}

func (n Name) Fold() Name {
	for at := 0; at < len(n); at++ {
		if n[at] >= 'A' && n[at] <= 'Z' {
			folded := []byte(n)
			for i := at; i < len(folded); i++ {
				if folded[i] >= 'A' && folded[i] <= 'Z' {
					folded[i] += 'a' - 'A'
				}
			}
			return Name(folded)
		}
	}
	return n
}

func (n Name) Equal(other Name) bool {
	return len(n) == len(other) && n.Fold() == other.Fold()
}

func readName(data []byte, start int) (Name, int, error) {
	var name [maxNameLength]byte
	used, at, next, ceiling, hops := 0, start, -1, start, 0
	for {
		if at >= len(data) {
			return "", 0, ErrShort
		}
		length := int(data[at])
		switch length & pointerMask {
		case 0:
			end := at + 1 + length
			if end > len(data) {
				return "", 0, ErrShort
			}
			if used+1+length > maxNameLength {
				return "", 0, ErrNameTooLong
			}
			used += copy(name[used:], data[at:end])
			if length == 0 {
				if next < 0 {
					next = end
				}
				return Name(name[:used]), next, nil
			}
			at = end
		case pointerMask:
			if at+1 >= len(data) {
				return "", 0, ErrShort
			}
			target := (length&^pointerMask)<<8 | int(data[at+1])
			if next < 0 {
				next = at + 2
			}
			hops++
			if target < headerLength || target >= ceiling || hops > maxPointerHops {
				return "", 0, ErrPointer
			}
			ceiling, at = target, target
		default:
			return "", 0, ErrLabelType
		}
	}
}
