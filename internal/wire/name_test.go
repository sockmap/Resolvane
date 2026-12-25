package wire

import (
	"errors"
	"strings"
	"testing"
)

func mustName(t testing.TB, text string) Name {
	t.Helper()
	name, err := ParseName(text)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", text, err)
	}
	return name
}

func TestParseNameRoundTrip(t *testing.T) {
	cases := map[string]string{
		".":                      ".",
		"example.com":            "example.com",
		"example.com.":           "example.com",
		"_dmarc.Example.COM":     "_dmarc.Example.COM",
		`dot\.inside.test`:       `dot\.inside.test`,
		`back\\slash.test`:       `back\\slash.test`,
		`null\000byte.test`:      `null\000byte.test`,
		`high\255.test`:          `high\255.test`,
		strings.Repeat("a", 63):  strings.Repeat("a", 63),
		`space\032here.test`:     `space\032here.test`,
		`escaped\letter.example`: `escapedletter.example`,
	}
	for input, want := range cases {
		if got := mustName(t, input).String(); got != want {
			t.Errorf("%q became %q, want %q", input, got, want)
		}
	}
}

func TestParseNameRejects(t *testing.T) {
	cases := map[string]error{
		"":                                ErrLabel,
		"..":                              ErrLabel,
		".com":                            ErrLabel,
		"a..b":                            ErrLabel,
		strings.Repeat("a", 64):           ErrLabel,
		strings.Repeat("abcdefg.", 32):    ErrNameTooLong,
		`trailing\`:                       ErrEscape,
		`bad\25`:                          ErrEscape,
		`bad\256`:                         ErrEscape,
		`bad\2x5`:                         ErrEscape,
		strings.Repeat("a.", 127) + "a":   ErrNameTooLong,
		strings.Repeat("a", 64) + ".test": ErrLabel,
	}
	for input, want := range cases {
		if _, err := ParseName(input); !errors.Is(err, want) {
			t.Errorf("ParseName(%q) = %v, want %v", input, err, want)
		}
	}
	mustName(t, strings.Repeat("a.", 127))
}

func TestNameComparison(t *testing.T) {
	if !mustName(t, "WWW.Example.com").Equal(mustName(t, "www.eXample.COM")) {
		t.Error("names must compare without case")
	}
	if mustName(t, `a\.b.com`).Equal(mustName(t, "a.b.com")) {
		t.Error("an escaped dot is not a label separator")
	}
	if got := mustName(t, "a.b.c").Parent().String(); got != "b.c" {
		t.Errorf("parent = %q", got)
	}
	if Root.Parent() != Root || Name("").Parent() != Root {
		t.Error("the root is its own parent")
	}
}

func atOffset(tail ...byte) []byte {
	return append(make([]byte, headerLength), tail...)
}

func TestReadNameRejectsHostileCompression(t *testing.T) {
	cases := map[string]struct {
		data  []byte
		start int
		want  error
	}{
		"points at itself":     {atOffset(0xC0, 12), 12, ErrPointer},
		"points forwards":      {atOffset(0xC0, 14, 1, 'a', 0), 12, ErrPointer},
		"points into header":   {atOffset(0xC0, 0), 12, ErrPointer},
		"two pointer loop":     {atOffset(0xC0, 14, 0xC0, 12), 14, ErrPointer},
		"loop through a label": {atOffset(1, 'a', 0xC0, 12), 12, ErrPointer},
		"half a pointer":       {atOffset(0xC0), 12, ErrShort},
		"label past the end":   {atOffset(5, 'a'), 12, ErrShort},
		"no terminator":        {atOffset(1, 'a'), 12, ErrShort},
		"reserved label 0x40":  {atOffset(0x41, 'a', 0), 12, ErrLabelType},
		"reserved label 0x80":  {atOffset(0x81, 'a', 0), 12, ErrLabelType},
		"starts past the end":  {atOffset(), 12, ErrShort},
	}
	for label, test := range cases {
		if _, _, err := readName(test.data, test.start); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v, want %v", label, err, test.want)
		}
	}
}

func TestReadNameLimitsPointerChains(t *testing.T) {
	data := atOffset(0)
	previous := 12
	for range 200 {
		next := len(data)
		data = append(data, 0xC0|byte(previous>>8), byte(previous))
		previous = next
	}
	if _, _, err := readName(data, previous); !errors.Is(err, ErrPointer) {
		t.Errorf("long chain: %v", err)
	}
	if name, _, err := readName(data, 13+2*100); err != nil || name != Root {
		t.Errorf("chain within the limit: %q %v", name, err)
	}
}

func TestReadNameLimitsExpandedLength(t *testing.T) {
	data := atOffset(0)
	previous := 12
	for range 5 {
		next := len(data)
		data = append(data, 60)
		data = append(data, []byte(strings.Repeat("x", 60))...)
		data = append(data, 0xC0|byte(previous>>8), byte(previous))
		previous = next
	}
	if _, _, err := readName(data, previous); !errors.Is(err, ErrNameTooLong) {
		t.Errorf("got %v, want %v", err, ErrNameTooLong)
	}
}
