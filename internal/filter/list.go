package filter

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/sockmap/Resolvane/internal/wire"
)

const (
	maxLineLength   = 4096
	maxListBytes    = 256 << 20
	maxSkippedNotes = 5
)

var (
	ErrDomain       = errors.New("not a valid domain name")
	ErrListTooLarge = errors.New("list is larger than 256 MiB")
)

var hostsFileNames = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true,
	"ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true,
	"ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true,
}

type Report struct {
	Domains int      `json:"domains"`
	Skipped int      `json:"skipped"`
	Notes   []string `json:"notes"`
}

func (r *Report) skip(line int, reason string) {
	r.Skipped++
	if len(r.Notes) < maxSkippedNotes {
		r.Notes = append(r.Notes, fmt.Sprintf("line %d: %s", line, reason))
	}
}

func readList(source io.Reader, add func(domain string)) (Report, error) {
	report := Report{Notes: []string{}}
	limited := &io.LimitedReader{R: source, N: maxListBytes + 1}
	reader := bufio.NewReaderSize(limited, maxLineLength)
	for number := 1; ; number++ {
		raw, tooLong, err := reader.ReadLine()
		if limited.N <= 0 {
			return report, ErrListTooLarge
		}
		if errors.Is(err, io.EOF) {
			return report, nil
		}
		if err != nil {
			return report, err
		}
		if tooLong {
			report.skip(number, "line is too long")
			for tooLong && err == nil {
				_, tooLong, err = reader.ReadLine()
			}
			continue
		}
		line := string(raw)
		if number == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		readLine(line, number, &report, add)
	}
}

func readLine(line string, number int, report *Report, add func(string)) {
	line, _, _ = strings.Cut(line, "#")
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}
	if address, err := netip.ParseAddr(fields[0]); err == nil {
		if !address.IsLoopback() && !address.IsUnspecified() {
			report.skip(number, "hosts entry points to a real address")
			return
		}
		fields = fields[1:]
	} else if len(fields) > 1 {
		report.skip(number, "expected one domain or a hosts entry")
		return
	}
	for _, field := range fields {
		if hostsFileNames[strings.ToLower(field)] {
			continue
		}
		domain, err := Normalize(field)
		if err != nil || !strings.Contains(domain, ".") {
			report.skip(number, "not a full domain name")
			continue
		}
		report.Domains++
		add(domain)
	}
}

func Normalize(text string) (string, error) {
	text = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(text), "*."), ".")
	if _, err := netip.ParseAddr(text); err == nil || strings.HasSuffix(text, ".") {
		return "", ErrDomain
	}
	for at := range len(text) {
		value := text[at]
		letter := value >= 'a' && value <= 'z'
		digit := value >= '0' && value <= '9'
		if !letter && !digit && value != '-' && value != '_' && value != '.' {
			return "", ErrDomain
		}
	}
	if _, err := wire.ParseName(text); err != nil {
		return "", ErrDomain
	}
	return text, nil
}
