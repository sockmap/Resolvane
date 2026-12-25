package filter

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func writeFile(t testing.TB, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func collect(t *testing.T, content string) ([]string, Report) {
	t.Helper()
	var domains []string
	report, err := readList(strings.NewReader(content), func(domain string) { domains = append(domains, domain) })
	if err != nil {
		t.Fatal(err)
	}
	return domains, report
}

func TestReadListFormats(t *testing.T) {
	domains, report := collect(t, strings.Join([]string{
		"\ufeff# title", "", "127.0.0.1 localhost", "::1 ip6-localhost ip6-loopback", "0.0.0.0 0.0.0.0",
		"0.0.0.0 Ads.Example.com tracker.example.net # inline", "plain.example.org\r", "*.wild.example.org",
		"dotted.example.org.", "under_score.example.org", "   indented.example.org   ",
	}, "\n"))
	want := "ads.example.com tracker.example.net plain.example.org wild.example.org dotted.example.org under_score.example.org indented.example.org"
	if got := strings.Join(domains, " "); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if report.Domains != 7 || report.Skipped != 0 {
		t.Errorf("report = %+v", report)
	}
}

func TestReadListSkipsMalformedLines(t *testing.T) {
	domains, report := collect(t, strings.Join([]string{
		"||adblock.example^", "192.0.2.1 redirect.example", "two words", "com", "bücher.example", "a..b.example",
		"0.0.0.0 fine.example bad^.example", strings.Repeat("x", 3*maxLineLength), strings.Repeat("y", 64) + ".example",
		"10.0.0.1", "last.example",
	}, "\n"))
	if got := strings.Join(domains, " "); got != "fine.example last.example" {
		t.Errorf("domains = %q", got)
	}
	if report.Skipped != 10 || len(report.Notes) != maxSkippedNotes {
		t.Errorf("report = %+v", report)
	}
	if !strings.HasPrefix(report.Notes[0], "line 1:") {
		t.Errorf("first note = %q", report.Notes[0])
	}
}

func TestDecisions(t *testing.T) {
	filter, err := New(Options{
		Sources: []Source{
			{Name: "ads", Path: writeFile(t, "0.0.0.0 ads.example\n")},
			{Name: "precise", Path: writeFile(t, "only.this.example\n"), Exact: true},
			{Name: "keep", Path: writeFile(t, "needed.ads.example\n"), Allow: true},
		},
		Allow: []string{"login.tracker.example"},
		Block: []string{"tracker.example", "zip"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]Decision{
		"ads.example":                {Blocked: true, Rule: "ads.example", List: "ads"},
		"A.B.ADS.example.":           {Blocked: true, Rule: "ads.example", List: "ads"},
		"notads.example":             {},
		"example":                    {},
		"only.this.example":          {Blocked: true, Rule: "only.this.example", List: "precise"},
		"sub.only.this.example":      {},
		"needed.ads.example":         {Allowed: true, Rule: "needed.ads.example", List: "keep"},
		"x.needed.ads.example":       {Allowed: true, Rule: "needed.ads.example", List: "keep"},
		"x.tracker.example":          {Blocked: true, Rule: "tracker.example", List: blockListName},
		"eu.login.tracker.example":   {Allowed: true, Rule: "login.tracker.example", List: allowListName},
		"invoice.zip":                {Blocked: true, Rule: "zip", List: blockListName},
		"":                           {},
		"ads.example.attacker.other": {},
	}
	for domain, want := range cases {
		if got := filter.Check(domain); got != want {
			t.Errorf("Check(%q) = %+v, want %+v", domain, got, want)
		}
	}
	if status := filter.Status(); status.Rules != 4 || len(status.Lists) != 3 {
		t.Errorf("status = %+v", status)
	}
}

func TestReloadKeepsOldRulesOnFailure(t *testing.T) {
	path := writeFile(t, "first.example\n")
	filter, err := New(Options{Sources: []Source{{Name: "list", Path: path}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("second.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := filter.Reload(); err != nil {
		t.Fatal(err)
	}
	if filter.Check("first.example").Blocked || !filter.Check("second.example").Blocked {
		t.Error("reload did not replace the rules")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := filter.Reload(); err == nil {
		t.Error("a missing list must fail")
	}
	if !filter.Check("second.example").Blocked {
		t.Error("a failed reload must keep the old rules")
	}
}

func TestNewRejectsBadInput(t *testing.T) {
	if _, err := New(Options{Sources: []Source{{Name: "gone", Path: filepath.Join(t.TempDir(), "gone")}}}); err == nil {
		t.Error("missing list accepted")
	}
	if _, err := New(Options{Block: []string{"bad domain"}}); !errors.Is(err, ErrDomain) {
		t.Errorf("bad rule: %v", err)
	}
	if _, err := New(Options{RulesFile: writeFile(t, "{broken")}); err == nil {
		t.Error("broken rules file accepted")
	}
}

func TestUserRulesPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	filter, err := New(Options{RulesFile: path, Block: []string{"social.example"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range [][2]string{{"Social.example", "allow"}, {"games.example", "block"}, {"games.example", "block"}, {"old.example", "block"}, {"old.example", "remove"}} {
		if err := filter.SetUserRule(step[0], step[1]); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := New(Options{RulesFile: path, Block: []string{"social.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(reopened.UserRules()); got != "{[social.example] [games.example]}" {
		t.Errorf("rules = %s", got)
	}
	if reopened.Check("social.example").Blocked || !reopened.Check("www.games.example").Blocked || reopened.Check("old.example").Blocked {
		t.Error("saved rules are not applied")
	}
	if err := filter.SetUserRule("x.example", "explode"); !errors.Is(err, ErrRuleAction) {
		t.Errorf("bad action: %v", err)
	}
	if err := filter.SetUserRule("not a domain", "block"); !errors.Is(err, ErrDomain) {
		t.Errorf("bad domain: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Errorf("temporary files left behind: %v %v", entries, err)
	}
}

func TestConcurrentChecksAndChanges(t *testing.T) {
	filter, err := New(Options{Sources: []Source{{Name: "list", Path: writeFile(t, "ads.example\n")}}})
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for worker := range 4 {
		group.Go(func() {
			for index := range 200 {
				if !filter.Check("x.ads.example").Blocked {
					t.Error("rule vanished during a change")
				}
				if index%50 == 0 {
					_ = filter.Reload()
					_ = filter.SetUserRule(fmt.Sprintf("w%d.example", worker), "block")
				}
			}
		})
	}
	group.Wait()
}

func FuzzReadList(f *testing.F) {
	f.Add("0.0.0.0 ads.example\nplain.example # x")
	f.Fuzz(func(t *testing.T, content string) {
		_, err := readList(strings.NewReader(content), func(domain string) {
			again, err := Normalize(domain)
			if err != nil || again != domain {
				t.Fatalf("%q is not normalized: %q %v", domain, again, err)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func BenchmarkCheckMillionRules(b *testing.B) {
	var content strings.Builder
	for index := range 1_000_000 {
		fmt.Fprintf(&content, "host%d.ads%d.example\n", index, index%977)
	}
	filter, err := New(Options{Sources: []Source{{Name: "big", Path: writeFile(b, content.String())}}})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		filter.Check("a.b.host999999.ads6.example")
	}
}
