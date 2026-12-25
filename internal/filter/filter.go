package filter

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	allowListName = "allow rules"
	blockListName = "block rules"
	userListName  = "dashboard rules"
	maxUserRules  = 5000
)

type Source struct {
	Name  string
	Path  string
	Exact bool
	Allow bool
}

type Options struct {
	Sources   []Source
	Allow     []string
	Block     []string
	RulesFile string
}

type Decision struct {
	Blocked bool   `json:"blocked"`
	Allowed bool   `json:"allowed"`
	Rule    string `json:"rule"`
	List    string `json:"list"`
}

type ListStatus struct {
	Name  string `json:"name"`
	Allow bool   `json:"allow"`
	Exact bool   `json:"exact"`
	Report
}

type ruleSet struct {
	exact    map[string]uint16
	suffixes map[string]uint16
}

func newRuleSet() ruleSet {
	return ruleSet{exact: map[string]uint16{}, suffixes: map[string]uint16{}}
}

func (s ruleSet) add(domain string, list uint16, exact bool) {
	target := s.suffixes
	if exact {
		target = s.exact
	}
	if _, known := target[domain]; !known {
		target[domain] = list
	}
}

func (s ruleSet) find(domain string) (string, uint16, bool) {
	if list, found := s.exact[domain]; found {
		return domain, list, true
	}
	for rest := domain; rest != ""; {
		if list, found := s.suffixes[rest]; found {
			return rest, list, true
		}
		_, rest, _ = strings.Cut(rest, ".")
	}
	return "", 0, false
}

type snapshot struct {
	allow    ruleSet
	block    ruleSet
	names    []string
	lists    []ListStatus
	loadedAt time.Time
}

type Filter struct {
	options  Options
	current  atomic.Pointer[snapshot]
	users    atomic.Pointer[userRules]
	changing sync.Mutex
}

func New(options Options) (*Filter, error) {
	filter := &Filter{options: options}
	rules, err := loadUserRules(options.RulesFile)
	if err != nil {
		return nil, err
	}
	filter.users.Store(rules)
	if err := filter.Reload(); err != nil {
		return nil, err
	}
	return filter, nil
}

func (f *Filter) Reload() error {
	f.changing.Lock()
	defer f.changing.Unlock()
	next := &snapshot{
		allow:    newRuleSet(),
		block:    newRuleSet(),
		names:    []string{allowListName, blockListName},
		lists:    []ListStatus{},
		loadedAt: time.Now(),
	}
	for index, group := range [][]string{f.options.Allow, f.options.Block} {
		rules := next.allow
		if index == 1 {
			rules = next.block
		}
		for _, text := range group {
			domain, err := Normalize(text)
			if err != nil {
				return fmt.Errorf("rule %q: %w", text, err)
			}
			rules.add(domain, uint16(index), false)
		}
	}
	for _, source := range f.options.Sources {
		if err := next.load(source); err != nil {
			return fmt.Errorf("list %q: %w", source.Name, err)
		}
	}
	f.current.Store(next)
	return nil
}

func (s *snapshot) load(source Source) error {
	file, err := os.Open(source.Path)
	if err != nil {
		return err
	}
	defer file.Close()
	index := uint16(len(s.names))
	s.names = append(s.names, source.Name)
	rules := s.block
	if source.Allow {
		rules = s.allow
	}
	report, err := readList(file, func(domain string) { rules.add(domain, index, source.Exact) })
	if err != nil {
		return err
	}
	s.lists = append(s.lists, ListStatus{Name: source.Name, Allow: source.Allow, Exact: source.Exact, Report: report})
	return nil
}

func (f *Filter) Check(domain string) Decision {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	users, rules := f.users.Load(), f.current.Load()
	if rule, _, found := users.allow.find(domain); found {
		return Decision{Allowed: true, Rule: rule, List: userListName}
	}
	if rule, list, found := rules.allow.find(domain); found {
		return Decision{Allowed: true, Rule: rule, List: rules.names[list]}
	}
	if rule, _, found := users.block.find(domain); found {
		return Decision{Blocked: true, Rule: rule, List: userListName}
	}
	if rule, list, found := rules.block.find(domain); found {
		return Decision{Blocked: true, Rule: rule, List: rules.names[list]}
	}
	return Decision{}
}

type Status struct {
	Rules    int          `json:"rules"`
	Lists    []ListStatus `json:"lists"`
	LoadedAt time.Time    `json:"loaded_at"`
}

func (f *Filter) Status() Status {
	rules := f.current.Load()
	return Status{
		Rules:    len(rules.block.exact) + len(rules.block.suffixes),
		Lists:    rules.lists,
		LoadedAt: rules.loadedAt,
	}
}
