package filter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

var (
	ErrTooManyRules = errors.New("too many dashboard rules")
	ErrRuleAction   = errors.New("rule action must be allow or block")
)

type UserRules struct {
	Allow []string `json:"allow"`
	Block []string `json:"block"`
}

type userRules struct {
	UserRules
	allow ruleSet
	block ruleSet
}

func compileUserRules(rules UserRules) (*userRules, error) {
	compiled := &userRules{allow: newRuleSet(), block: newRuleSet()}
	if len(rules.Allow)+len(rules.Block) > maxUserRules {
		return nil, ErrTooManyRules
	}
	for _, group := range []struct {
		texts []string
		rules ruleSet
		kept  *[]string
	}{
		{rules.Allow, compiled.allow, &compiled.Allow},
		{rules.Block, compiled.block, &compiled.Block},
	} {
		*group.kept = []string{}
		for _, text := range group.texts {
			domain, err := Normalize(text)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", text, err)
			}
			group.rules.add(domain, 0, false)
			*group.kept = append(*group.kept, domain)
		}
		slices.Sort(*group.kept)
		*group.kept = slices.Compact(*group.kept)
	}
	return compiled, nil
}

func loadUserRules(path string) (*userRules, error) {
	var rules UserRules
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			if err := json.Unmarshal(data, &rules); err != nil {
				return nil, fmt.Errorf("rules file: %w", err)
			}
		}
	}
	return compileUserRules(rules)
}

func (f *Filter) UserRules() UserRules {
	return f.users.Load().UserRules
}

func (f *Filter) SetUserRule(text, action string) error {
	domain, err := Normalize(text)
	if err != nil {
		return err
	}
	f.changing.Lock()
	defer f.changing.Unlock()
	current := f.users.Load()
	without := func(domains []string) []string {
		return slices.DeleteFunc(slices.Clone(domains), func(kept string) bool { return kept == domain })
	}
	next := UserRules{Allow: without(current.Allow), Block: without(current.Block)}
	switch action {
	case "allow":
		next.Allow = append(next.Allow, domain)
	case "block":
		next.Block = append(next.Block, domain)
	case "remove":
	default:
		return ErrRuleAction
	}
	compiled, err := compileUserRules(next)
	if err != nil {
		return err
	}
	if err := saveUserRules(f.options.RulesFile, compiled.UserRules); err != nil {
		return err
	}
	f.users.Store(compiled)
	return nil
}

func saveUserRules(path string, rules UserRules) (err error) {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".resolvane-rules-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(temporary.Name())
		}
	}()
	_, writeErr := temporary.Write(append(data, '\n'))
	if err = errors.Join(writeErr, temporary.Sync(), temporary.Close()); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
