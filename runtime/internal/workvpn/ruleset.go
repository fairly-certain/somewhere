package workvpn

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"

	"gopkg.in/yaml.v3"
)

// RuleEntry is one checked-in rule or exception with the reason it exists.
type RuleEntry struct {
	Name   string `yaml:"name"`
	Policy string `yaml:"policy,omitempty"`
	Why    string `yaml:"why"`
}

// RuleSet is the checked-in, non-secret source of truth for hostname rules.
type RuleSet struct {
	Rules      []RuleEntry `yaml:"rules"`
	Exceptions []RuleEntry `yaml:"exceptions"`
}

// DesiredRules is what a sync sends to the gateway.
type DesiredRules struct {
	ProxyDomains  []string `json:"proxy_domains"`
	PreferDomains []string `json:"prefer_domains,omitempty"`
	DirectDomains []string `json:"direct_domains"`
}

// LoadRuleSet reads a rules file, rejecting unknown fields, unknown policies and entries without a reason.
func LoadRuleSet(path string) (RuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return RuleSet{}, err
	}
	var set RuleSet
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&set); err != nil {
		return RuleSet{}, fmt.Errorf("rules file %s: %w", path, err)
	}
	for _, entry := range set.Rules {
		if entry.Why == "" {
			return RuleSet{}, fmt.Errorf("rules file entry %q needs a why", entry.Name)
		}
		switch RulePolicy(entry.Policy) {
		case RuleNone, RuleStrict, RulePreferVPN, RuleDirect:
		default:
			return RuleSet{}, fmt.Errorf("rules file entry %q has unknown policy %q; use strict, prefer-vpn or direct", entry.Name, entry.Policy)
		}
	}
	for _, entry := range set.Exceptions {
		if entry.Why == "" {
			return RuleSet{}, fmt.Errorf("rules file entry %q needs a why", entry.Name)
		}
		if entry.Policy != "" && RulePolicy(entry.Policy) != RuleDirect {
			return RuleSet{}, fmt.Errorf("exception %q must not override policy %q", entry.Name, entry.Policy)
		}
	}
	if len(set.Rules) == 0 {
		return RuleSet{}, errors.New("rules file has no rules")
	}
	return set, nil
}

// Desired returns the sorted strict, prefer-vpn and direct rule names.
func (s RuleSet) Desired() DesiredRules {
	d := DesiredRules{ProxyDomains: []string{}, DirectDomains: []string{}}
	for _, entry := range s.Rules {
		name := normalName(entry.Name)
		switch RulePolicy(entry.Policy) {
		case RulePreferVPN:
			d.PreferDomains = append(d.PreferDomains, name)
		case RuleDirect:
			d.DirectDomains = append(d.DirectDomains, name)
		default:
			d.ProxyDomains = append(d.ProxyDomains, name)
		}
	}
	for _, entry := range s.Exceptions {
		d.DirectDomains = append(d.DirectDomains, normalName(entry.Name))
	}
	slices.Sort(d.ProxyDomains)
	slices.Sort(d.PreferDomains)
	slices.Sort(d.DirectDomains)
	return d
}

// ReplaceRules sets every strict, prefer-vpn and direct rule at once and validates the result.
func ReplaceRules(c Config, d DesiredRules) (Config, error) {
	c.ProxyDomains = slices.Sorted(slices.Values(d.ProxyDomains))
	c.PreferDomains = slices.Sorted(slices.Values(d.PreferDomains))
	c.DirectDomains = slices.Sorted(slices.Values(d.DirectDomains))
	for i := range c.ProxyDomains {
		c.ProxyDomains[i] = normalName(c.ProxyDomains[i])
	}
	for i := range c.PreferDomains {
		c.PreferDomains[i] = normalName(c.PreferDomains[i])
	}
	for i := range c.DirectDomains {
		c.DirectDomains[i] = normalName(c.DirectDomains[i])
	}
	return c, c.Validate()
}

// RuleChange is one difference between the gateway and the rules file.
type RuleChange struct {
	Action string `json:"action"`
	Name   string `json:"name"`
}

// Diff lists what applying desired would change on a gateway with current rules.
func Diff(current Rules, desired DesiredRules) []RuleChange {
	var changes []RuleChange
	compare := func(have, want []string, add, remove string) {
		for _, name := range want {
			if !slices.Contains(have, name) {
				changes = append(changes, RuleChange{add, name})
			}
		}
		for _, name := range have {
			if !slices.Contains(want, name) {
				changes = append(changes, RuleChange{remove, name})
			}
		}
	}
	compare(current.ProxyDomains, desired.ProxyDomains, "add", "remove")
	compare(current.PreferDomains, desired.PreferDomains, "prefer", "unprefer")
	compare(current.DirectDomains, desired.DirectDomains, "exclude", "unexclude")
	return changes
}
