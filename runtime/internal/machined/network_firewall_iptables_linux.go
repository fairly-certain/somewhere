package machined

import (
	"bufio"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

type iptablesState struct {
	policies map[string]string
	rules    map[string][][]string
}

// Parse save-format tokens without a shell. Foreign rules remain in memory
// only. A quoted comment containing flag text cannot become a jump or command.
func firewallTokens(line string) ([]string, error) {
	result := []string{}
	var token strings.Builder
	quote := false
	escaped := false
	started := false
	for _, character := range line {
		if escaped {
			token.WriteRune(character)
			escaped = false
			started = true
			continue
		}
		if character == '\\' {
			escaped = true
			started = true
			continue
		}
		if character == '"' {
			quote = !quote
			started = true
			continue
		}
		if (character == ' ' || character == '\t') && !quote {
			if started {
				result = append(result, token.String())
				token.Reset()
				started = false
			}
			continue
		}
		token.WriteRune(character)
		started = true
	}
	if quote || escaped {
		return nil, errors.New("invalid iptables save quoting")
	}
	if started {
		result = append(result, token.String())
	}
	return result, nil
}
func parseIPTablesSave(text string) (iptablesState, error) {
	state := iptablesState{policies: map[string]string{}, rules: map[string][][]string{}}
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || line == "COMMIT" {
			continue
		}
		if strings.HasPrefix(line, "*") {
			if line != "*filter" {
				return state, errors.New("unexpected iptables table")
			}
			continue
		}
		fields, err := firewallTokens(line)
		if err != nil {
			return state, err
		}
		if len(fields) == 3 && strings.HasPrefix(fields[0], ":") {
			name := strings.TrimPrefix(fields[0], ":")
			if _, duplicate := state.policies[name]; duplicate {
				return state, errors.New("duplicate iptables chain")
			}
			state.policies[name] = fields[1]
			continue
		}
		if len(fields) < 3 || fields[0] != "-A" {
			return state, errors.New("invalid iptables save command")
		}
		state.rules[fields[1]] = append(state.rules[fields[1]], fields[2:])
	}
	return state, scanner.Err()
}
func networkIPTablesDelta(plan NetworkFirewallPlan, text string) (string, error) {
	if !importIDPattern.MatchString(plan.NetworkID) || plan.IPTablesChain != "FG"+plan.NetworkID[:20] {
		return "", ErrNetworkConflict
	}
	state, err := parseIPTablesSave(text)
	if err != nil {
		return "", err
	}
	policy, exists := state.policies[plan.IPTablesChain]
	if exists && (policy != "-" || !equalFirewallRules(state.rules[plan.IPTablesChain], plan.IPTablesRules)) {
		return "", errors.New("owned IPv4 chain contains a foreign policy or rule")
	}
	expected := map[string][][]string{}
	for _, hook := range plan.IPTablesHooks {
		if len(hook) < 2 {
			return "", ErrNetworkConflict
		}
		expected[hook[0]] = append(expected[hook[0]], hook[1:])
	}
	owned := map[string][][]string{}
	correct := exists
	marker := "forge:" + plan.NetworkID + ":"
	for chain, rules := range state.rules {
		if chain == plan.IPTablesChain {
			continue
		}
		for _, rule := range rules {
			candidate := slices.Contains(rule, plan.IPTablesChain)
			for _, value := range rule {
				if strings.HasPrefix(value, marker) {
					candidate = true
				}
			}
			if !candidate {
				continue
			}
			match := false
			for _, hook := range expected[chain] {
				if equalFirewallRule(hook, rule) {
					match = true
					break
				}
			}
			if !match {
				return "", errors.New("IPv4 firewall contains a foreign reference to Forge ownership")
			}
			owned[chain] = append(owned[chain], rule)
		}
	}
	for chain, hooks := range expected {
		rules := state.rules[chain]
		if len(rules) < len(hooks) || len(owned[chain]) != len(hooks) {
			correct = false
			continue
		}
		for index, hook := range hooks {
			if !equalFirewallRule(rules[index], hook) {
				correct = false
			}
		}
	}
	if correct {
		return "", nil
	}
	var batch strings.Builder
	batch.WriteString("*filter\n")
	if !exists {
		batch.WriteString(":" + plan.IPTablesChain + " - [0:0]\n")
		for _, rule := range plan.IPTablesRules {
			batch.WriteString("-A " + plan.IPTablesChain + " " + strings.Join(rule, " ") + "\n")
		}
	}
	for _, chain := range []string{"INPUT", "OUTPUT", "FORWARD"} {
		for _, rule := range owned[chain] {
			batch.WriteString("-D " + chain + " " + strings.Join(rule, " ") + "\n")
		}
	}
	for index := len(plan.IPTablesHooks) - 1; index >= 0; index-- {
		hook := plan.IPTablesHooks[index]
		batch.WriteString("-I " + hook[0] + " 1 " + strings.Join(hook[1:], " ") + "\n")
	}
	batch.WriteString("COMMIT\n")
	return batch.String(), nil
}

// Save normalises the order of source, interface, protocol and module flags.
// These owned matches are conjunctions of flag/value pairs. Rule order itself
// remains significant, and additional or repeated matches must not disappear.
func canonicalFirewallRule(rule []string) string {
	if len(rule)%2 != 0 {
		return ""
	}
	pairs := make([]string, 0, len(rule)/2)
	for index := 0; index < len(rule); index += 2 {
		if !strings.HasPrefix(rule[index], "-") {
			return ""
		}
		pair, _ := json.Marshal(rule[index : index+2])
		pairs = append(pairs, string(pair))
	}
	slices.Sort(pairs)
	data, _ := json.Marshal(pairs)
	return string(data)
}
func equalFirewallRule(a, b []string) bool {
	canonical := canonicalFirewallRule(a)
	return canonical != "" && canonical == canonicalFirewallRule(b)
}
func equalFirewallRules(a, b [][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if !equalFirewallRule(a[index], b[index]) {
			return false
		}
	}
	return true
}
