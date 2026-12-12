package clash

import (
	"strings"
)

// ParsedRule represents a parsed Clash rule entry.
type ParsedRule struct {
	Type    string
	Value   string
	Policy  string
	Options []string
}

// ParseRule parses a Clash rule string such as:
//   - "DOMAIN-SUFFIX,google.com,PROXY"
//   - "IP-CIDR,1.2.3.4/32,DIRECT,no-resolve"
//   - "MATCH,PROXY"
func ParseRule(raw string) (ParsedRule, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return ParsedRule{}, false
	}
	parts := splitRuleFields(line)
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	ruleType := strings.ToUpper(parts[0])
	if ruleType == "MATCH" || ruleType == "FINAL" {
		if len(parts) < 2 || parts[1] == "" {
			return ParsedRule{}, false
		}
		return ParsedRule{
			Type:   ruleType,
			Policy: parts[1],
		}, true
	}
	if len(parts) < 3 || parts[2] == "" {
		return ParsedRule{}, false
	}
	var opts []string
	if len(parts) > 3 {
		for _, opt := range parts[3:] {
			if opt != "" {
				opts = append(opts, opt)
			}
		}
	}
	return ParsedRule{
		Type:    ruleType,
		Value:   parts[1],
		Policy:  parts[2],
		Options: opts,
	}, true
}

// splitRuleFields splits a Clash rule line on top-level commas, preserving
// nested parentheses used by logical rules such as AND/OR/NOT.
func splitRuleFields(line string) []string {
	var fields []string
	depth := 0
	start := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				fields = append(fields, line[start:i])
				start = i + 1
			}
		}
	}
	fields = append(fields, line[start:])
	return fields
}

// WithoutPolicy formats the rule as a classical rule-set entry (without policy).
// Returns empty string and false for MATCH/FINAL rules.
func (r ParsedRule) WithoutPolicy() (string, bool) {
	if r.Type == "" || r.Type == "MATCH" || r.Type == "FINAL" {
		return "", false
	}
	parts := []string{r.Type, r.Value}
	parts = append(parts, r.Options...)
	return strings.Join(parts, ","), true
}

// ExtractRulePolicies returns the ordered, deduplicated list of policy names
// that have at least one non-MATCH/FINAL rule in config["rules"].
func ExtractRulePolicies(config map[string]interface{}) []string {
	rules := ToStringSlice(config["rules"])
	if len(rules) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range rules {
		parsed, ok := ParseRule(raw)
		if !ok || parsed.Type == "MATCH" || parsed.Type == "FINAL" {
			continue
		}
		if parsed.Policy == "" || seen[parsed.Policy] {
			continue
		}
		seen[parsed.Policy] = true
		out = append(out, parsed.Policy)
	}
	return out
}

// MatchPolicy checks whether a rule's policy matches the requested policy name.
func MatchPolicy(rulePolicy, targetPolicy string) bool {
	return strings.EqualFold(strings.TrimSpace(rulePolicy), strings.TrimSpace(targetPolicy))
}

// FilterRulesByPolicy returns the subset of Clash rule strings targeting policy
// (excluding MATCH/FINAL).
func FilterRulesByPolicy(config map[string]interface{}, policy string) []string {
	rules := ToStringSlice(config["rules"])
	if len(rules) == 0 {
		return nil
	}
	out := make([]string, 0)
	for _, raw := range rules {
		parsed, ok := ParseRule(raw)
		if !ok || parsed.Type == "MATCH" || parsed.Type == "FINAL" {
			continue
		}
		if MatchPolicy(parsed.Policy, policy) {
			out = append(out, raw)
		}
	}
	return out
}

// CloneWithRules returns a shallow copy of config with its "rules" replaced.
func CloneWithRules(config map[string]interface{}, rules []string) map[string]interface{} {
	cloned := make(map[string]interface{}, len(config))
	for k, v := range config {
		cloned[k] = v
	}
	raw := make([]interface{}, len(rules))
	for i, r := range rules {
		raw[i] = r
	}
	cloned["rules"] = raw
	return cloned
}
