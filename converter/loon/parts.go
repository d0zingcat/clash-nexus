package loon

import (
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// extractLoonSection returns the non-empty, non-comment lines inside a [Section]
// block of a Loon .conf file.
func extractLoonSection(conf, sectionHeader string) []string {
	lines := strings.Split(conf, "\n")
	inSection := false
	out := []string{}
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSection = strings.EqualFold(trimmed, sectionHeader)
			continue
		}
		if !inSection || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// ConvertNodes exports only the Loon proxy lines (suitable for Loon [Remote Proxy]).
func (c *Converter) ConvertNodes(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, string, []string, error) {
	full, warnings := convert(config, root, nil, options.BasePath)
	lines := extractLoonSection(full, "[Proxy]")
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return []byte(content), ".list", warnings, nil
}

// ConvertRules exports Loon rules.
// When policy is empty, it outputs all [Rule] lines (with policy).
// When policy is non-empty, it outputs a Loon [Remote Rule] list for that policy (with policy stripped).
func (c *Converter) ConvertRules(config map[string]interface{}, root *yaml.Node, policy string, options converter.Options) ([]byte, string, []string, error) {
	if policy == "" {
		full, warnings := convert(config, root, c.Fetcher, options.BasePath)
		lines := extractLoonSection(full, "[Rule]")
		content := strings.Join(lines, "\n")
		if content != "" {
			content += "\n"
		}
		return []byte(content), ".list", warnings, nil
	}

	filtered := clash.CloneWithRules(config, clash.FilterRulesByPolicy(config, policy))
	full, warnings := convert(filtered, root, c.Fetcher, options.BasePath)
	rawLines := extractLoonSection(full, "[Rule]")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		parsed, ok := clash.ParseRule(line)
		if !ok {
			continue
		}
		if entry, ok := parsed.WithoutPolicy(); ok {
			out = append(out, entry)
		}
	}
	content := strings.Join(out, "\n")
	if content != "" {
		content += "\n"
	}
	return []byte(content), ".list", warnings, nil
}
