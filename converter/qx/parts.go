package qx

import (
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// extractQXSection returns the non-empty, non-comment lines inside a [section]
// block of a Quantumult X .conf file.
func extractQXSection(conf, sectionHeader string) []string {
	lines := strings.Split(conf, "\n")
	inSection := false
	out := []string{}
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSection = strings.EqualFold(trimmed, sectionHeader)
			continue
		}
		if !inSection || trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// ConvertNodes exports only the QX server lines (suitable for QX [server_remote]).
func (c *Converter) ConvertNodes(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, string, []string, error) {
	full, warnings := convert(config, root, options, nil)
	lines := extractQXSection(full, "[server_local]")
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return []byte(content), ".list", warnings, nil
}

// ConvertRules exports QX filter rules.
// When policy is empty, it outputs all [filter_local] lines (with policy).
// When policy is non-empty, it outputs a QX [filter_remote] list for that policy (with policy stripped).
func (c *Converter) ConvertRules(config map[string]interface{}, root *yaml.Node, policy string, options converter.Options) ([]byte, string, []string, error) {
	if policy == "" {
		full, warnings := convert(config, root, options, c.Fetcher)
		lines := extractQXSection(full, "[filter_local]")
		content := strings.Join(lines, "\n")
		if content != "" {
			content += "\n"
		}
		return []byte(content), ".list", warnings, nil
	}

	filtered := clash.CloneWithRules(config, clash.FilterRulesByPolicy(config, policy))
	full, warnings := convert(filtered, root, options, c.Fetcher)
	rawLines := extractQXSection(full, "[filter_local]")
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
