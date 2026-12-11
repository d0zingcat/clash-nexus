package stash

import (
	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// ConvertNodes exports only the Stash-compatible proxies in proxy-provider YAML format.
func (c *Converter) ConvertNodes(config map[string]interface{}, _ *yaml.Node, _ converter.Options) ([]byte, string, []string, error) {
	warnings := []string{}
	proxies := []interface{}{}
	if raw, ok := config["proxies"]; ok {
		if built, ok := buildProxies(raw, &warnings); ok {
			proxies = built
		}
	}
	out := map[string]interface{}{
		"proxies": proxies,
	}
	data, err := converter.Marshal(out)
	return data, ".yaml", warnings, err
}

// ConvertRules exports Stash-compatible rules.
// When policy is empty, it outputs all converted rules under `rules:`.
// When policy is non-empty, it outputs a Stash classical rule-provider under `payload:` with policy stripped.
func (c *Converter) ConvertRules(config map[string]interface{}, _ *yaml.Node, policy string, _ converter.Options) ([]byte, string, []string, error) {
	warnings := []string{}
	if policy == "" {
		rules := []interface{}{}
		if raw, ok := config["rules"]; ok {
			if built, ok := buildRules(raw, &warnings); ok {
				rules = built
			}
		}
		out := map[string]interface{}{
			"rules": rules,
		}
		data, err := converter.Marshal(out)
		return data, ".yaml", warnings, err
	}
	filtered := clash.FilterRulesByPolicy(config, policy)
	rawFiltered := make([]interface{}, len(filtered))
	for i, r := range filtered {
		rawFiltered[i] = r
	}
	built, _ := buildRules(rawFiltered, &warnings)
	payload := make([]string, 0, len(built))
	for _, item := range built {
		s, ok := item.(string)
		if !ok {
			continue
		}
		parsed, ok := clash.ParseRule(s)
		if !ok {
			continue
		}
		if entry, ok := parsed.WithoutPolicy(); ok {
			payload = append(payload, entry)
		}
	}
	out := map[string]interface{}{
		"payload": payload,
	}
	data, err := converter.Marshal(out)
	return data, ".yaml", warnings, err
}
