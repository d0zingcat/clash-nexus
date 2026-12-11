package clashoutput

import (
	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// ConvertNodes exports only the Clash proxies list in Clash proxy-provider YAML format.
func (c *Converter) ConvertNodes(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, string, []string, error) {
	var warnings []string
	working := make(map[string]interface{}, len(config))
	for k, v := range config {
		working[k] = v
	}
	if options.ExpandProxyProviders {
		expandWarnings, err := clash.ExpandProxyProviders(working, clash.ExpandOptions{
			Fetcher:  c.Fetcher,
			BasePath: options.BasePath,
			RootNode: root,
		})
		if err != nil {
			return nil, ".yaml", nil, err
		}
		warnings = append(warnings, expandWarnings...)
	}
	proxies := clash.ToMapSlice(working["proxies"])
	out := map[string]interface{}{
		"proxies": proxies,
	}
	data, err := converter.Marshal(out)
	return data, ".yaml", warnings, err
}

// ConvertRules exports Clash rules.
// When policy is empty, it outputs all rules under `rules:`.
// When policy is non-empty, it outputs a Clash classical rule-provider under `payload:` with policy stripped.
func (c *Converter) ConvertRules(config map[string]interface{}, _ *yaml.Node, policy string, _ converter.Options) ([]byte, string, []string, error) {
	if policy == "" {
		rules := clash.ToStringSlice(config["rules"])
		out := map[string]interface{}{
			"rules": rules,
		}
		data, err := converter.Marshal(out)
		return data, ".yaml", nil, err
	}
	filtered := clash.FilterRulesByPolicy(config, policy)
	payload := make([]string, 0, len(filtered))
	for _, raw := range filtered {
		parsed, ok := clash.ParseRule(raw)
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
	return data, ".yaml", nil, err
}
