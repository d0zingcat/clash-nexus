package clash

import (
	"fmt"
	"strings"

	"clash-nexus/converter"
)

const (
	remoteNodesProviderName = "clash-nexus-nodes"
	remoteProviderInterval  = 86400
)

// RewriteToRemoteProviders rewrites inline proxies and rules in config into
// remote proxy-providers and rule-providers pointing at clash-nexus's own
// /api/subscribe/nodes and /api/subscribe/rules endpoints.
func RewriteToRemoteProviders(config map[string]interface{}, target string, opts converter.RemoteProviderOptions) []string {
	if !opts.Enabled || config == nil {
		return nil
	}
	var warnings []string

	// 1. Rewrite inline proxies into a remote proxy-provider.
	if opts.NodesURL != "" {
		if strings.EqualFold(target, "singbox") {
			warnings = append(warnings, "sing-box does not support remote proxy-providers; keeping inline nodes and only rewriting rule-providers")
		} else {
			rewriteProxiesToProvider(config, opts.NodesURL)
		}
	}

	// 2. Rewrite inline rules into per-policy remote rule-providers.
	if opts.RuleURLForPolicy != nil {
		rewriteRulesToProviders(config, target, opts.RuleURLForPolicy)
	}

	return warnings
}

func rewriteProxiesToProvider(config map[string]interface{}, nodesURL string) {
	proxies := ToMapSlice(config["proxies"])
	if len(proxies) == 0 {
		return
	}

	inlineNames := make(map[string]bool, len(proxies))
	for _, p := range proxies {
		if name := strings.TrimSpace(MapGetStr(p, "name", "")); name != "" {
			inlineNames[name] = true
		}
	}
	if len(inlineNames) == 0 {
		return
	}

	providers := MapGetMap(config, "proxy-providers")
	if providers == nil {
		providers = map[string]interface{}{}
	}
	providers[remoteNodesProviderName] = map[string]interface{}{
		"type":     "http",
		"url":      nodesURL,
		"interval": remoteProviderInterval,
	}
	config["proxy-providers"] = providers
	delete(config, "proxies")

	groups := ToMapSlice(config["proxy-groups"])
	if len(groups) == 0 {
		return
	}
	updatedGroups := make([]interface{}, 0, len(groups))
	for _, g := range groups {
		groupProxies := ToStringSlice(g["proxies"])
		kept := make([]interface{}, 0, len(groupProxies))
		referencedInline := false
		for _, member := range groupProxies {
			if inlineNames[member] {
				referencedInline = true
				continue
			}
			kept = append(kept, member)
		}
		if referencedInline {
			if len(kept) > 0 {
				g["proxies"] = kept
			} else {
				delete(g, "proxies")
			}
			uses := ToStringSlice(g["use"])
			hasProvider := false
			for _, u := range uses {
				if u == remoteNodesProviderName {
					hasProvider = true
					break
				}
			}
			if !hasProvider {
				uses = append(uses, remoteNodesProviderName)
			}
			rawUses := make([]interface{}, len(uses))
			for i, u := range uses {
				rawUses[i] = u
			}
			g["use"] = rawUses
		}
		updatedGroups = append(updatedGroups, g)
	}
	config["proxy-groups"] = updatedGroups
}

func rewriteRulesToProviders(config map[string]interface{}, target string, ruleURLForPolicy func(string) string) {
	policies := ExtractRulePolicies(config)
	if len(policies) == 0 {
		return
	}

	// Preserve any MATCH / FINAL rules from the original config.
	var finalRules []string
	for _, raw := range ToStringSlice(config["rules"]) {
		parsed, ok := ParseRule(raw)
		if ok && (parsed.Type == "MATCH" || parsed.Type == "FINAL") {
			finalRules = append(finalRules, raw)
		}
	}

	ruleProviders := MapGetMap(config, "rule-providers")
	if ruleProviders == nil {
		ruleProviders = map[string]interface{}{}
	}

	newRules := make([]interface{}, 0, len(policies)+len(finalRules))
	for i, policy := range policies {
		providerName := fmt.Sprintf("clash-nexus-rules-%02d", i+1)
		entry := map[string]interface{}{
			"type":     "http",
			"behavior": "classical",
			"url":      ruleURLForPolicy(policy),
			"interval": remoteProviderInterval,
		}
		if strings.EqualFold(target, "egern") {
			entry["egern-native"] = true
		}
		ruleProviders[providerName] = entry
		newRules = append(newRules, fmt.Sprintf("RULE-SET,%s,%s", providerName, policy))
	}
	for _, finalRule := range finalRules {
		newRules = append(newRules, finalRule)
	}

	config["rule-providers"] = ruleProviders
	config["rules"] = newRules
}
