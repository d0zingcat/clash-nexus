package egern

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// ConvertNodes exports only the Egern proxies list in Egern proxy-subscription YAML format.
func (c *Converter) ConvertNodes(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, string, []string, error) {
	warnings := []string{}
	full := buildEgernConfig(config, root, nil, options.BasePath, &warnings)
	proxies, ok := full["proxies"]
	if !ok || proxies == nil {
		proxies = []interface{}{}
	}
	out := map[string]interface{}{
		"proxies": proxies,
	}
	data, err := converter.Marshal(out)
	return data, ".yaml", warnings, err
}

// ConvertRules exports Egern rules.
// When policy is empty, it outputs the combined Egern `rules:` YAML.
// When policy is non-empty, it outputs an Egern native rule-set YAML
// (domain_set, domain_suffix_set, domain_keyword_set, ip_cidr_set, etc.).
func (c *Converter) ConvertRules(config map[string]interface{}, root *yaml.Node, policy string, options converter.Options) ([]byte, string, []string, error) {
	warnings := []string{}
	if policy == "" {
		full := buildEgernConfig(config, root, c.Fetcher, options.BasePath, &warnings)
		rules, ok := full["rules"]
		if !ok || rules == nil {
			rules = []interface{}{}
		}
		out := map[string]interface{}{
			"rules": rules,
		}
		data, err := converter.Marshal(out)
		return data, ".yaml", warnings, err
	}

	filtered := clash.FilterRulesByPolicy(config, policy)
	var (
		domainSet        []string
		domainSuffixSet  []string
		domainKeywordSet []string
		domainRegexSet   []string
		ipCIDRSet        []string
		ipCIDR6Set       []string
		asnSet           []string
		geoIPSet         []string
		noResolve        bool
	)

	for _, raw := range filtered {
		parsed, ok := clash.ParseRule(raw)
		if !ok {
			continue
		}
		for _, opt := range parsed.Options {
			if strings.EqualFold(opt, "no-resolve") {
				noResolve = true
			}
		}
		switch parsed.Type {
		case "DOMAIN":
			domainSet = append(domainSet, parsed.Value)
		case "DOMAIN-SUFFIX":
			domainSuffixSet = append(domainSuffixSet, parsed.Value)
		case "DOMAIN-KEYWORD":
			domainKeywordSet = append(domainKeywordSet, parsed.Value)
		case "DOMAIN-REGEX":
			domainRegexSet = append(domainRegexSet, parsed.Value)
		case "IP-CIDR":
			if strings.Contains(parsed.Value, ":") {
				ipCIDR6Set = append(ipCIDR6Set, parsed.Value)
			} else {
				ipCIDRSet = append(ipCIDRSet, parsed.Value)
			}
		case "IP-CIDR6":
			ipCIDR6Set = append(ipCIDR6Set, parsed.Value)
		case "IP-ASN":
			asnSet = append(asnSet, parsed.Value)
		case "GEOIP":
			geoIPSet = append(geoIPSet, parsed.Value)
		default:
			warnings = append(warnings, fmt.Sprintf("Egern rule_set: skipped unsupported rule type %q (%s)", parsed.Type, raw))
		}
	}

	out := map[string]interface{}{}
	if noResolve {
		out["no_resolve"] = true
	}
	if len(domainSet) > 0 {
		out["domain_set"] = domainSet
	}
	if len(domainSuffixSet) > 0 {
		out["domain_suffix_set"] = domainSuffixSet
	}
	if len(domainKeywordSet) > 0 {
		out["domain_keyword_set"] = domainKeywordSet
	}
	if len(domainRegexSet) > 0 {
		out["domain_regex_set"] = domainRegexSet
	}
	if len(ipCIDRSet) > 0 {
		out["ip_cidr_set"] = ipCIDRSet
	}
	if len(ipCIDR6Set) > 0 {
		out["ip_cidr6_set"] = ipCIDR6Set
	}
	if len(asnSet) > 0 {
		out["asn_set"] = asnSet
	}
	if len(geoIPSet) > 0 {
		out["geoip_set"] = geoIPSet
	}

	data, err := converter.Marshal(out)
	return data, ".yaml", warnings, err
}
