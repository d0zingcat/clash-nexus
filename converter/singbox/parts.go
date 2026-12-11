package singbox

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

var nonNodeOutboundTypes = map[string]bool{
	"selector": true,
	"urltest":  true,
	"direct":   true,
	"block":    true,
	"dns":      true,
}

// ConvertNodes exports only the sing-box proxy outbounds (excluding selector,
// urltest, direct, block, and dns outbounds).
func (c *Converter) ConvertNodes(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, string, []string, error) {
	fullBytes, warnings, err := c.ConvertWithOptions(config, root, options)
	if err != nil {
		return nil, ".json", warnings, err
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(fullBytes, &parsed); err != nil {
		return nil, ".json", warnings, err
	}
	nodes := []interface{}{}
	if rawOutbounds, ok := parsed["outbounds"].([]interface{}); ok {
		for _, item := range rawOutbounds {
			ob, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			obType, _ := ob["type"].(string)
			if nonNodeOutboundTypes[obType] {
				continue
			}
			nodes = append(nodes, ob)
		}
	}
	out := map[string]interface{}{
		"outbounds": nodes,
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, ".json", warnings, err
	}
	return append(data, '\n'), ".json", warnings, nil
}

// ConvertRules exports sing-box rules.
// When policy is empty, it outputs {"route": {"rules": [...]}} from the full conversion.
// When policy is non-empty, it outputs a sing-box headless rule-set JSON (version 2)
// for the matching policy.
func (c *Converter) ConvertRules(config map[string]interface{}, root *yaml.Node, policy string, options converter.Options) ([]byte, string, []string, error) {
	if policy == "" {
		fullBytes, warnings, err := c.ConvertWithOptions(config, root, options)
		if err != nil {
			return nil, ".json", warnings, err
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal(fullBytes, &parsed); err != nil {
			return nil, ".json", warnings, err
		}
		var routeRules interface{} = []interface{}{}
		if route, ok := parsed["route"].(map[string]interface{}); ok {
			if r, ok := route["rules"]; ok && r != nil {
				routeRules = r
			}
		}
		out := map[string]interface{}{
			"route": map[string]interface{}{
				"rules": routeRules,
			},
		}
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return nil, ".json", warnings, err
		}
		return append(data, '\n'), ".json", warnings, nil
	}

	warnings := []string{}
	filtered := clash.FilterRulesByPolicy(config, policy)
	var (
		domains        []string
		domainSuffixes []string
		domainKeywords []string
		domainRegexes  []string
		ipCIDRs        []string
		srcIPCIDRs     []string
		ports          []int
		srcPorts       []int
		processNames   []string
		networks       []string
	)
	for _, raw := range filtered {
		parsed, ok := clash.ParseRule(raw)
		if !ok {
			continue
		}
		switch parsed.Type {
		case "DOMAIN":
			domains = append(domains, parsed.Value)
		case "DOMAIN-SUFFIX":
			domainSuffixes = append(domainSuffixes, parsed.Value)
		case "DOMAIN-KEYWORD":
			domainKeywords = append(domainKeywords, parsed.Value)
		case "DOMAIN-REGEX":
			domainRegexes = append(domainRegexes, parsed.Value)
		case "IP-CIDR", "IP-CIDR6":
			ipCIDRs = append(ipCIDRs, parsed.Value)
		case "SRC-IP-CIDR":
			srcIPCIDRs = append(srcIPCIDRs, parsed.Value)
		case "DST-PORT":
			if p, err := strconv.Atoi(parsed.Value); err == nil {
				ports = append(ports, p)
			}
		case "SRC-PORT":
			if p, err := strconv.Atoi(parsed.Value); err == nil {
				srcPorts = append(srcPorts, p)
			}
		case "PROCESS-NAME":
			processNames = append(processNames, parsed.Value)
		case "NETWORK":
			networks = append(networks, strings.ToLower(parsed.Value))
		default:
			warnings = append(warnings, fmt.Sprintf("sing-box rule-set: skipped unsupported rule type %q (%s)", parsed.Type, raw))
		}
	}

	ruleObj := map[string]interface{}{}
	if len(domains) > 0 {
		ruleObj["domain"] = domains
	}
	if len(domainSuffixes) > 0 {
		ruleObj["domain_suffix"] = domainSuffixes
	}
	if len(domainKeywords) > 0 {
		ruleObj["domain_keyword"] = domainKeywords
	}
	if len(domainRegexes) > 0 {
		ruleObj["domain_regex"] = domainRegexes
	}
	if len(ipCIDRs) > 0 {
		ruleObj["ip_cidr"] = ipCIDRs
	}
	if len(srcIPCIDRs) > 0 {
		ruleObj["source_ip_cidr"] = srcIPCIDRs
	}
	if len(ports) > 0 {
		ruleObj["port"] = ports
	}
	if len(srcPorts) > 0 {
		ruleObj["source_port"] = srcPorts
	}
	if len(processNames) > 0 {
		ruleObj["process_name"] = processNames
	}
	if len(networks) > 0 {
		ruleObj["network"] = networks
	}

	rulesList := []interface{}{}
	if len(ruleObj) > 0 {
		rulesList = append(rulesList, ruleObj)
	}
	out := map[string]interface{}{
		"version": 2,
		"rules":   rulesList,
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, ".json", warnings, err
	}
	return append(data, '\n'), ".json", warnings, nil
}
