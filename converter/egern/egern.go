// Package egern converts a Clash (mihomo) YAML config to an Egern YAML config.
package egern

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// Converter converts Clash YAML to Egern YAML format.
type Converter struct {
	Fetcher clash.ProviderFetcher
}

// New returns a new Egern Converter.
func New() *Converter { return &Converter{} }

// NewWithFetcher returns an Egern Converter that checks remote rule-providers
// and falls back to inlining unavailable providers.
func NewWithFetcher(fetcher clash.ProviderFetcher) *Converter {
	return &Converter{Fetcher: fetcher}
}

// Name returns the short identifier for this converter.
func (c *Converter) Name() string { return "egern" }

// DefaultExtension returns the file extension for Egern configs.
func (c *Converter) DefaultExtension() string { return ".yaml" }

// Convert transforms a Clash config map into an Egern YAML byte slice.
func (c *Converter) Convert(config map[string]interface{}, root *yaml.Node) ([]byte, []string, error) {
	return c.ConvertWithOptions(config, root, converter.Options{})
}

// ConvertWithOptions behaves like Convert, but when options.EgernBase holds
// an existing Egern YAML config, subscription-owned keys are replaced with
// freshly converted values while every other top-level key from the base
// (mitm, modules, rewrites, local device settings, ...) is preserved.
func (c *Converter) ConvertWithOptions(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, []string, error) {
	warnings := []string{}
	out := buildEgernConfig(config, root, c.Fetcher, options.BasePath, &warnings)
	if len(strings.TrimSpace(string(options.EgernBase))) > 0 {
		merged, warn, err := mergeEgernWithBase(out, options.EgernBase)
		if err != nil {
			return nil, warnings, err
		}
		out = merged
		if warn != "" {
			warnings = append(warnings, warn)
		}
	}
	content, err := converter.Marshal(out)
	return content, warnings, err
}

// egernManagedKeys are owned by the subscription: each conversion replaces
// them wholesale (dropping the key when the subscription yields nothing, so
// stale nodes/groups/rules never linger). Every other top-level key belongs
// to the user or device and is preserved from the base config.
var egernManagedKeys = []string{"proxies", "policy_groups", "rules", "dns"}

func mergeEgernWithBase(generated map[string]interface{}, baseData []byte) (map[string]interface{}, string, error) {
	var base map[string]interface{}
	if err := yaml.Unmarshal(baseData, &base); err != nil {
		return nil, "", fmt.Errorf("invalid egern base YAML: %w", err)
	}
	if base == nil {
		base = map[string]interface{}{}
	}
	managed := map[string]bool{}
	for _, k := range egernManagedKeys {
		managed[k] = true
	}
	out := make(map[string]interface{}, len(base)+len(generated))
	for k, v := range base {
		out[k] = v
	}
	for _, k := range egernManagedKeys {
		if v, ok := generated[k]; ok {
			out[k] = v
		} else {
			delete(out, k)
		}
	}
	for k, v := range generated {
		if managed[k] {
			continue
		}
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	preserved := make([]string, 0, len(base))
	for k := range base {
		if !managed[k] {
			preserved = append(preserved, k)
		}
	}
	sort.Strings(preserved)
	warn := ""
	if len(preserved) > 0 {
		warn = fmt.Sprintf("preserved %d user key(s) from base: %s", len(preserved), strings.Join(preserved, ", "))
	}
	return out, warn, nil
}

// ---------------------------------------------------------------------------
// Top-level config assembly
// ---------------------------------------------------------------------------

func buildEgernConfig(config map[string]interface{}, root *yaml.Node, fetcher clash.ProviderFetcher, basePath string, warnings *[]string) map[string]interface{} {
	out := map[string]interface{}{}

	// IPv6
	if ipv6 := clash.MapGetBool(config, "ipv6", false); ipv6 {
		out["ipv6"] = true
	}

	// Ports
	mixedPort := clash.MapGetInt(config, "mixed-port", 0)
	httpPort := clash.MapGetInt(config, "port", 0)
	socksPort := clash.MapGetInt(config, "socks-port", 0)
	if mixedPort > 0 {
		// Egern has separate HTTP and SOCKS listeners and no Clash-style mixed-port.
		// Reuse mixed-port for HTTP proxy only to avoid binding two protocols to one port.
		out["http_port"] = mixedPort
	} else {
		if httpPort > 0 {
			out["http_port"] = httpPort
		}
		if socksPort > 0 && socksPort != httpPort {
			out["socks_port"] = socksPort
		}
	}

	// Allow external connections
	if clash.MapGetBool(config, "allow-lan", false) {
		out["allow_external_connections"] = true
	}

	// Standard bypass
	out["bypass_tunnel_proxy"] = []string{
		"*.local",
		"192.168.0.0/16",
		"10.0.0.0/8",
		"172.16.0.0/12",
	}

	// real_ip_domains from fake-ip-filter
	dnsCfg, _ := clash.MapGet[map[string]interface{}](config, "dns")
	if dnsCfg != nil {
		fakeIPFilter := clash.ToStringSlice(dnsCfg["fake-ip-filter"])
		realIPs := make([]string, 0, len(fakeIPFilter))
		for _, f := range fakeIPFilter {
			if f != "*" {
				if strings.HasPrefix(f, "+.") {
					f = "*." + strings.TrimPrefix(f, "+.")
				}
				realIPs = append(realIPs, f)
			}
		}
		if len(realIPs) > 0 {
			out["real_ip_domains"] = realIPs
		}
	}

	out["hijack_dns"] = []string{"*"}

	// DNS
	if egernDNS := buildEgernDNS(config, root, warnings); egernDNS != nil {
		out["dns"] = egernDNS
	}

	// Proxy providers map (needed for policy_groups)
	providerOrder := clash.OrderedKeysFromNode(root, "proxy-providers")
	_, providersMap := clash.ToOrderedMap(config["proxy-providers"])
	if providersMap == nil {
		providersMap = map[string]interface{}{}
	}
	if len(providerOrder) == 0 {
		providerOrder, _ = clash.ToOrderedMap(config["proxy-providers"])
	}

	// Proxies
	proxies := clash.ToMapSlice(config["proxies"])
	egernProxies := buildEgernProxies(proxies, warnings)
	if len(egernProxies) > 0 {
		out["proxies"] = egernProxies
	}

	// Policy groups
	groups := clash.ToMapSlice(config["proxy-groups"])
	if egernGroups := buildEgernPolicyGroups(groups, providersMap, providerOrder, egernProxyNames(egernProxies), warnings); len(egernGroups) > 0 {
		out["policy_groups"] = egernGroups
	}

	// Rules
	rules, _ := config["rules"].([]interface{})
	rules = converter.RejectRemovedProxyRules(rules, proxies, groups, egernProxyNames(egernProxies), "Egern", warnings)
	ruleProviderOrder := clash.OrderedKeysFromNode(root, "rule-providers")
	_, ruleProvidersMap := clash.ToOrderedMap(config["rule-providers"])
	if ruleProvidersMap == nil {
		ruleProvidersMap = map[string]interface{}{}
	}
	if len(ruleProviderOrder) == 0 {
		ruleProviderOrder, _ = clash.ToOrderedMap(config["rule-providers"])
	}
	var inlineWarnings []string
	var inlinedProviders map[string]bool
	rules, inlinedProviders, inlineWarnings = clash.InlineUnavailableRuleProviders(
		context.Background(),
		rules,
		ruleProvidersMap,
		fetcher,
		basePath,
		func(cfg map[string]interface{}, rawURL string) (string, bool) {
			if clash.MapGetBool(cfg, "egern-native", false) && rawURL != "" {
				return rawURL, true
			}
			return convertRuleProviderURL(rawURL)
		},
	)
	*warnings = append(*warnings, inlineWarnings...)
	if egernRules := buildEgernRules(rules, ruleProvidersMap, ruleProviderOrder, inlinedProviders, warnings); len(egernRules) > 0 {
		out["rules"] = egernRules
	}

	return out
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

func buildEgernDNS(config map[string]interface{}, root *yaml.Node, warnings *[]string) map[string]interface{} {
	dnsCfg, _ := clash.MapGet[map[string]interface{}](config, "dns")

	hostsMap, _ := config["hosts"].(map[string]interface{})
	var nsPolicy map[string]interface{}
	if dnsCfg != nil {
		nsPolicy, _ = dnsCfg["nameserver-policy"].(map[string]interface{})
	}
	_, ruleProvidersMap := clash.ToOrderedMap(config["rule-providers"])
	if ruleProvidersMap == nil {
		ruleProvidersMap = map[string]interface{}{}
	}

	if dnsCfg == nil && len(hostsMap) == 0 {
		return nil
	}

	out := map[string]interface{}{}

	// Bootstrap from default-nameserver
	bootstrap := []string{}
	if dnsCfg != nil {
		for _, ns := range clash.ToStringSlice(dnsCfg["default-nameserver"]) {
			ns = strings.Trim(ns, `'"`)
			if ns != "" {
				bootstrap = append(bootstrap, ns)
			}
		}
	}
	if len(bootstrap) == 0 {
		bootstrap = []string{"system"}
	}
	out["bootstrap"] = bootstrap

	// Upstreams: categorise nameservers by protocol
	if dnsCfg != nil {
		udpServers := []string{}
		dohServers := []string{}
		dotServers := []string{}
		doqServers := []string{}
		doh3Servers := []string{}
		if servers := clash.ToStringSlice(dnsCfg["proxy-server-nameserver"]); len(servers) > 0 {
			addWarning(warnings, "dns.proxy-server-nameserver resolves proxy endpoints in Clash; Egern proxy_nameservers controls proxy DNS queries and requires manual configuration")
		}

		allNameservers := append(
			clash.ToStringSlice(dnsCfg["nameserver"]),
			clash.ToStringSlice(dnsCfg["fallback"])...,
		)
		seenNS := map[string]bool{}
		for _, ns := range allNameservers {
			ns = strings.Trim(ns, `'"`)
			if ns == "" || seenNS[ns] {
				continue
			}
			seenNS[ns] = true
			switch {
			case strings.HasPrefix(ns, "h3://"):
				doh3Servers = append(doh3Servers, ns)
			case strings.HasPrefix(ns, "https://"):
				dohServers = append(dohServers, ns)
			case strings.HasPrefix(ns, "tls://"):
				dotServers = append(dotServers, ns)
			case strings.HasPrefix(ns, "quic://"):
				doqServers = append(doqServers, ns)
			default:
				udpServers = append(udpServers, ns)
			}
		}

		upstreams := map[string]interface{}{}
		if len(udpServers) > 0 {
			upstreams["default"] = udpServers
		}
		if len(dohServers) > 0 {
			upstreams["doh"] = dohServers
		}
		if len(dotServers) > 0 {
			upstreams["dot"] = dotServers
		}
		if len(doqServers) > 0 {
			upstreams["doq"] = doqServers
		}
		if len(doh3Servers) > 0 {
			upstreams["doh3"] = doh3Servers
		}

		// Determine catch-all upstream name (prefer DoH3 > DoH > DoQ > DoT > default)
		catchAll := ""
		switch {
		case len(doh3Servers) > 0:
			catchAll = "doh3"
		case len(dohServers) > 0:
			catchAll = "doh"
		case len(doqServers) > 0:
			catchAll = "doq"
		case len(dotServers) > 0:
			catchAll = "dot"
		case len(udpServers) > 0:
			catchAll = "default"
		}

		// Forward rules from nameserver-policy
		forward := []map[string]interface{}{}

		if nsPolicy != nil {
			for _, pattern := range orderedEgernDNSPatterns(root, nsPolicy) {
				dnsServerRaw := nsPolicy[pattern]
				pattern = strings.TrimSpace(pattern)
				// Determine Egern forward target. Egern accepts either an upstream
				// group name or a DNS server address directly.
				var targetUpstream string
				// Convert Clash pattern to Egern forward rule type
				if strings.HasPrefix(pattern, "geosite:") {
					addWarning(warnings, "skipping DNS policy %q: Egern has no geosite matcher", pattern)
					continue
				}
				servers := egernDNSServers(dnsServerRaw)
				if len(servers) == 0 {
					continue
				}
				targetUpstream = servers[0]
				if len(servers) > 1 {
					targetUpstream = fmt.Sprintf("policy_%d", len(forward)+1)
					upstreams[targetUpstream] = servers
				}
				if strings.HasPrefix(pattern, "rule-set:") {
					ruleSet := strings.TrimSpace(strings.TrimPrefix(pattern, "rule-set:"))
					if raw, ok := ruleProvidersMap[ruleSet]; ok {
						if cfg, ok := raw.(map[string]interface{}); ok {
							rawURL := clash.MapGetStr(cfg, "url", "")
							if converted, ok := convertRuleProviderURL(rawURL); ok {
								ruleSet = converted
							} else {
								addWarning(warnings, "skipping DNS rule-set %q: provider format cannot be converted to Egern", ruleSet)
								continue
							}
						}
					}
					if !strings.HasPrefix(ruleSet, "https://") && !strings.HasPrefix(ruleSet, "http://") {
						addWarning(warnings, "skipping DNS rule-set %q: no compatible remote provider", ruleSet)
						continue
					}
					forward = append(forward, map[string]interface{}{
						"proxy_rule_set": map[string]interface{}{
							"match": ruleSet,
							"value": targetUpstream,
						},
					})
				} else if strings.HasPrefix(pattern, "+.") {
					// +.cn → domain_suffix cn
					suffix := pattern[2:]
					forward = append(forward, map[string]interface{}{
						"domain_suffix": map[string]interface{}{
							"match": suffix,
							"value": targetUpstream,
						},
					})
					// Also add wildcard for *.suffix
					forward = append(forward, map[string]interface{}{
						"domain_wildcard": map[string]interface{}{
							"match": "*." + suffix,
							"value": targetUpstream,
						},
					})
				} else if strings.Contains(pattern, "*") {
					forward = append(forward, map[string]interface{}{
						"domain_wildcard": map[string]interface{}{
							"match": pattern,
							"value": targetUpstream,
						},
					})
				} else {
					forward = append(forward, map[string]interface{}{
						"domain": map[string]interface{}{
							"match": pattern,
							"value": targetUpstream,
						},
					})
				}
			}
		}

		// Add catch-all forward rule
		if catchAll != "" {
			forward = append(forward, map[string]interface{}{
				"domain_wildcard": map[string]interface{}{
					"match": "*",
					"value": catchAll,
				},
			})
		}

		if len(forward) > 0 {
			out["forward"] = forward
		}
		if len(upstreams) > 0 {
			out["upstreams"] = upstreams
		}
	}

	// Hosts
	if len(hostsMap) > 0 {
		out["hosts"] = hostsMap
	}

	if len(out) <= 1 { // only bootstrap
		return nil
	}
	return out
}

func egernDNSServers(raw interface{}) []string {
	servers := clash.ToStringSlice(raw)
	if server, ok := raw.(string); ok {
		servers = []string{server}
	}
	out := make([]string, 0, len(servers))
	for _, server := range servers {
		if server = strings.Trim(strings.TrimSpace(server), `'"`); server != "" {
			out = append(out, server)
		}
	}
	return out
}

func orderedEgernDNSPatterns(root *yaml.Node, policies map[string]interface{}) []string {
	keys := make([]string, 0, len(policies))
	seen := make(map[string]bool, len(policies))
	if root != nil {
		node := root
		if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
			node = node.Content[0]
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "dns" {
				for _, key := range clash.OrderedKeysFromNode(node.Content[i+1], "nameserver-policy") {
					if _, exists := policies[key]; exists && !seen[key] {
						keys = append(keys, key)
						seen[key] = true
					}
				}
			}
		}
	}
	// YAML merge keys are expanded in the decoded map, but are not literal
	// keys in the source node. Keep explicit entries first, then append all
	// inherited entries in deterministic order instead of dropping them.
	missing := make([]string, 0, len(policies)-len(keys))
	for key := range policies {
		if !seen[key] {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	return append(keys, missing...)
}

// ---------------------------------------------------------------------------
// Proxies
// ---------------------------------------------------------------------------

func buildEgernProxies(proxies []map[string]interface{}, warnings *[]string) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(proxies))
	for _, p := range proxies {
		ptype := strings.ToLower(clash.MapGetStr(p, "type", ""))
		if ptype == "vmess" || ptype == "vless" {
			network := clash.MapGetStr(p, "network", "tcp")
			if network == "grpc" && !clash.MapGetBool(p, "tls", false) && len(clash.MapGetMap(p, "reality-opts")) == 0 {
				addWarning(warnings, "skipping proxy %q: Egern gRPC requires TLS or REALITY; plaintext gRPC cannot be preserved", p["name"])
				continue
			}
			switch network {
			case "", "tcp", "ws", "h2", "http", "grpc":
			default:
				addWarning(warnings, "skipping proxy %q: Egern does not support transport %q", p["name"], network)
				continue
			}
		}
		var entry map[string]interface{}
		switch ptype {
		case "ss":
			entry = convertSSToEgern(p)
		case "trojan":
			entry = convertTrojanToEgern(p)
		case "vmess":
			entry = convertVmessToEgern(p)
		case "vless":
			entry = convertVlessToEgern(p)
		case "hysteria2":
			entry = convertHysteria2ToEgern(p)
		case "anytls":
			entry = convertAnyTLSToEgern(p)
		case "tuic":
			entry = convertTUICToEgern(p, warnings)
		case "wireguard":
			entry = convertWireGuardToEgern(p, warnings)
		case "snell":
			entry = convertSnellToEgern(p, warnings)
		case "ssh":
			entry = convertSSHToEgern(p, warnings)
		case "socks5":
			entry = convertSocks5ToEgern(p)
		case "http":
			entry = convertHTTPToEgern(p)
		case "tailscale":
			entry = convertTailscaleToEgern(p, warnings)
		default:
			name := clash.MapGetStr(p, "name", "?")
			addWarning(warnings, "skipping proxy %q (type: %s): not supported by the Egern converter", name, ptype)
			continue
		}
		if entry != nil {
			if ptype != "tailscale" {
				applyEgernProxyOptions(p, entry)
			}
			// Handle dialer-proxy → prev_hop
			if dialer := clash.MapGetStr(p, "dialer-proxy", ""); dialer != "" {
				for _, v := range entry {
					if cfg, ok := v.(map[string]interface{}); ok {
						cfg["prev_hop"] = dialer
					}
				}
			}
			out = append(out, entry)
		}
	}
	return out
}

func convertSSToEgern(p map[string]interface{}) map[string]interface{} {
	ss := map[string]interface{}{
		"name":     clash.MapGetStr(p, "name", ""),
		"method":   clash.MapGetStr(p, "cipher", "aes-256-gcm"),
		"password": clash.MapGetStr(p, "password", ""),
		"server":   clash.MapGetStr(p, "server", ""),
		"port":     clash.MapGetInt(p, "port", 0),
	}
	if clash.MapGetBool(p, "udp", false) {
		ss["udp_relay"] = true
	}
	if clash.MapGetBool(p, "fast-open", false) {
		ss["tfo"] = true
	}

	plugin := clash.MapGetStr(p, "plugin", "")
	pluginOpts, _ := clash.MapGet[map[string]interface{}](p, "plugin-opts")
	if pluginOpts == nil {
		pluginOpts = map[string]interface{}{}
	}
	switch plugin {
	case "obfs":
		ss["obfs"] = clash.MapGetStr(pluginOpts, "mode", "http")
		if host := clash.MapGetStr(pluginOpts, "host", ""); host != "" {
			ss["obfs_host"] = host
		}
		uri := clash.MapGetStr(pluginOpts, "uri", "")
		if uri == "" {
			uri = clash.MapGetStr(pluginOpts, "path", "")
		}
		if uri != "" {
			ss["obfs_uri"] = uri
		}
	case "shadow-tls":
		stls := map[string]interface{}{}
		if pw := clash.MapGetStr(pluginOpts, "password", ""); pw != "" {
			stls["password"] = pw
		}
		if host := clash.MapGetStr(pluginOpts, "host", ""); host != "" {
			stls["sni"] = host
		}
		if len(stls) > 0 {
			ss["shadow_tls"] = stls
		}
	}
	return map[string]interface{}{"shadowsocks": ss}
}

func convertTrojanToEgern(p map[string]interface{}) map[string]interface{} {
	tr := map[string]interface{}{
		"name":     clash.MapGetStr(p, "name", ""),
		"server":   clash.MapGetStr(p, "server", ""),
		"port":     clash.MapGetInt(p, "port", 0),
		"password": clash.MapGetStr(p, "password", ""),
	}
	if sni := clash.MapGetStr(p, "sni", ""); sni != "" {
		tr["sni"] = sni
	}
	if clash.MapGetBool(p, "skip-cert-verify", false) {
		tr["skip_tls_verify"] = true
	}
	if clash.MapGetBool(p, "udp", false) {
		tr["udp_relay"] = true
	}
	if clash.MapGetBool(p, "fast-open", false) {
		tr["tfo"] = true
	}

	// WebSocket transport
	network := clash.MapGetStr(p, "network", "tcp")
	if network == "ws" {
		wsOpts, _ := clash.MapGet[map[string]interface{}](p, "ws-opts")
		ws := map[string]interface{}{}
		if wsOpts != nil {
			if path := clash.MapGetStr(wsOpts, "path", ""); path != "" {
				ws["path"] = path
			}
			if headers, ok := clash.MapGet[map[string]interface{}](wsOpts, "headers"); ok {
				if host := clash.MapGetStr(headers, "Host", ""); host != "" {
					ws["host"] = host
				}
			}
		}
		tr["websocket"] = ws
	}
	return map[string]interface{}{"trojan": tr}
}

func buildVmessVlessTransport(network string, tls bool, sni string, skipVerify bool,
	wsOpts, httpOpts, grpcOpts, realityOpts map[string]interface{},
	hasReality bool) map[string]interface{} {

	switch network {
	case "ws":
		ws := map[string]interface{}{}
		if wsOpts != nil {
			if path := clash.MapGetStr(wsOpts, "path", ""); path != "" {
				ws["path"] = path
			}
			if headers, ok := clash.MapGet[map[string]interface{}](wsOpts, "headers"); ok {
				if host := clash.MapGetStr(headers, "Host", ""); host != "" {
					if ws["headers"] == nil {
						ws["headers"] = map[string]interface{}{}
					}
					ws["headers"].(map[string]interface{})["Host"] = host
				}
			}
		}
		if sni != "" && tls {
			ws["sni"] = sni
		}
		if skipVerify && tls {
			ws["skip_tls_verify"] = true
		}
		if tls {
			return map[string]interface{}{"wss": ws}
		}
		return map[string]interface{}{"ws": ws}

	case "h2", "http":
		h2 := map[string]interface{}{}
		src := wsOpts
		if httpOpts != nil {
			src = httpOpts
		}
		if src != nil {
			paths := clash.ToStringSlice(src["path"])
			if len(paths) > 0 {
				h2["path"] = paths[0]
			}
			hosts := clash.ToStringSlice(src["host"])
			if len(hosts) > 0 {
				h2["sni"] = hosts[0]
			}
		}
		if sni != "" {
			h2["sni"] = sni
		}
		if skipVerify {
			h2["skip_tls_verify"] = true
		}
		if network == "h2" {
			return map[string]interface{}{"http2": h2}
		}
		return map[string]interface{}{"http1": h2}

	case "tcp", "":
		if hasReality && realityOpts != nil {
			tlsMap := map[string]interface{}{}
			if sni != "" {
				tlsMap["sni"] = sni
			}
			reality := map[string]interface{}{}
			if pubKey := clash.MapGetStr(realityOpts, "public-key", ""); pubKey != "" {
				reality["public_key"] = pubKey
			}
			if shortID := clash.MapGetStr(realityOpts, "short-id", ""); shortID != "" {
				reality["short_id"] = shortID
			}
			tlsMap["reality"] = reality
			return map[string]interface{}{"tls": tlsMap}
		}
		if tls {
			tlsMap := map[string]interface{}{}
			if sni != "" {
				tlsMap["sni"] = sni
			}
			if skipVerify {
				tlsMap["skip_tls_verify"] = true
			}
			return map[string]interface{}{"tls": tlsMap}
		}

	case "grpc":
		grpc := map[string]interface{}{}
		if service := clash.MapGetStr(grpcOpts, "grpc-service-name", ""); service != "" {
			grpc["service_name"] = service
		}
		if sni != "" {
			grpc["sni"] = sni
		}
		grpc["skip_tls_verify"] = skipVerify
		if hasReality {
			grpc["reality"] = egernReality(realityOpts)
		}
		return map[string]interface{}{"grpc": grpc}
	}
	return nil
}

func convertVmessToEgern(p map[string]interface{}) map[string]interface{} {
	vm := map[string]interface{}{
		"name":     clash.MapGetStr(p, "name", ""),
		"server":   clash.MapGetStr(p, "server", ""),
		"port":     clash.MapGetInt(p, "port", 0),
		"user_id":  clash.MapGetStr(p, "uuid", ""),
		"security": clash.MapGetStr(p, "cipher", "auto"),
	}
	alterId := clash.MapGetInt(p, "alterId", 0)
	if alterId > 0 {
		vm["legacy"] = true
	}
	if clash.MapGetBool(p, "udp", false) {
		vm["udp_relay"] = true
	}
	if clash.MapGetBool(p, "tfo", false) {
		vm["tfo"] = true
	}

	network := clash.MapGetStr(p, "network", "tcp")
	tls := clash.MapGetBool(p, "tls", false)
	sni := clash.MapGetStr(p, "servername", "")
	if sni == "" {
		sni = clash.MapGetStr(p, "sni", "")
	}
	skipVerify := clash.MapGetBool(p, "skip-cert-verify", false)

	wsOpts, _ := clash.MapGet[map[string]interface{}](p, "ws-opts")
	httpOpts, _ := clash.MapGet[map[string]interface{}](p, "http-opts")
	grpcOpts := clash.MapGetMap(p, "grpc-opts")
	realityOpts := clash.MapGetMap(p, "reality-opts")

	if t := buildVmessVlessTransport(network, tls || len(realityOpts) > 0, sni, skipVerify, wsOpts, httpOpts, grpcOpts, realityOpts, len(realityOpts) > 0); t != nil {
		vm["transport"] = t
	}
	return map[string]interface{}{"vmess": vm}
}

func convertVlessToEgern(p map[string]interface{}) map[string]interface{} {
	vl := map[string]interface{}{
		"name":    clash.MapGetStr(p, "name", ""),
		"server":  clash.MapGetStr(p, "server", ""),
		"port":    clash.MapGetInt(p, "port", 0),
		"user_id": clash.MapGetStr(p, "uuid", ""),
	}
	if flow := clash.MapGetStr(p, "flow", ""); flow != "" {
		vl["flow"] = flow
	}
	if clash.MapGetBool(p, "udp", false) {
		vl["udp_relay"] = true
	}
	if clash.MapGetBool(p, "tfo", false) {
		vl["tfo"] = true
	}

	network := clash.MapGetStr(p, "network", "tcp")
	tls := clash.MapGetBool(p, "tls", false)
	sni := clash.MapGetStr(p, "servername", "")
	if sni == "" {
		sni = clash.MapGetStr(p, "sni", "")
	}
	skipVerify := clash.MapGetBool(p, "skip-cert-verify", false)

	realityOpts, hasReality := clash.MapGet[map[string]interface{}](p, "reality-opts")
	wsOpts, _ := clash.MapGet[map[string]interface{}](p, "ws-opts")
	httpOpts := clash.MapGetMap(p, "http-opts")
	grpcOpts := clash.MapGetMap(p, "grpc-opts")

	if t := buildVmessVlessTransport(network, tls || hasReality, sni, skipVerify, wsOpts, httpOpts, grpcOpts, realityOpts, hasReality); t != nil {
		vl["transport"] = t
	}
	return map[string]interface{}{"vless": vl}
}

func convertHysteria2ToEgern(p map[string]interface{}) map[string]interface{} {
	hy := map[string]interface{}{
		"name":   clash.MapGetStr(p, "name", ""),
		"server": clash.MapGetStr(p, "server", ""),
		"port":   clash.MapGetInt(p, "port", 0),
		"auth":   clash.MapGetStr(p, "password", ""),
	}
	if sni := clash.MapGetStr(p, "sni", ""); sni != "" {
		hy["sni"] = sni
	}
	if clash.MapGetBool(p, "skip-cert-verify", false) {
		hy["skip_tls_verify"] = true
	}
	// Hysteria2 obfs
	if obfsType := clash.MapGetStr(p, "obfs", ""); obfsType != "" {
		hy["obfs"] = obfsType
		if obfsPw := clash.MapGetStr(p, "obfs-password", ""); obfsPw != "" {
			hy["obfs_password"] = obfsPw
		}
	}
	return map[string]interface{}{"hysteria2": hy}
}

func convertSocks5ToEgern(p map[string]interface{}) map[string]interface{} {
	s5 := map[string]interface{}{
		"name":   clash.MapGetStr(p, "name", ""),
		"server": clash.MapGetStr(p, "server", ""),
		"port":   clash.MapGetInt(p, "port", 0),
	}
	if u := clash.MapGetStr(p, "username", ""); u != "" {
		s5["username"] = u
	}
	if pw := clash.MapGetStr(p, "password", ""); pw != "" {
		s5["password"] = pw
	}
	if clash.MapGetBool(p, "udp", false) {
		s5["udp_relay"] = true
	}
	if clash.MapGetBool(p, "tfo", false) {
		s5["tfo"] = true
	}
	if clash.MapGetBool(p, "tls", false) {
		applyEgernTLS(p, s5)
		return map[string]interface{}{"socks5_tls": s5}
	}
	return map[string]interface{}{"socks5": s5}
}

func convertHTTPToEgern(p map[string]interface{}) map[string]interface{} {
	h := map[string]interface{}{
		"name":   clash.MapGetStr(p, "name", ""),
		"server": clash.MapGetStr(p, "server", ""),
		"port":   clash.MapGetInt(p, "port", 0),
	}
	if u := clash.MapGetStr(p, "username", ""); u != "" {
		h["username"] = u
	}
	if pw := clash.MapGetStr(p, "password", ""); pw != "" {
		h["password"] = pw
	}
	// Distinguish HTTP vs HTTPS
	protoKey := "http"
	if clash.MapGetBool(p, "tls", false) {
		protoKey = "https"
		if sni := clash.MapGetStr(p, "sni", ""); sni != "" {
			h["sni"] = sni
		}
		if clash.MapGetBool(p, "skip-cert-verify", false) {
			h["skip_tls_verify"] = true
		}
	}
	return map[string]interface{}{protoKey: h}
}

// ---------------------------------------------------------------------------
// Policy groups
// ---------------------------------------------------------------------------

// buildEgernPolicyGroups converts Clash proxy-groups (with optional proxy-providers)
// to Egern policy_groups. Groups that reference providers via `use:` are converted
// to `external` type; groups with only `proxies:` keep their original type.
// egernProxyNames returns the node names that survived Egern proxy conversion.
func egernProxyNames(proxies []map[string]interface{}) map[string]bool {
	names := make(map[string]bool, len(proxies))
	for _, entry := range proxies {
		for _, raw := range entry {
			cfg, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			if name, ok := cfg["name"].(string); ok && name != "" {
				names[name] = true
			}
		}
	}
	return names
}

func buildEgernPolicyGroups(
	groups []map[string]interface{},
	providersMap map[string]interface{},
	providerOrder []string,
	available map[string]bool,
	warnings *[]string,
) []map[string]interface{} {
	out := make([]map[string]interface{}, 0)

	known := converter.BuiltinPolicies()
	for name := range available {
		known[name] = true
	}
	for name := range converter.ProxyGroupNames(groups) {
		known[name] = true
	}

	// Track which provider names have been consumed by groups
	consumedProviders := map[string]bool{}

	// providerURL returns the URL for a named provider.
	providerURL := func(name string) string {
		if raw, ok := providersMap[name]; ok {
			if cfg, ok := raw.(map[string]interface{}); ok {
				return clash.MapGetStr(cfg, "url", "")
			}
		}
		return ""
	}
	providerInterval := func(name string) int {
		if raw, ok := providersMap[name]; ok {
			if cfg, ok := raw.(map[string]interface{}); ok {
				return clash.MapGetInt(cfg, "interval", 0)
			}
		}
		return 0
	}

	for _, g := range groups {
		name := clash.MapGetStr(g, "name", "")
		gtype := clash.MapGetStr(g, "type", "select")
		proxiesList := clash.ToStringSlice(g["proxies"])
		usesList := clash.ToStringSlice(g["use"])
		filter := clash.MapGetStr(g, "filter", "")
		interval := clash.MapGetInt(g, "interval", 0)
		tolerance := clash.MapGetInt(g, "tolerance", 0)
		timeout := egernTimeoutSeconds(clash.MapGetInt(g, "timeout", 0))

		kept := make([]string, 0, len(proxiesList))
		for _, proxyName := range proxiesList {
			if known[proxyName] {
				kept = append(kept, proxyName)
				continue
			}
			*warnings = append(*warnings, fmt.Sprintf("policy group %q references %q, which the Egern output cannot define; skipping", name, proxyName))
		}
		proxiesList = kept

		egernType := clashGroupTypeToEgern(gtype)

		if len(usesList) > 0 && len(proxiesList) == 0 {
			// Pure provider-based group → Egern external
			urls := make([]string, 0, len(usesList))
			for _, u := range usesList {
				if url := providerURL(u); url != "" {
					urls = append(urls, url)
					consumedProviders[u] = true
				}
			}
			ext := map[string]interface{}{
				"name": name,
				"type": egernType,
				"urls": urls,
			}
			if filter != "" {
				ext["filter"] = filter
			}
			if interval > 0 {
				ext["interval"] = interval
			}
			if tolerance > 0 {
				ext["tolerance"] = tolerance
			}
			if timeout > 0 {
				ext["timeout"] = timeout
			}
			for _, u := range usesList {
				if updateInterval := providerInterval(u); updateInterval > 0 {
					ext["update_interval"] = updateInterval
					break
				}
			}
			if len(urls) == 0 {
				addWarning(warnings, "policy group %q has no usable provider URLs; falling back to DIRECT", name)
				out = append(out, buildEgernGroupEntry(egernType, name, []string{"DIRECT"}, interval, tolerance, timeout, ""))
			} else {
				out = append(out, map[string]interface{}{"external": ext})
			}

		} else if len(usesList) > 0 && len(proxiesList) > 0 {
			// Modern Egern supports subscriptions and static members in one group.
			// This keeps every node in the same selection/health-check pool.
			grp := buildEgernGroupEntry(egernType, name, proxiesList, interval, tolerance, timeout, filter)
			cfg := grp[egernType].(map[string]interface{})
			urls := []string{}
			for _, u := range usesList {
				if url := providerURL(u); url != "" {
					urls = append(urls, url)
					if _, exists := cfg["update_interval"]; !exists {
						if updateInterval := providerInterval(u); updateInterval > 0 {
							cfg["update_interval"] = updateInterval
						}
					}
					consumedProviders[u] = true
				}
			}
			if len(urls) > 0 {
				cfg["urls"] = urls
			}
			out = append(out, grp)

		} else {
			// Pure proxies group
			if len(proxiesList) == 0 {
				fallback := converter.EmptyGroupPolicy(len(clash.ToStringSlice(g["proxies"])) > 0)
				*warnings = append(*warnings, fmt.Sprintf("policy group %q has no usable members; falling back to %s", name, fallback))
				proxiesList = []string{fallback}
			}
			grp := buildEgernGroupEntry(egernType, name, proxiesList, interval, tolerance, timeout, filter)
			out = append(out, grp)
		}
		// These fields apply to both native groups and legacy external groups.
		for _, raw := range out[len(out)-1] {
			cfg := raw.(map[string]interface{})
			for source, target := range map[string]string{"url": "latency_test_url", "icon": "icon", "hidden": "hidden"} {
				if value, ok := g[source]; ok {
					cfg[target] = value
				}
			}
			if egernType == "load_balance" {
				switch clash.MapGetStr(g, "strategy", "consistent-hashing") {
				case "round-robin":
					cfg["algorithm"] = "round_robin"
				case "consistent-hashing":
					cfg["algorithm"] = "hash"
				default:
					addWarning(warnings, "policy group %q: Egern does not support load-balance strategy %q; using hash", name, g["strategy"])
				}
			}
		}
	}

	// Add standalone external groups for unused providers
	for _, pname := range providerOrder {
		if consumedProviders[pname] {
			continue
		}
		raw, ok := providersMap[pname]
		if !ok {
			continue
		}
		cfg, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		url := clash.MapGetStr(cfg, "url", "")
		if url == "" {
			continue
		}
		ext := map[string]interface{}{
			"name": pname,
			"type": "select",
			"urls": []string{url},
		}
		if updateInterval := clash.MapGetInt(cfg, "interval", 0); updateInterval > 0 {
			ext["update_interval"] = updateInterval
		}
		if ef := clash.MapGetStr(cfg, "filter", ""); ef != "" {
			ext["filter"] = ef
		}
		out = append(out, map[string]interface{}{"external": ext})
	}

	return out
}

// Clash health-check timeouts are milliseconds; Egern accepts whole seconds,
// up to 60. Round up so sub-second values do not disable the timeout.
func egernTimeoutSeconds(milliseconds int) int {
	if milliseconds <= 0 {
		return 0
	}
	if milliseconds >= 60000 {
		return 60
	}
	return (milliseconds + 999) / 1000
}

func clashGroupTypeToEgern(gtype string) string {
	switch gtype {
	case "url-test":
		return "auto_test"
	case "load-balance":
		return "load_balance"
	case "fallback":
		return "fallback"
	default:
		return "select"
	}
}

func buildEgernGroupEntry(
	egernType, name string,
	policies []string,
	interval, tolerance, timeout int,
	filter string,
) map[string]interface{} {
	grp := map[string]interface{}{
		"name":     name,
		"policies": policies,
	}
	if filter != "" {
		grp["filter"] = filter
	}
	switch egernType {
	case "auto_test":
		if interval > 0 {
			grp["interval"] = interval
		}
		if tolerance > 0 {
			grp["tolerance"] = tolerance
		}
		if timeout > 0 {
			grp["timeout"] = timeout
		}
	case "fallback":
		if interval > 0 {
			grp["interval"] = interval
		}
		if timeout > 0 {
			grp["timeout"] = timeout
		}
	}
	return map[string]interface{}{egernType: grp}
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

func buildEgernRules(
	rules []interface{},
	ruleProviders map[string]interface{},
	ruleProviderOrder []string,
	inlinedProviders map[string]bool,
	warnings *[]string,
) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(rules))

	providerURLs := map[string]string{}
	for rpName, rpCfgRaw := range ruleProviders {
		if inlinedProviders[rpName] {
			continue
		}
		if rpCfg, ok := rpCfgRaw.(map[string]interface{}); ok {
			rawURL := clash.MapGetStr(rpCfg, "url", "")
			if clash.MapGetBool(rpCfg, "egern-native", false) && rawURL != "" {
				providerURLs[rpName] = rawURL
				continue
			}
			egernURL, ok := convertRuleProviderURL(rawURL)
			if !ok {
				addWarning(warnings, "skipping rule-provider %q: Egern conversion only supports blackmatrix7 Surge rule sets (got %s)", rpName, rawURL)
				continue
			}
			providerURLs[rpName] = egernURL
		}
	}

	for _, ruleRaw := range rules {
		if ruleRaw == nil {
			continue
		}
		ruleStr := strings.TrimSpace(fmt.Sprintf("%v", ruleRaw))
		if ruleStr == "" || strings.HasPrefix(ruleStr, "#") {
			continue
		}

		ruleType := strings.ToUpper(strings.TrimSpace(strings.SplitN(ruleStr, ",", 2)[0]))
		if ruleType == "AND" || ruleType == "OR" || ruleType == "NOT" {
			if entry := convertEgernLogicalRule(ruleStr, true, providerURLs); entry != nil {
				out = append(out, entry)
			} else {
				addWarning(warnings, "dropping logical rule %q: malformed or contains unsupported conditions", ruleStr)
			}
			continue
		}

		parts := make([]string, 0)
		for _, pt := range strings.Split(ruleStr, ",") {
			parts = append(parts, strings.TrimSpace(pt))
		}
		if len(parts) < 2 {
			continue
		}
		match := parts[1]
		policy := ""
		if len(parts) > 2 {
			policy = parts[2]
		}
		// MATCH/FINAL format is "MATCH,<policy>" (2 parts) — parts[1] is the policy, not a match value.
		if (ruleType == "MATCH" || ruleType == "FINAL") && policy == "" {
			policy = match
			match = ""
		}
		// Detect optional no-resolve flag (e.g. GEOIP,CN,DIRECT,no-resolve).
		noResolve := len(parts) > 3 && strings.EqualFold(parts[len(parts)-1], "no-resolve")

		entry := convertRuleToEgern(ruleType, match, policy, noResolve, providerURLs)
		if entry != nil {
			out = append(out, entry)
		} else if ruleType != "RULE-SET" {
			addWarning(warnings, "skipping unsupported Egern rule %q", ruleStr)
		}
	}

	return out
}

func convertRuleToEgern(ruleType, match, policy string, noResolve bool, providerURLs map[string]string) map[string]interface{} {
	inner := func(egernType string, extra ...map[string]interface{}) map[string]interface{} {
		m := map[string]interface{}{
			"match":  match,
			"policy": policy,
		}
		if noResolve && (egernType == "ip_cidr" || egernType == "ip_cidr6" || egernType == "asn") {
			m["no_resolve"] = true
		}
		for _, e := range extra {
			for k, v := range e {
				m[k] = v
			}
		}
		return map[string]interface{}{egernType: m}
	}

	switch ruleType {
	case "DOMAIN":
		return inner("domain")
	case "DOMAIN-SUFFIX":
		return inner("domain_suffix")
	case "DOMAIN-KEYWORD":
		return inner("domain_keyword")
	case "DOMAIN-REGEX":
		return inner("domain_regex")
	case "DOMAIN-WILDCARD":
		return inner("domain_wildcard")
	case "GEOIP":
		m := map[string]interface{}{
			"match":  match,
			"policy": policy,
		}
		if noResolve {
			m["no_resolve"] = true
		}
		return map[string]interface{}{"geoip": m}
	case "IP-CIDR", "IP-CIDR6":
		egType := "ip_cidr"
		if ruleType == "IP-CIDR6" {
			egType = "ip_cidr6"
		}
		return inner(egType)
	case "IP-ASN", "ASN":
		return inner("asn")
	case "URL-REGEX":
		return inner("url_regex")
	case "USER-AGENT":
		return inner("user_agent")
	case "DST-PORT", "DEST-PORT":
		return inner("dest_port")
	case "SRC-PORT":
		return nil // Egern has no source-port matcher; never substitute a destination port.
	case "NETWORK":
		match = strings.ToLower(match)
		return inner("protocol")
	case "PROCESS-NAME":
		// Not supported in Egern; skip
		return nil
	case "RULE-SET":
		rpName := match
		url := providerURLs[rpName]
		if url == "" {
			return nil
		}
		return map[string]interface{}{
			"rule_set": map[string]interface{}{
				"match":  url,
				"policy": policy,
			},
		}
	case "MATCH", "FINAL":
		return map[string]interface{}{
			"default": map[string]interface{}{
				"policy": policy,
			},
		}
	default:
		// Unknown rule type — skip
		return nil
	}
}

func convertRuleProviderURL(url string) (string, bool) {
	if !strings.Contains(url, "blackmatrix7/ios_rule_script") {
		return "", false
	}
	if strings.Contains(url, "rule/Clash/") {
		url = strings.ReplaceAll(url, "rule/Clash/", "rule/Surge/")
		url = replaceRuleProviderExt(url, ".list")
		return url, true
	}
	if strings.Contains(url, "rule/Surge/") {
		return url, true
	}
	return "", false
}

func replaceRuleProviderExt(raw, ext string) string {
	splitAt := len(raw)
	for _, sep := range []string{"?", "#"} {
		if idx := strings.Index(raw, sep); idx >= 0 && idx < splitAt {
			splitAt = idx
		}
	}
	head, tail := raw[:splitAt], raw[splitAt:]
	for _, oldExt := range []string{".yaml", ".yml"} {
		if strings.HasSuffix(head, oldExt) {
			return strings.TrimSuffix(head, oldExt) + ext + tail
		}
	}
	return raw
}

func addWarning(warnings *[]string, format string, args ...interface{}) {
	if warnings == nil {
		return
	}
	*warnings = append(*warnings, fmt.Sprintf(format, args...))
}
