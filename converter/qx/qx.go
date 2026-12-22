// Package qx converts a Clash (mihomo) YAML config to a Quantumult X .conf file.
package qx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

// Converter converts Clash YAML to Quantumult X .conf format.
type Converter struct {
	Fetcher clash.ProviderFetcher
}

// New returns a new QX Converter.
func New() *Converter { return &Converter{} }

// NewWithFetcher returns a QX Converter that checks remote rule-providers
// and falls back to inlining unavailable providers.
func NewWithFetcher(fetcher clash.ProviderFetcher) *Converter {
	return &Converter{Fetcher: fetcher}
}

// Name returns the short identifier for this converter.
func (c *Converter) Name() string { return "qx" }

// DefaultExtension returns the file extension for QX configs.
func (c *Converter) DefaultExtension() string { return ".conf" }

// Convert transforms a Clash config map into a Quantumult X .conf byte slice.
func (c *Converter) Convert(config map[string]interface{}, root *yaml.Node) ([]byte, []string, error) {
	return c.ConvertWithOptions(config, root, converter.Options{})
}

// ConvertWithOptions transforms a Clash config map using target-specific options.
func (c *Converter) ConvertWithOptions(config map[string]interface{}, root *yaml.Node, options converter.Options) ([]byte, []string, error) {
	result, warnings := convert(config, root, options, c.Fetcher)
	return []byte(result), warnings, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type proxyConverter func(map[string]interface{}) string

var resolveHostIPs = func(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP != nil {
			ips = append(ips, addr.IP)
		}
	}
	return ips, nil
}

// lowerPolicy maps Clash built-in policy names to QX lowercase equivalents.
func lowerPolicy(p string) string {
	switch strings.ToUpper(p) {
	case "DIRECT":
		return "direct"
	case "REJECT", "REJECT-DROP", "REJECT-TINYGIF":
		return "reject"
	case "PROXY":
		return "proxy"
	}
	return p
}

var reYamlSuffix = regexp.MustCompile(`\.yaml$`)

// convertRuleProviderURL converts blackmatrix7 rule URLs to the QuantumultX path.
// Handles both rule/Clash/ and rule/Loon/ input paths.
func convertRuleProviderURL(url string) string {
	if strings.Contains(url, "blackmatrix7") {
		url = strings.ReplaceAll(url, "rule/Clash/", "rule/QuantumultX/")
		url = strings.ReplaceAll(url, "rule/Loon/", "rule/QuantumultX/")
		url = reYamlSuffix.ReplaceAllString(url, ".list")
	} else if strings.Contains(url, "ACL4SSR") {
		url = reYamlSuffix.ReplaceAllString(url, ".list")
	}
	return url
}

var unsupportedRuleTypes = map[string]bool{
	"GEOSITE": true, "DOMAIN-REGEX": true,
	"IP-SUFFIX": true, "SRC-IP-SUFFIX": true, "SRC-GEOIP": true,
	"SRC-IP-ASN": true, "SRC-IP-CIDR": true, "IN-PORT": true,
	"IN-TYPE": true, "IN-USER": true, "IN-NAME": true,
	"PROCESS-PATH": true, "PROCESS-PATH-REGEX": true, "PROCESS-PATH-WILDCARD": true,
	"PROCESS-NAME": true, "PROCESS-NAME-REGEX": true, "PROCESS-NAME-WILDCARD": true,
	"UID": true, "DSCP": true, "NETWORK": true, "SUB-RULE": true,
	"AND": true, "OR": true, "NOT": true,
}

// buildChainInfo extracts proxy-chain metadata from proxies and groups.
//
//	chainProxies:     proxyName → dialerGroupName
//	proxyChainGroups: groupName → true when a direct member proxy has dialer-proxy
func buildChainInfo(proxies []map[string]interface{}, groups []map[string]interface{}) (
	chainProxies map[string]string,
	proxyChainGroups map[string]bool,
) {
	chainProxies = map[string]string{}
	proxyChainGroups = map[string]bool{}

	for _, p := range proxies {
		if dialer := clash.MapGetStr(p, "dialer-proxy", ""); dialer != "" {
			chainProxies[clash.MapGetStr(p, "name", "")] = dialer
		}
	}

	for _, g := range groups {
		name := clash.MapGetStr(g, "name", "")
		for _, px := range clash.ToStringSlice(g["proxies"]) {
			if _, ok := chainProxies[px]; ok {
				proxyChainGroups[name] = true
				break
			}
		}
	}

	return
}

// buildChainAffectingPolicies marks groups that can route traffic through a
// dialer-proxy chain, including parents that transitively include a chain group.
func buildChainAffectingPolicies(groups []map[string]interface{}, proxyChainGroups map[string]bool) map[string]bool {
	affecting := map[string]bool{}
	for name := range proxyChainGroups {
		affecting[name] = true
	}
	changed := true
	for changed {
		changed = false
		for _, g := range groups {
			name := clash.MapGetStr(g, "name", "")
			if affecting[name] {
				continue
			}
			for _, px := range clash.ToStringSlice(g["proxies"]) {
				if affecting[px] {
					affecting[name] = true
					changed = true
					break
				}
			}
		}
	}
	return affecting
}

func chainServerIPRoutes(proxies []map[string]interface{}) ([]string, []string) {
	var routes []string
	var warnings []string
	seenRoute := map[string]bool{}

	for _, p := range proxies {
		dialer := clash.MapGetStr(p, "dialer-proxy", "")
		if dialer == "" {
			continue
		}
		server := strings.TrimSpace(clash.MapGetStr(p, "server", ""))
		if server == "" {
			continue
		}

		ips, err := serverIPs(server)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("cannot resolve dialer-proxy server %q: %s", server, err))
			continue
		}
		if len(ips) == 0 {
			warnings = append(warnings, fmt.Sprintf("cannot resolve dialer-proxy server %q: no IP addresses", server))
			continue
		}

		for _, ip := range ips {
			ruleType, cidr := ipCIDRRule(ip)
			if cidr == "" {
				continue
			}
			key := cidr + "\x00" + dialer
			if seenRoute[key] {
				continue
			}
			seenRoute[key] = true
			routes = append(routes, fmt.Sprintf("%s, %s, %s", ruleType, cidr, lowerPolicy(dialer)))
		}
	}

	return routes, warnings
}

func serverIPs(server string) ([]net.IP, error) {
	if ip := net.ParseIP(strings.Trim(server, "[]")); ip != nil {
		return []net.IP{ip}, nil
	}
	return resolveHostIPs(server)
}

func ipCIDRRule(ip net.IP) (string, string) {
	if v4 := ip.To4(); v4 != nil {
		return "ip-cidr", v4.String() + "/32"
	}
	if v6 := ip.To16(); v6 != nil {
		return "ip6-cidr", v6.String() + "/128"
	}
	return "", ""
}

// ---------------------------------------------------------------------------
// [general]
// ---------------------------------------------------------------------------

func convertGeneral(config map[string]interface{}) string {
	lines := []string{
		"[general]",
		"resource_parser_url = https://cdn.jsdelivr.net/gh/KOP-XIAO/QuantumultX@master/Scripts/resource-parser.js",
		"server_check_url = http://www.gstatic.com/generate_204",
		"network_check_url = http://wifi.vivo.com.cn/generate_204",
		"server_check_timeout = 5000",
	}
	// QX cannot express Clash logic rules, but a UDP/443 REJECT rule has a
	// direct equivalent in udp_drop_list. Only emit it when the source asks
	// for that behaviour instead of always dropping QUIC.
	if hasQUICBlockRule(config) {
		lines = append(lines, "udp_drop_list = QUIC")
	}
	return strings.Join(lines, "\n")
}

// hasQUICBlockRule reports whether the Clash rules contain an AND rule that
// matches UDP/443 and rejects it, e.g.
// AND,((NETWORK,UDP),(DST-PORT,443)),REJECT.
func hasQUICBlockRule(config map[string]interface{}) bool {
	rules, _ := config["rules"].([]interface{})
	for _, raw := range rules {
		rule := strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", raw)))
		compact := strings.NewReplacer(" ", "", "\t", "").Replace(rule)
		if !strings.HasPrefix(compact, "AND,((") {
			continue
		}
		if !strings.HasSuffix(compact, ",REJECT") && !strings.HasSuffix(compact, ",REJECT-DROP") {
			continue
		}
		if strings.Contains(compact, "(NETWORK,UDP)") && strings.Contains(compact, "(DST-PORT,443)") {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// [dns]
// ---------------------------------------------------------------------------

func convertDNS(config map[string]interface{}) string {
	lines := []string{"[dns]"}

	dnsCfg, _ := config["dns"].(map[string]interface{})

	ipv6 := clash.MapGetBool(config, "ipv6", false)
	if dnsCfg != nil && !ipv6 {
		ipv6 = clash.MapGetBool(dnsCfg, "ipv6", false)
	}
	if !ipv6 {
		lines = append(lines, "no-ipv6")
	}

	getList := func(key string) []string {
		if dnsCfg == nil {
			return nil
		}
		return clash.ToStringSlice(dnsCfg[key])
	}

	seen := map[string]bool{}
	for _, ns := range append(getList("default-nameserver"), getList("nameserver")...) {
		ns = strings.Trim(ns, `'"`)
		if !strings.Contains(ns, "://") && !seen[ns] {
			lines = append(lines, "server = "+ns)
			seen[ns] = true
		}
	}

	seenDoh := map[string]bool{}
	dohServers := []string{}
	for _, ns := range append(getList("nameserver"), getList("fallback")...) {
		ns = strings.Trim(ns, `'"`)
		if strings.HasPrefix(ns, "https://") && !seenDoh[ns] {
			dohServers = append(dohServers, ns)
			seenDoh[ns] = true
		}
	}
	if len(dohServers) > 0 {
		lines = append(lines, "doh-server = "+strings.Join(dohServers, ","))
	}

	seenDoq := map[string]bool{}
	doqServers := []string{}
	for _, ns := range append(getList("nameserver"), getList("fallback")...) {
		ns = strings.Trim(ns, `'"`)
		if strings.HasPrefix(ns, "quic://") && !seenDoq[ns] {
			doqServers = append(doqServers, ns)
			seenDoq[ns] = true
		}
	}
	if len(doqServers) > 0 {
		lines = append(lines, "doq-server = "+strings.Join(doqServers, ","))
	}

	// nameserver-policy → per-domain server/doh-server/doq-server entries
	// +.example.com → two entries: /example.com/ and /*.example.com/
	if dnsCfg != nil {
		nsPolicy, _ := dnsCfg["nameserver-policy"].(map[string]interface{})
		if len(nsPolicy) > 0 {
			lines = append(lines, "; --- nameserver-policy ---")
			for pat, dnsRaw := range nsPolicy {
				pat = strings.TrimSpace(pat)
				if strings.HasPrefix(pat, "geosite:") || strings.HasPrefix(pat, "rule-set:") {
					lines = append(lines, fmt.Sprintf("; [WARNING] nameserver-policy pattern not supported in QX: %s", pat))
					continue
				}
				var dnsVal string
				switch v := dnsRaw.(type) {
				case []interface{}:
					if len(v) > 0 {
						dnsVal = strings.TrimSpace(fmt.Sprintf("%v", v[0]))
					}
				default:
					dnsVal = strings.TrimSpace(fmt.Sprintf("%v", v))
				}
				dnsVal = strings.Trim(dnsVal, `'"`)

				directive := "server"
				if strings.HasPrefix(dnsVal, "https://") {
					directive = "doh-server"
				} else if strings.HasPrefix(dnsVal, "quic://") {
					directive = "doq-server"
				}

				if strings.HasPrefix(pat, "+.") {
					root := pat[2:]
					lines = append(lines, fmt.Sprintf("%s = /%s/%s", directive, root, dnsVal))
					lines = append(lines, fmt.Sprintf("%s = /*.%s/%s", directive, root, dnsVal))
				} else {
					lines = append(lines, fmt.Sprintf("%s = /%s/%s", directive, pat, dnsVal))
				}
			}
		}
	}

	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------------------
// [server_local] per-protocol converters
// ---------------------------------------------------------------------------

func convertTrojan(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	password := clash.MapGetStr(p, "password", "")
	sni := clash.MapGetStr(p, "sni", "")
	skipVerify := clash.MapGetBool(p, "skip-cert-verify", false)
	udp := clash.MapGetBool(p, "udp", true)
	fastOpen := clash.MapGetBool(p, "fast-open", false)
	transport := clash.MapGetStr(p, "network", "tcp")

	parts := []string{fmt.Sprintf("trojan=%s:%d, password=%s", server, port, password)}

	if transport == "ws" {
		wsOpts, _ := clash.MapGet[map[string]interface{}](p, "ws-opts")
		wsPath, wsHost := "", ""
		if wsOpts != nil {
			wsPath = clash.MapGetStr(wsOpts, "path", "")
			if headers, ok := clash.MapGet[map[string]interface{}](wsOpts, "headers"); ok {
				wsHost = clash.MapGetStr(headers, "Host", "")
			}
		}
		parts = append(parts, "obfs=wss")
		if wsHost != "" {
			parts = append(parts, "obfs-host="+wsHost)
		} else if sni != "" {
			parts = append(parts, "obfs-host="+sni)
		}
		if wsPath != "" {
			parts = append(parts, "obfs-uri="+wsPath)
		}
	} else {
		parts = append(parts, "over-tls=true")
		if sni != "" {
			parts = append(parts, "tls-host="+sni)
		}
		parts = append(parts, "tls-verification="+clash.BoolStr(!skipVerify))
	}

	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

func convertSS(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	cipher := clash.MapGetStr(p, "cipher", "aes-256-gcm")
	password := clash.MapGetStr(p, "password", "")
	udp := clash.MapGetBool(p, "udp", true)
	fastOpen := clash.MapGetBool(p, "fast-open", false)

	parts := []string{fmt.Sprintf("shadowsocks=%s:%d, method=%s, password=%s", server, port, cipher, password)}

	plugin := clash.MapGetStr(p, "plugin", "")
	pluginOpts, _ := clash.MapGet[map[string]interface{}](p, "plugin-opts")
	if pluginOpts == nil {
		pluginOpts = map[string]interface{}{}
	}

	switch plugin {
	case "obfs":
		mode := clash.MapGetStr(pluginOpts, "mode", "http")
		parts = append(parts, "obfs="+mode)
		if host := clash.MapGetStr(pluginOpts, "host", ""); host != "" {
			parts = append(parts, "obfs-host="+host)
		}
		uri := clash.MapGetStr(pluginOpts, "uri", "")
		if uri == "" {
			uri = clash.MapGetStr(pluginOpts, "path", "")
		}
		if uri != "" {
			parts = append(parts, "obfs-uri="+uri)
		}
	case "shadow-tls":
		parts = append(parts, "; [WARNING] shadow-tls not supported in QX")
	default:
		if plugin != "" {
			parts = append(parts, "; [WARNING] unsupported SS plugin: "+plugin)
		}
	}

	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

func convertSSR(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	cipher := clash.MapGetStr(p, "cipher", "aes-256-cfb")
	password := clash.MapGetStr(p, "password", "")
	protocol := clash.MapGetStr(p, "protocol", "origin")
	protocolParam := clash.MapGetStr(p, "protocol-param", "")
	obfs := clash.MapGetStr(p, "obfs", "plain")
	obfsParam := clash.MapGetStr(p, "obfs-param", "")
	udp := clash.MapGetBool(p, "udp", true)
	fastOpen := clash.MapGetBool(p, "fast-open", false)

	parts := []string{fmt.Sprintf("shadowsocks=%s:%d, method=%s, password=%s", server, port, cipher, password)}
	parts = append(parts, "ssr-protocol="+protocol)
	if protocolParam != "" {
		parts = append(parts, "ssr-protocol-param="+protocolParam)
	}
	parts = append(parts, "obfs="+obfs)
	if obfsParam != "" {
		parts = append(parts, "obfs-host="+obfsParam)
	}
	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

func convertVmess(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	cipher := clash.MapGetStr(p, "cipher", "auto")
	if cipher == "auto" {
		cipher = "none"
	}
	uuid := clash.MapGetStr(p, "uuid", "")
	transport := clash.MapGetStr(p, "network", "tcp")
	tls := clash.MapGetBool(p, "tls", false)
	sni := clash.MapGetStr(p, "servername", "")
	if sni == "" {
		sni = clash.MapGetStr(p, "sni", "")
	}
	alterId := clash.MapGetInt(p, "alterId", 0)
	udp := clash.MapGetBool(p, "udp", true)
	fastOpen := clash.MapGetBool(p, "fast-open", false)

	parts := []string{fmt.Sprintf("vmess=%s:%d, method=%s, password=%s", server, port, cipher, uuid)}

	switch transport {
	case "ws":
		wsOpts, _ := clash.MapGet[map[string]interface{}](p, "ws-opts")
		wsPath, wsHost := "", ""
		if wsOpts != nil {
			wsPath = clash.MapGetStr(wsOpts, "path", "")
			if headers, ok := clash.MapGet[map[string]interface{}](wsOpts, "headers"); ok {
				wsHost = clash.MapGetStr(headers, "Host", "")
			}
		}
		if tls {
			parts = append(parts, "obfs=wss")
		} else {
			parts = append(parts, "obfs=ws")
		}
		if wsHost != "" {
			parts = append(parts, "obfs-host="+wsHost)
		} else if sni != "" {
			parts = append(parts, "obfs-host="+sni)
		}
		if wsPath != "" {
			parts = append(parts, "obfs-uri="+wsPath)
		}
	case "http":
		httpOpts, _ := clash.MapGet[map[string]interface{}](p, "http-opts")
		parts = append(parts, "obfs=http")
		if httpOpts != nil {
			hosts := clash.ToStringSlice(httpOpts["host"])
			if len(hosts) > 0 {
				parts = append(parts, "obfs-host="+hosts[0])
			}
			paths := clash.ToStringSlice(httpOpts["path"])
			if len(paths) > 0 {
				parts = append(parts, "obfs-uri="+paths[0])
			}
		}
	default: // tcp
		if tls {
			parts = append(parts, "obfs=over-tls")
			if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
		}
	}

	if alterId > 0 {
		parts = append(parts, "aead=false")
	}
	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

func convertVless(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	uuid := clash.MapGetStr(p, "uuid", "")
	transport := clash.MapGetStr(p, "network", "tcp")
	tls := clash.MapGetBool(p, "tls", false)
	sni := clash.MapGetStr(p, "servername", "")
	if sni == "" {
		sni = clash.MapGetStr(p, "sni", "")
	}
	flow := clash.MapGetStr(p, "flow", "")
	udp := clash.MapGetBool(p, "udp", true)
	fastOpen := clash.MapGetBool(p, "fast-open", false)

	parts := []string{fmt.Sprintf("vless=%s:%d, method=none, password=%s", server, port, uuid)}

	realityOpts, hasReality := clash.MapGet[map[string]interface{}](p, "reality-opts")
	if hasReality && realityOpts != nil {
		parts = append(parts, "obfs=over-tls")
		if sni != "" {
			parts = append(parts, "obfs-host="+sni)
		}
		if pubKey := clash.MapGetStr(realityOpts, "public-key", ""); pubKey != "" {
			parts = append(parts, "reality-base64-pubkey="+pubKey)
		}
		if shortID := clash.MapGetStr(realityOpts, "short-id", ""); shortID != "" {
			parts = append(parts, "reality-hex-shortid="+shortID)
		}
		if flow != "" {
			parts = append(parts, "vless-flow="+flow)
		}
	} else {
		switch transport {
		case "ws":
			wsOpts, _ := clash.MapGet[map[string]interface{}](p, "ws-opts")
			wsPath, wsHost := "", ""
			if wsOpts != nil {
				wsPath = clash.MapGetStr(wsOpts, "path", "")
				if headers, ok := clash.MapGet[map[string]interface{}](wsOpts, "headers"); ok {
					wsHost = clash.MapGetStr(headers, "Host", "")
				}
			}
			if tls {
				parts = append(parts, "obfs=wss")
			} else {
				parts = append(parts, "obfs=ws")
			}
			if wsHost != "" {
				parts = append(parts, "obfs-host="+wsHost)
			} else if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
			if wsPath != "" {
				parts = append(parts, "obfs-uri="+wsPath)
			}
		default: // tcp
			if tls {
				parts = append(parts, "obfs=over-tls")
				if sni != "" {
					parts = append(parts, "obfs-host="+sni)
				}
			}
		}
	}

	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

// convertHysteria2 emits a native server line for Quantumult X build 965+
// (build 969+ for Gecko obfuscation).
func convertHysteria2(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	warn := func(reason string) string {
		return fmt.Sprintf("; [WARNING] Hysteria2 %q: %s", name, reason)
	}
	server := clash.MapGetStr(p, "server", "")
	ports := strings.ReplaceAll(clash.MapGetStr(p, "ports", ""), " ", "")
	port, _ := strconv.Atoi(clash.MapGetStr(p, "port", ""))
	if port == 0 && ports != "" {
		firstPort := ports
		if end := strings.IndexAny(ports, ",-"); end >= 0 {
			firstPort = ports[:end]
		}
		port, _ = strconv.Atoi(firstPort)
	}
	if server == "" || port < 1 || port > 65535 {
		return warn("missing server or invalid port")
	}
	password := clash.MapGetStr(p, "password", "")
	if password == "" {
		password = clash.MapGetStr(p, "auth", "")
	}
	if !validHysteria2Credential(password) {
		return warn("missing or unsupported authentication password")
	}
	sni := clash.MapGetStr(p, "sni", "")
	if sni == "" {
		sni = clash.MapGetStr(p, "servername", "")
	}
	skipVerify := clash.MapGetBool(p, "skip-cert-verify", false)
	udp := clash.MapGetBool(p, "udp", true)

	address := net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port))
	parts := []string{"hysteria2=" + address, "password=" + password}
	if ports != "" {
		parts = append(parts, "port-hopping="+ports)
		if value := clash.MapGetStr(p, "hop-interval", ""); value != "" && value != "0" {
			interval, err := strconv.Atoi(value)
			if err != nil || interval < 5 || interval > 3600 {
				return warn("Quantumult X requires a fixed port hopping interval of 5–3600 seconds")
			}
			parts = append(parts, "port-hopping-interval="+strconv.Itoa(interval))
		}
	}
	switch mode := strings.ToLower(clash.MapGetStr(p, "obfs", "")); mode {
	case "", "none", "plain":
	case "salamander", "gecko":
		key := clash.MapGetStr(p, "obfs-password", "")
		if len(key) < 4 || !validHysteria2Credential(key) {
			return warn("missing or unsupported " + mode + " password")
		}
		if mode == "gecko" && (clash.MapGetInt(p, "obfs-min-packet-size", 0) != 0 || clash.MapGetInt(p, "obfs-max-packet-size", 0) != 0) {
			return warn("Quantumult X cannot preserve custom Gecko packet sizes")
		}
		parts = append(parts, mode+"-password="+key)
	default:
		return warn("unsupported obfuscation mode")
	}
	if mbps := parseBandwidthMbps(clash.MapGetStr(p, "down", "")); mbps > 0 {
		parts = append(parts, fmt.Sprintf("download-bandwidth=%d", mbps))
	}
	if sni != "" {
		parts = append(parts, "tls-host="+sni)
	}
	if fingerprint := clash.MapGetStr(p, "fingerprint", ""); fingerprint != "" {
		fingerprint = strings.ReplaceAll(strings.TrimSpace(fingerprint), ":", "")
		pin, err := hex.DecodeString(fingerprint)
		if err != nil || len(pin) != sha256.Size {
			return warn("invalid SHA-256 certificate fingerprint")
		}
		// Quantumult X checks the leaf certificate when a certificate pin
		// is set. Keep verification enabled so it actually checks the pin.
		parts = append(parts, "tls-cert-sha256="+hex.EncodeToString(pin))
		skipVerify = false
	}
	parts = append(parts, "tls-verification="+clash.BoolStr(!skipVerify))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

func validHysteria2Credential(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && !strings.ContainsAny(value, ",;\r\n")
}

var bandwidthRe = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*([a-zA-Z]*)$`)

// parseBandwidthMbps converts values such as "100", "100 Mbps", "1 Gbps" or
// "10 MBps" to whole Mbps. It returns 0 when the value cannot be parsed.
func parseBandwidthMbps(v string) int {
	m := bandwidthRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return 0
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	switch m[2] {
	case "", "mbps", "Mbps", "mb", "Mb", "M", "m":
	case "kbps", "Kbps", "kb", "Kb", "K", "k":
		n /= 1000
	case "gbps", "Gbps", "gb", "Gb", "G", "g":
		n *= 1000
	case "MBps", "mBps":
		n *= 8
	case "KBps", "kBps":
		n *= 8.0 / 1000
	case "GBps", "gBps":
		n *= 8000
	default:
		return 0
	}
	return int(n + 0.5)
}

func convertSocks5(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	username := clash.MapGetStr(p, "username", "")
	password := clash.MapGetStr(p, "password", "")
	tls := clash.MapGetBool(p, "tls", false)
	sni := clash.MapGetStr(p, "sni", "")
	skipVerify := clash.MapGetBool(p, "skip-cert-verify", false)
	udp := clash.MapGetBool(p, "udp", true)
	fastOpen := clash.MapGetBool(p, "fast-open", false)

	parts := []string{fmt.Sprintf("socks5=%s:%d", server, port)}
	if username != "" {
		parts = append(parts, "username="+username)
	}
	if password != "" {
		parts = append(parts, "password="+password)
	}
	if tls {
		parts = append(parts, "over-tls=true")
		if sni != "" {
			parts = append(parts, "tls-host="+sni)
		}
		parts = append(parts, "tls-verification="+clash.BoolStr(!skipVerify))
	}
	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

func convertHTTP(p map[string]interface{}) string {
	name := clash.MapGetStr(p, "name", "")
	server := clash.MapGetStr(p, "server", "")
	port := clash.MapGetInt(p, "port", 0)
	username := clash.MapGetStr(p, "username", "")
	password := clash.MapGetStr(p, "password", "")
	tls := clash.MapGetBool(p, "tls", false)
	sni := clash.MapGetStr(p, "sni", "")
	skipVerify := clash.MapGetBool(p, "skip-cert-verify", false)

	fastOpen := clash.MapGetBool(p, "fast-open", false)
	udp := clash.MapGetBool(p, "udp", false)

	parts := []string{fmt.Sprintf("http=%s:%d", server, port)}
	if username != "" {
		parts = append(parts, "username="+username)
	}
	if password != "" {
		parts = append(parts, "password="+password)
	}
	if tls {
		parts = append(parts, "over-tls=true")
		if sni != "" {
			parts = append(parts, "tls-host="+sni)
		}
		parts = append(parts, "tls-verification="+clash.BoolStr(!skipVerify))
	}
	parts = append(parts, "fast-open="+clash.BoolStr(fastOpen))
	parts = append(parts, "udp-relay="+clash.BoolStr(udp))
	parts = append(parts, "tag="+name)
	return strings.Join(parts, ", ")
}

var proxyConverters = map[string]proxyConverter{
	"trojan":    convertTrojan,
	"ss":        convertSS,
	"ssr":       convertSSR,
	"vmess":     convertVmess,
	"vless":     convertVless,
	"hysteria2": convertHysteria2,
	"socks5":    convertSocks5,
	"http":      convertHTTP,
}

// ---------------------------------------------------------------------------
// [server_local]
// ---------------------------------------------------------------------------

func convertServerLocal(proxies []map[string]interface{}) (string, []string, map[string]bool) {
	lines := []string{"[server_local]"}
	var warnings []string
	available := make(map[string]bool, len(proxies))
	for _, p := range proxies {
		ptype := strings.ToLower(clash.MapGetStr(p, "type", ""))
		conv, ok := proxyConverters[ptype]
		if !ok {
			w := fmt.Sprintf("Unsupported proxy type '%s': %s", ptype, clash.MapGetStr(p, "name", "?"))
			warnings = append(warnings, w)
			lines = append(lines, "; [WARNING] "+w)
			continue
		}
		line := conv(p)
		lines = append(lines, line)
		// A warning comment does not define a server that a policy can use.
		trimmed := strings.TrimSpace(line)
		if warning, ok := strings.CutPrefix(trimmed, "; [WARNING] "); ok {
			warnings = append(warnings, warning)
		}
		if !strings.HasPrefix(trimmed, ";") && !strings.HasPrefix(trimmed, "#") {
			if name := clash.MapGetStr(p, "name", ""); name != "" {
				available[name] = true
			}
		}
	}
	return strings.Join(lines, "\n"), warnings, available
}

// ---------------------------------------------------------------------------
// [server_remote]
// ---------------------------------------------------------------------------

func convertServerRemote(providers map[string]interface{}, providerOrder []string) string {
	lines := []string{"[server_remote]"}
	for _, alias := range providerOrder {
		raw := providers[alias]
		cfg, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		url := clash.MapGetStr(cfg, "url", "")
		interval := clash.MapGetInt(cfg, "interval", 86400)
		lines = append(lines, fmt.Sprintf("%s, tag=%s, opt-parser=true, update-interval=%d, enabled=true", url, alias, interval))
	}
	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------------------
// [policy]
// ---------------------------------------------------------------------------

func convertPolicy(groups []map[string]interface{}, available map[string]bool) (string, []string) {
	lines := []string{"[policy]"}
	var warnings []string

	known := converter.BuiltinPolicies()
	for name := range available {
		known[name] = true
	}
	for name := range converter.ProxyGroupNames(groups) {
		known[name] = true
	}

	for _, g := range groups {
		name := clash.MapGetStr(g, "name", "")
		gtype := clash.MapGetStr(g, "type", "select")
		uses := clash.ToStringSlice(g["use"])
		filter := clash.MapGetStr(g, "filter", "")
		interval := clash.MapGetInt(g, "interval", 600)
		tolerance := clash.MapGetInt(g, "tolerance", 100)

		rawProxies := clash.ToStringSlice(g["proxies"])
		members := make([]string, 0, len(rawProxies))
		for _, px := range rawProxies {
			lowered := lowerPolicy(px)
			if !known[lowered] && !known[px] {
				warnings = append(warnings, fmt.Sprintf("proxy group %q references %q, which the Quantumult X output cannot define; skipping", name, px))
				continue
			}
			members = append(members, lowered)
		}

		var resourceTag string
		switch len(uses) {
		case 0:
		case 1:
			resourceTag = uses[0]
		default:
			resourceTag = "^(" + strings.Join(uses, "|") + ")$"
		}

		if len(members) == 0 && resourceTag == "" {
			fallback := strings.ToLower(converter.EmptyGroupPolicy(len(clash.ToStringSlice(g["proxies"])) > 0))
			warnings = append(warnings, fmt.Sprintf("proxy group %q has no usable members; falling back to %s", name, fallback))
			members = []string{fallback}
		}

		buildTokens := func(extra ...string) string {
			var tokens []string
			tokens = append(tokens, members...)
			if resourceTag != "" {
				tokens = append(tokens, "resource-tag-regex="+resourceTag)
				if filter != "" {
					tokens = append(tokens, "server-tag-regex="+filter)
				}
			}
			tokens = append(tokens, extra...)
			return strings.Join(tokens, ", ")
		}

		switch gtype {
		case "select":
			lines = append(lines, fmt.Sprintf("static = %s, %s", name, buildTokens()))
		case "url-test":
			lines = append(lines, fmt.Sprintf("url-latency-benchmark = %s, %s", name,
				buildTokens(
					fmt.Sprintf("check-interval=%d", interval),
					"alive-checking=false",
					fmt.Sprintf("tolerance=%d", tolerance),
				)))
		case "fallback":
			lines = append(lines, fmt.Sprintf("available = %s, %s", name, buildTokens()))
		case "load-balance":
			lines = append(lines, fmt.Sprintf("round-robin = %s, %s", name, buildTokens()))
		case "relay":
			lines = append(lines, fmt.Sprintf("; [NOTE] relay group '%s' — configure as proxy chain in [filter_local]", name))
		default:
			lines = append(lines, fmt.Sprintf("; [WARNING] Unknown group type '%s': %s", gtype, name))
		}
	}

	return strings.Join(lines, "\n"), warnings
}

// ---------------------------------------------------------------------------
// [filter_remote] + [filter_local]
// ---------------------------------------------------------------------------

func convertFilters(
	rules []interface{},
	ruleProviders map[string]interface{},
	proxies []map[string]interface{},
	chainAffectingPolicies map[string]bool,
	finalProxyChain bool,
) (filterLocal string, filterRemote string, warnings []string) {

	providerURLs := map[string]string{}
	for rpName, rpCfgRaw := range ruleProviders {
		if rpCfg, ok := rpCfgRaw.(map[string]interface{}); ok {
			providerURLs[rpName] = clash.MapGetStr(rpCfg, "url", "")
		}
	}

	// Build chain server routing rules from resolved server IPs. QX needs the
	// proxy's outbound connection to hit the dialer policy by destination IP.
	chainRoutes, chainWarnings := chainServerIPRoutes(proxies)
	warnings = append(warnings, chainWarnings...)

	localLines := []string{"[filter_local]"}
	if len(chainRoutes) > 0 {
		localLines = append(localLines, "; --- proxy chain server routes (dialer-proxy) ---")
		localLines = append(localLines, chainRoutes...)
	}

	remoteLines := []string{"[filter_remote]"}
	seenRemote := map[string]bool{}

	// via-interface=%TUN% forces traffic through TUN so QX re-evaluates routing,
	// which lets the chain server routes at the top of [filter_local] redirect
	// the proxy's outbound connection through the transit (dialer-proxy) proxy.
	via := func(policy string) string {
		if chainAffectingPolicies[policy] {
			return ", via-interface=%TUN%"
		}
		return ""
	}

	for _, ruleRaw := range rules {
		if ruleRaw == nil {
			continue
		}
		ruleStr := strings.TrimSpace(fmt.Sprintf("%v", ruleRaw))
		if ruleStr == "" || strings.HasPrefix(ruleStr, "#") {
			continue
		}

		parts := []string{}
		for _, pt := range strings.Split(ruleStr, ",") {
			parts = append(parts, strings.TrimSpace(pt))
		}
		if len(parts) < 2 {
			continue
		}

		ruleType := strings.ToUpper(parts[0])

		switch ruleType {
		case "RULE-SET":
			rpName := parts[1]
			policy := "proxy"
			if len(parts) > 2 {
				policy = lowerPolicy(parts[2])
			}
			rawURL := providerURLs[rpName]
			if rawURL == "" {
				localLines = append(localLines, fmt.Sprintf("; [WARNING] rule-provider '%s' not found", rpName))
				continue
			}
			loonURL := convertRuleProviderURL(rawURL)
			if !seenRemote[rpName] {
				if strings.Contains(rawURL, "ACL4SSR") {
					remoteLines = append(remoteLines, "; [NOTE] ACL4SSR URL — verify QX compatibility")
				}
				remoteLines = append(remoteLines, fmt.Sprintf("%s, tag=%s, force-policy=%s, enabled=true", loonURL, rpName, policy))
				seenRemote[rpName] = true
			}

		case "MATCH", "FINAL":
			policy := lowerPolicy(parts[1])
			line := "final, " + policy
			if finalProxyChain || chainAffectingPolicies[policy] {
				line += ", via-interface=%TUN%"
			}
			localLines = append(localLines, line)

		case "DOMAIN-SUFFIX":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("host-suffix, %s, %s%s", parts[1], policy, via(policy)))

		case "DOMAIN":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("host, %s, %s%s", parts[1], policy, via(policy)))

		case "DOMAIN-KEYWORD":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("host-keyword, %s, %s%s", parts[1], policy, via(policy)))

		case "DOMAIN-WILDCARD":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("host-wildcard, %s, %s%s", parts[1], policy, via(policy)))

		case "IP-ASN":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("ip-asn, %s, %s%s", parts[1], policy, via(policy)))

		case "IP-CIDR":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("ip-cidr, %s, %s%s", parts[1], policy, via(policy)))

		case "IP-CIDR6":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("ip6-cidr, %s, %s%s", parts[1], policy, via(policy)))

		case "GEOIP":
			if len(parts) < 3 {
				continue
			}
			policy := lowerPolicy(parts[2])
			localLines = append(localLines, fmt.Sprintf("geoip, %s, %s%s", strings.ToLower(parts[1]), policy, via(policy)))

		default:
			w := fmt.Sprintf("Unsupported rule type in QX: %s", strings.Join(parts, ","))
			if unsupportedRuleTypes[ruleType] {
				localLines = append(localLines, "; [WARNING] "+w)
				warnings = append(warnings, w)
			} else {
				localLines = append(localLines, "; [WARNING] Unknown rule type: "+strings.Join(parts, ","))
			}
		}
	}

	return strings.Join(localLines, "\n"), strings.Join(remoteLines, "\n"), warnings
}

// ---------------------------------------------------------------------------
// Top-level assembler
// ---------------------------------------------------------------------------

func convert(config map[string]interface{}, root *yaml.Node, options converter.Options, fetcher clash.ProviderFetcher) (string, []string) {
	var allWarnings []string
	sections := []string{}

	sections = append(sections, convertGeneral(config))
	sections = append(sections, convertDNS(config))

	proxies := clash.ToMapSlice(config["proxies"])
	groups := clash.ToMapSlice(config["proxy-groups"])
	_, proxyChainGroups := buildChainInfo(proxies, groups)
	chainAffectingPolicies := buildChainAffectingPolicies(groups, proxyChainGroups)

	serverLocalText, serverWarnings, available := convertServerLocal(proxies)
	allWarnings = append(allWarnings, serverWarnings...)

	policyText, policyWarnings := convertPolicy(groups, available)
	allWarnings = append(allWarnings, policyWarnings...)
	sections = append(sections, policyText)

	providerOrder := clash.OrderedKeysFromNode(root, "proxy-providers")
	_, providersMap := clash.ToOrderedMap(config["proxy-providers"])
	if providersMap == nil {
		providersMap = map[string]interface{}{}
	}
	if len(providerOrder) == 0 {
		providerOrder, _ = clash.ToOrderedMap(config["proxy-providers"])
	}
	sections = append(sections, convertServerRemote(providersMap, providerOrder))

	rules, _ := config["rules"].([]interface{})
	rules = converter.RejectRemovedProxyRules(rules, proxies, groups, available, "Quantumult X", &allWarnings)
	_, ruleProvidersMap := clash.ToOrderedMap(config["rule-providers"])
	if ruleProvidersMap == nil {
		ruleProvidersMap = map[string]interface{}{}
	}
	var inlineWarnings []string
	rules, _, inlineWarnings = clash.InlineUnavailableRuleProviders(
		context.Background(),
		rules,
		ruleProvidersMap,
		fetcher,
		options.BasePath,
		func(cfg map[string]interface{}, rawURL string) (string, bool) {
			if rawURL == "" {
				return "", false
			}
			converted := convertRuleProviderURL(rawURL)
			if converted != rawURL {
				return converted, true
			}
			lower := strings.ToLower(rawURL)
			if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
				return "", false
			}
			return rawURL, true
		},
	)
	allWarnings = append(allWarnings, inlineWarnings...)

	filterLocalText, filterRemoteText, filterWarnings := convertFilters(rules, ruleProvidersMap, proxies, chainAffectingPolicies, options.QXFinalProxyChain)
	allWarnings = append(allWarnings, filterWarnings...)

	sections = append(sections, filterRemoteText)
	sections = append(sections, "[rewrite_remote]")

	sections = append(sections, serverLocalText)

	sections = append(sections, filterLocalText)
	sections = append(sections, "[rewrite_local]")
	sections = append(sections, "[task_local]")
	sections = append(sections, "[http_backend]")
	sections = append(sections, "[mitm]")

	return strings.Join(sections, "\n\n") + "\n", allWarnings
}
