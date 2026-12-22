package clash

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxRuleProviderBytes  = 5 * 1024 * 1024 // 5 MiB
	ruleProviderTimeout   = 30 * time.Second
	urlCheckTimeout       = 8 * time.Second
	urlCheckCacheTTL      = 10 * time.Minute
)

// URLAvailabilityChecker checks whether a remote rule-set URL exists (HTTP 2xx).
type URLAvailabilityChecker interface {
	CheckURL(ctx context.Context, rawURL string) bool
}

type urlCheckCacheEntry struct {
	ok        bool
	expiresAt time.Time
}

var (
	urlCheckCacheMu sync.RWMutex
	urlCheckCache   = map[string]urlCheckCacheEntry{}
)

// ResetURLCheckCache clears the in-memory URL availability cache (useful in tests).
func ResetURLCheckCache() {
	urlCheckCacheMu.Lock()
	urlCheckCache = map[string]urlCheckCacheEntry{}
	urlCheckCacheMu.Unlock()
}

// CheckURL checks whether rawURL responds with HTTP 2xx using HEAD (falling back
// to a ranged GET on 405/501). Results are cached briefly in memory.
func (f *DefaultFetcher) CheckURL(ctx context.Context, rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}

	now := time.Now()
	urlCheckCacheMu.RLock()
	if entry, ok := urlCheckCache[rawURL]; ok && now.Before(entry.expiresAt) {
		urlCheckCacheMu.RUnlock()
		return entry.ok
	}
	urlCheckCacheMu.RUnlock()

	checkCtx, cancel := context.WithTimeout(ctx, urlCheckTimeout)
	defer cancel()

	client := f.Client
	if client == nil {
		client = NewDefaultFetcher(nil, f.BasePath).Client
	}

	ok := doURLCheck(checkCtx, client, rawURL)

	urlCheckCacheMu.Lock()
	urlCheckCache[rawURL] = urlCheckCacheEntry{
		ok:        ok,
		expiresAt: time.Now().Add(urlCheckCacheTTL),
	}
	urlCheckCacheMu.Unlock()
	return ok
}

func doURLCheck(ctx context.Context, client *http.Client, rawURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "clash.meta")
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return true
		}
		if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotImplemented {
			return false
		}
	}

	// Fallback to ranged GET if HEAD is not allowed.
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "clash.meta")
	req.Header.Set("Range", "bytes=0-0")
	resp, err = client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// CheckProviderURL returns true if rawURL is available. When fetcher is nil,
// it assumes the URL is available without performing network I/O.
func CheckProviderURL(ctx context.Context, fetcher ProviderFetcher, rawURL string) bool {
	if fetcher == nil {
		return true
	}
	if checker, ok := fetcher.(URLAvailabilityChecker); ok {
		return checker.CheckURL(ctx, rawURL)
	}
	checkCtx, cancel := context.WithTimeout(ctx, urlCheckTimeout)
	defer cancel()
	_, err := fetcher.Fetch(checkCtx, map[string]interface{}{
		"type": "http",
		"url":  rawURL,
	}, "")
	return err == nil
}

// FetchInlineRuleProvider fetches a Clash YAML or Surge/Loon .list rule-provider
// and returns normalized policy-less Clash rule lines (e.g. "DOMAIN-SUFFIX,google.com",
// "IP-CIDR,1.2.3.4/32,no-resolve").
func FetchInlineRuleProvider(ctx context.Context, fetcher ProviderFetcher, cfg map[string]interface{}, basePath string) ([]string, error) {
	if fetcher == nil {
		return nil, fmt.Errorf("no provider fetcher configured")
	}
	provider := make(map[string]interface{}, len(cfg))
	for k, v := range cfg {
		provider[k] = v
	}
	if strings.TrimSpace(MapGetStr(provider, "type", "")) == "" {
		provider["type"] = "http"
	}

	fetchCtx, cancel := context.WithTimeout(ctx, ruleProviderTimeout)
	defer cancel()

	data, err := fetcher.Fetch(fetchCtx, provider, basePath)
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleProviderBytes {
		return nil, fmt.Errorf("rule provider exceeds %d MiB", maxRuleProviderBytes/(1024*1024))
	}

	rawLines := parseRuleProviderPayload(data)
	behavior := strings.ToLower(strings.TrimSpace(MapGetStr(cfg, "behavior", "classical")))
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		line = cleanRuleProviderLine(line)
		if line == "" {
			continue
		}
		if normalized, ok := normalizeProviderRuleLine(line, behavior); ok {
			out = append(out, normalized)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no rules found in provider")
	}
	return out, nil
}

// AttachPolicyToRule inserts policy into a policy-less Clash rule line.
// For example:
//   - "DOMAIN-SUFFIX,google.com" + "PROXY" -> "DOMAIN-SUFFIX,google.com,PROXY"
//   - "IP-CIDR,1.2.3.4/32,no-resolve" + "DIRECT" -> "IP-CIDR,1.2.3.4/32,DIRECT,no-resolve"
func AttachPolicyToRule(ruleWithoutPolicy, policy string) string {
	fields := splitRuleFields(strings.TrimSpace(ruleWithoutPolicy))
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	if len(fields) < 2 {
		return ""
	}
	out := make([]string, 0, len(fields)+1)
	out = append(out, fields[0], fields[1], policy)
	if len(fields) > 2 {
		out = append(out, fields[2:]...)
	}
	return strings.Join(out, ",")
}

// InlineUnavailableRuleProviders checks each RULE-SET referenced in rules.
// When fetcher is non-nil and either mapURL reports the provider URL cannot be
// mapped to a target-native remote URL, or the mapped URL does not exist
// (HTTP non-2xx), the source provider is fetched and its rules are inlined in
// place with the RULE-SET's policy attached.
//
// When fetcher is nil, rules are returned unchanged without network I/O.
func InlineUnavailableRuleProviders(
	ctx context.Context,
	rules []interface{},
	ruleProviders map[string]interface{},
	fetcher ProviderFetcher,
	basePath string,
	mapURL func(cfg map[string]interface{}, rawURL string) (targetURL string, mapped bool),
) ([]interface{}, map[string]bool, []string) {
	if fetcher == nil || len(rules) == 0 || len(ruleProviders) == 0 {
		return rules, nil, nil
	}

	type resolvedProvider struct {
		inlined bool
		lines   []string
		err     error
	}
	cache := map[string]resolvedProvider{}
	inlinedProviders := map[string]bool{}
	var warnings []string

	resolve := func(rpName string, cfg map[string]interface{}) resolvedProvider {
		if res, ok := cache[rpName]; ok {
			return res
		}
		rawURL := strings.TrimSpace(MapGetStr(cfg, "url", ""))
		if MapGetBool(cfg, "clash-nexus-managed", false) || MapGetBool(cfg, "egern-native", false) {
			res := resolvedProvider{inlined: false}
			cache[rpName] = res
			return res
		}
		targetURL, mapped := mapURL(cfg, rawURL)
		if mapped && targetURL != "" && CheckProviderURL(ctx, fetcher, targetURL) {
			res := resolvedProvider{inlined: false}
			cache[rpName] = res
			return res
		}

		lines, err := FetchInlineRuleProvider(ctx, fetcher, cfg, basePath)
		res := resolvedProvider{
			inlined: err == nil,
			lines:   lines,
			err:     err,
		}
		cache[rpName] = res
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("failed to inline rule-provider %q (%s): %v", rpName, rawURL, err))
		}
		return res
	}

	out := make([]interface{}, 0, len(rules))
	for _, raw := range rules {
		if raw == nil {
			continue
		}
		ruleStr := strings.TrimSpace(fmt.Sprintf("%v", raw))
		parsed, ok := ParseRule(ruleStr)
		if !ok || parsed.Type != "RULE-SET" {
			out = append(out, raw)
			continue
		}
		rpName := parsed.Value
		cfg, ok := ruleProviders[rpName].(map[string]interface{})
		if !ok || cfg == nil {
			out = append(out, raw)
			continue
		}
		res := resolve(rpName, cfg)
		if !res.inlined {
			out = append(out, raw)
			continue
		}
		inlinedProviders[rpName] = true
		for _, line := range res.lines {
			if attached := AttachPolicyToRule(line, parsed.Policy); attached != "" {
				out = append(out, attached)
			}
		}
	}
	return out, inlinedProviders, warnings
}

func parseRuleProviderPayload(data []byte) []string {
	var doc map[string]interface{}
	if err := yaml.Unmarshal(data, &doc); err == nil && doc != nil {
		for _, key := range []string{"payload", "rules"} {
			if raw, ok := doc[key]; ok {
				return ToStringSlice(raw)
			}
		}
	}

	var list []interface{}
	if err := yaml.Unmarshal(data, &list); err == nil && len(list) > 0 {
		return ToStringSlice(list)
	}

	text := strings.TrimPrefix(string(data), "\ufeff")
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, strings.TrimSpace(line))
	}
	return out
}

func cleanRuleProviderLine(line string) string {
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
		return ""
	}
	for _, marker := range []string{" #", " //"} {
		if idx := strings.Index(line, marker); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
	}
	return strings.TrimSpace(line)
}

func normalizeProviderRuleLine(line, behavior string) (string, bool) {
	if strings.Contains(line, ",") {
		fields := splitRuleFields(line)
		if len(fields) >= 2 {
			ruleType := strings.ToUpper(strings.TrimSpace(fields[0]))
			if ruleType == "MATCH" || ruleType == "FINAL" || ruleType == "RULE-SET" {
				return "", false
			}
			for i := range fields {
				fields[i] = strings.TrimSpace(fields[i])
			}
			fields[0] = ruleType
			return strings.Join(fields, ","), true
		}
	}

	switch behavior {
	case "ipcidr":
		if strings.Contains(line, ":") {
			return "IP-CIDR6," + line + ",no-resolve", true
		}
		return "IP-CIDR," + line + ",no-resolve", true
	case "domain":
		if strings.HasPrefix(line, "+.") {
			return "DOMAIN-SUFFIX," + strings.TrimPrefix(line, "+."), true
		}
		if strings.HasPrefix(line, ".") {
			return "DOMAIN-SUFFIX," + strings.TrimPrefix(line, "."), true
		}
		return "DOMAIN," + line, true
	}

	// Classical fallback for bare lines without an explicit rule type.
	switch {
	case strings.Contains(line, "/"):
		if strings.Contains(line, ":") {
			return "IP-CIDR6," + line + ",no-resolve", true
		}
		return "IP-CIDR," + line + ",no-resolve", true
	case strings.HasPrefix(line, "+."):
		return "DOMAIN-SUFFIX," + strings.TrimPrefix(line, "+."), true
	case strings.HasPrefix(line, "."):
		return "DOMAIN-SUFFIX," + strings.TrimPrefix(line, "."), true
	case strings.Contains(line, ".") && !strings.ContainsAny(line, " \t"):
		return "DOMAIN-SUFFIX," + line, true
	default:
		return "", false
	}
}
