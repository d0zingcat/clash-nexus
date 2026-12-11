// Package app subscription mode builds a full target config from bare
// node-subscription URLs without fetching them.
//
// Direct passthrough means the subscription URLs are written into the
// target's native subscription reference (Egern policy_groups urls /
// external urls, Loon [Remote Proxy], QX [server_remote], Clash/Stash
// proxy-providers) and resolved by the client on import/update. The server
// never fetches the subscription content, so any airport link works even
// when its payload format is not parseable server-side.
package app

import (
	"fmt"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
)

// Subscription defaults for the minimal first version: fixed group name,
// fixed provider update interval, and a small whitelist of Clash group
// types that every passthrough target can express.
const (
	DefaultSubscriptionGroupName       = "订阅优选"
	DefaultSubscriptionProviderMinutes = 86400
	MaxSubscriptionURLs                = 10
)

// SubscriptionGroupTypes maps the UI-facing strategy names to Clash
// proxy-group types used in the synthetic intermediate config. The keys
// are what the API accepts; Egern/Loon/QX converters map them further to
// their own type names (auto_test/url-test/url-latency-benchmark, ...).
var SubscriptionGroupTypes = map[string]string{
	"select":       "select",
	"url-test":     "url-test",
	"fallback":     "fallback",
	"load-balance": "load-balance",
}

// NormalizeSubscriptionURLs trims, drops empties, de-duplicates and
// validates http/https subscription URLs.
func NormalizeSubscriptionURLs(urls []string) ([]string, error) {
	out := make([]string, 0, len(urls))
	seen := map[string]bool{}
	for _, raw := range urls {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("%w: subscription url %q is invalid", ErrInvalidSubscription, trimmed)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("%w: subscription url %q must use http or https", ErrInvalidSubscription, trimmed)
		}
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one subscription url is required", ErrInvalidSubscription)
	}
	if len(out) > MaxSubscriptionURLs {
		return nil, fmt.Errorf("%w: at most %d subscription urls are supported (got %d)", ErrInvalidSubscription, MaxSubscriptionURLs, len(out))
	}
	return out, nil
}

// NormalizeSubscriptionGroupType lowercases the requested strategy and
// falls back to url-test when empty.
func NormalizeSubscriptionGroupType(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "url-test", nil
	}
	if clashType, ok := SubscriptionGroupTypes[trimmed]; ok {
		return clashType, nil
	}
	// Accept Egern's auto_test alias for convenience.
	if trimmed == "auto_test" {
		return "url-test", nil
	}
	if trimmed == "load_balance" {
		return "load-balance", nil
	}
	return "", fmt.Errorf("%w: unsupported subscription type %q (want select, url-test, fallback or load-balance)", ErrInvalidSubscription, raw)
}

// BuildSubscriptionConfig synthesizes a minimal Clash config whose
// proxy-providers point at the given subscription URLs and whose single
// proxy-group references them via `use`. Existing converters already know
// how to render that shape natively per target, so no per-target
// subscription builder is needed. Provider names are zero-padded to keep
// lexical (map) ordering stable when converters fall back to sorted keys.
func BuildSubscriptionConfig(urls []string, groupType, groupName string) map[string]interface{} {
	if groupName == "" {
		groupName = DefaultSubscriptionGroupName
	}
	providers := make(map[string]interface{}, len(urls))
	use := make([]string, 0, len(urls))
	for i, subURL := range urls {
		name := fmt.Sprintf("subscription-%02d", i+1)
		providers[name] = map[string]interface{}{
			"type":     "http",
			"url":      subURL,
			"interval": DefaultSubscriptionProviderMinutes,
		}
		use = append(use, name)
	}
	uses := make([]interface{}, 0, len(use))
	for _, name := range use {
		uses = append(uses, name)
	}
	return map[string]interface{}{
		"proxy-providers": providers,
		"proxy-groups": []interface{}{
			map[string]interface{}{
				"name": groupName,
				"type": groupType,
				"use":  uses,
			},
		},
		"rules": []interface{}{fmt.Sprintf("MATCH,%s", groupName)},
	}
}

// ConvertSubscription validates subscription input and converts the
// synthesized config to the requested target without any network fetch.
func (s *Service) ConvertSubscription(target string, urls []string, groupType, groupName string) (Result, error) {
	normalizedTarget := strings.ToLower(strings.TrimSpace(target))
	if normalizedTarget == "" {
		return Result{}, fmt.Errorf("%w: target is required", ErrUnknownTarget)
	}
	if _, ok := s.registry[normalizedTarget]; !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrUnknownTarget, target)
	}
	// sing-box has no native proxy-provider reference: its converter always
	// fetches and inlines providers, which contradicts direct passthrough.
	// Reject explicitly instead of producing a partial config with warnings.
	if normalizedTarget == "singbox" {
		return Result{}, fmt.Errorf("%w: subscription passthrough is not supported for singbox (it inlines providers via fetch); convert a full Clash config instead", ErrUnsupportedConversion)
	}
	cleanURLs, err := NormalizeSubscriptionURLs(urls)
	if err != nil {
		return Result{}, err
	}
	cleanType, err := NormalizeSubscriptionGroupType(groupType)
	if err != nil {
		return Result{}, err
	}
	cleanName := strings.TrimSpace(groupName)
	if cleanName == "" {
		cleanName = DefaultSubscriptionGroupName
	}
	config := BuildSubscriptionConfig(cleanURLs, cleanType, cleanName)
	data, err := yaml.Marshal(config)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrConvertFailed, err)
	}
	// ConvertBytesWithOptions parses the marshalled YAML so converters see a
	// consistent root node for provider ordering. ExpandProxyProviders stays
	// off: passthrough must not fetch.
	return s.ConvertBytesWithOptions(normalizedTarget, data, converter.Options{})
}
