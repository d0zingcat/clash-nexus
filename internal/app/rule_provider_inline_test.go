package app

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"clash-nexus/converter/clash"
)

type stubRuleProviderFetcher struct {
	available map[string]bool
	bodies    map[string]string
}

func (s *stubRuleProviderFetcher) CheckURL(_ context.Context, rawURL string) bool {
	return s.available[rawURL]
}

func (s *stubRuleProviderFetcher) Fetch(_ context.Context, provider map[string]interface{}, _ string) ([]byte, error) {
	rawURL := clash.MapGetStr(provider, "url", "")
	body, ok := s.bodies[rawURL]
	if !ok {
		return nil, fmt.Errorf("not found: %s", rawURL)
	}
	return []byte(body), nil
}

func TestRuleProviderFallbackInlineAcrossTargets(t *testing.T) {
	clashGoogle := "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Google/Google.yaml"
	clashMissing := "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OnlyInClash/OnlyInClash.yaml"
	clashCustom := "https://example.com/custom-clash.yaml"

	inputYAML := []byte(fmt.Sprintf(`
proxies:
  - name: NodeA
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [NodeA]
rule-providers:
  Google:
    type: http
    behavior: classical
    url: %s
  OnlyInClash:
    type: http
    behavior: classical
    url: %s
  Custom:
    type: http
    behavior: domain
    url: %s
rules:
  - RULE-SET,Google,Proxy
  - RULE-SET,OnlyInClash,DIRECT
  - RULE-SET,Custom,Proxy
  - MATCH,Proxy
`, clashGoogle, clashMissing, clashCustom))

	fetcher := &stubRuleProviderFetcher{
		available: map[string]bool{
			"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Loon/Google/Google.list":        true,
			"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/Google/Google.list": true,
			"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/Google/Google.list":       true,
		},
		bodies: map[string]string{
			clashMissing: "payload:\n  - DOMAIN-SUFFIX,only-clash.example\n  - IP-CIDR,198.18.0.0/16,no-resolve\n",
			clashCustom:  "payload:\n  - '+.custom.example'\n",
		},
	}

	svc := NewServiceWithFetcher(fetcher)

	t.Run("loon", func(t *testing.T) {
		res, err := svc.ConvertBytes("loon", inputYAML)
		if err != nil {
			t.Fatalf("ConvertBytes(loon) error: %v", err)
		}
		out := string(res.Content)
		if !strings.Contains(out, "rule/Loon/Google/Google.list,policy=Proxy,tag=Google,enabled=true") {
			t.Fatalf("expected available Google rule-set in [Remote Rule]:\n%s", out)
		}
		if strings.Contains(out, "OnlyInClash.list") {
			t.Fatalf("unavailable OnlyInClash should be inlined, not remote:\n%s", out)
		}
		if !strings.Contains(out, "DOMAIN-SUFFIX,only-clash.example,DIRECT") {
			t.Fatalf("expected inlined OnlyInClash rule in [Rule]:\n%s", out)
		}
		if !strings.Contains(out, "DOMAIN-SUFFIX,custom.example,Proxy") {
			t.Fatalf("expected inlined Custom domain rule in [Rule]:\n%s", out)
		}
	})

	t.Run("qx", func(t *testing.T) {
		res, err := svc.ConvertBytes("qx", inputYAML)
		if err != nil {
			t.Fatalf("ConvertBytes(qx) error: %v", err)
		}
		out := string(res.Content)
		if !strings.Contains(out, "rule/QuantumultX/Google/Google.list, tag=Google") {
			t.Fatalf("expected available Google rule-set in [filter_remote]:\n%s", out)
		}
		if strings.Contains(out, "OnlyInClash.list") {
			t.Fatalf("unavailable OnlyInClash should be inlined, not remote:\n%s", out)
		}
		if !strings.Contains(out, "host-suffix, only-clash.example, direct") {
			t.Fatalf("expected inlined OnlyInClash rule in [filter_local]:\n%s", out)
		}
		if !strings.Contains(out, "host-suffix, custom.example, proxy") {
			t.Fatalf("expected inlined Custom rule in [filter_local]:\n%s", out)
		}
	})

	t.Run("egern", func(t *testing.T) {
		res, err := svc.ConvertBytes("egern", inputYAML)
		if err != nil {
			t.Fatalf("ConvertBytes(egern) error: %v", err)
		}
		if len(res.Warnings) != 0 {
			t.Fatalf("unexpected warnings for egern: %v", res.Warnings)
		}
		out := string(res.Content)
		if !strings.Contains(out, "rule/Surge/Google/Google.list") {
			t.Fatalf("expected available Google rule-set in Egern rules:\n%s", out)
		}
		if strings.Contains(out, "OnlyInClash.list") {
			t.Fatalf("unavailable OnlyInClash should be inlined, not remote:\n%s", out)
		}
		if !strings.Contains(out, "only-clash.example") || !strings.Contains(out, "custom.example") {
			t.Fatalf("expected inlined rules in Egern config:\n%s", out)
		}
	})
}
