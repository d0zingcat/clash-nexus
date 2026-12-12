package app

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
)

const samplePartsClashYAML = `
proxies:
  - name: HK-01
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: secret
  - name: US-01
    type: ss
    server: us.example.com
    port: 8443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-01
      - US-01
rules:
  - DOMAIN,exact.example.com,PROXY
  - DOMAIN-SUFFIX,google.com,PROXY
  - DOMAIN-KEYWORD,openai,AI
  - IP-CIDR,1.1.1.0/24,PROXY,no-resolve
  - DOMAIN-SUFFIX,cn.example.com,DIRECT
  - MATCH,DIRECT
`

func TestConvertNodesAllTargets(t *testing.T) {
	svc := NewService()
	targets := []struct {
		name string
		ext  string
	}{
		{"clash", ".yaml"},
		{"stash", ".yaml"},
		{"egern", ".yaml"},
		{"loon", ".list"},
		{"qx", ".list"},
		{"singbox", ".json"},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			res, err := svc.ConvertNodesFrom("clash", tc.name, []byte(samplePartsClashYAML), converter.Options{})
			if err != nil {
				t.Fatalf("ConvertNodesFrom(%s) error: %v", tc.name, err)
			}
			if res.Extension != tc.ext {
				t.Fatalf("extension = %q, want %q", res.Extension, tc.ext)
			}
			body := string(res.Content)
			if !strings.Contains(body, "HK-01") || !strings.Contains(body, "US-01") {
				t.Fatalf("expected nodes HK-01 and US-01 in %s output:\n%s", tc.name, body)
			}
			// Must NOT contain policy groups or rules.
			if strings.Contains(body, "proxy-groups") || strings.Contains(body, "policy_groups") || strings.Contains(body, "google.com") {
				t.Fatalf("unexpected groups/rules in %s node export:\n%s", tc.name, body)
			}
			if tc.name == "singbox" {
				var parsed map[string]interface{}
				if err := json.Unmarshal(res.Content, &parsed); err != nil {
					t.Fatalf("invalid singbox json: %v", err)
				}
				obs, _ := parsed["outbounds"].([]interface{})
				if len(obs) != 2 {
					t.Fatalf("singbox outbounds count = %d, want 2", len(obs))
				}
			}
		})
	}
}

func TestConvertRulesAllTargets(t *testing.T) {
	svc := NewService()
	targets := []struct {
		name string
		ext  string
	}{
		{"clash", ".yaml"},
		{"stash", ".yaml"},
		{"egern", ".yaml"},
		{"loon", ".list"},
		{"qx", ".list"},
		{"singbox", ".json"},
	}

	for _, tc := range targets {
		t.Run(tc.name+"/combined", func(t *testing.T) {
			res, err := svc.ConvertRulesFrom("clash", tc.name, []byte(samplePartsClashYAML), "", converter.Options{})
			if err != nil {
				t.Fatalf("ConvertRulesFrom(%s, combined) error: %v", tc.name, err)
			}
			if res.Extension != tc.ext {
				t.Fatalf("extension = %q, want %q", res.Extension, tc.ext)
			}
			if len(res.Policies) != 3 || res.Policies[0] != "PROXY" || res.Policies[1] != "AI" || res.Policies[2] != "DIRECT" {
				t.Fatalf("policies = %v, want [PROXY AI DIRECT]", res.Policies)
			}
			body := string(res.Content)
			if !strings.Contains(body, "google.com") || !strings.Contains(body, "cn.example.com") {
				t.Fatalf("expected combined rules in %s output:\n%s", tc.name, body)
			}
		})

		t.Run(tc.name+"/policy-PROXY", func(t *testing.T) {
			res, err := svc.ConvertRulesFrom("clash", tc.name, []byte(samplePartsClashYAML), "PROXY", converter.Options{})
			if err != nil {
				t.Fatalf("ConvertRulesFrom(%s, PROXY) error: %v", tc.name, err)
			}
			body := string(res.Content)
			if !strings.Contains(body, "google.com") || !strings.Contains(body, "exact.example.com") {
				t.Fatalf("expected PROXY rules in %s output:\n%s", tc.name, body)
			}
			if strings.Contains(body, "cn.example.com") || strings.Contains(body, "openai") {
				t.Fatalf("unexpected non-PROXY rules in %s output:\n%s", tc.name, body)
			}
			switch tc.name {
			case "clash", "stash":
				var parsed map[string]interface{}
				if err := yaml.Unmarshal(res.Content, &parsed); err != nil {
					t.Fatalf("invalid yaml: %v", err)
				}
				if _, ok := parsed["payload"]; !ok {
					t.Fatalf("expected payload key in %s rule-set:\n%s", tc.name, body)
				}
				if strings.Contains(body, ",PROXY") {
					t.Fatalf("policy should be stripped in %s rule-set:\n%s", tc.name, body)
				}
			case "egern":
				var parsed map[string]interface{}
				if err := yaml.Unmarshal(res.Content, &parsed); err != nil {
					t.Fatalf("invalid egern yaml: %v", err)
				}
				if _, ok := parsed["domain_suffix_set"]; !ok {
					t.Fatalf("expected domain_suffix_set in egern rule-set:\n%s", body)
				}
			case "loon", "qx":
				if strings.Contains(body, ",PROXY") || strings.Contains(body, ",proxy") {
					t.Fatalf("policy should be stripped in %s rule-set:\n%s", tc.name, body)
				}
			case "singbox":
				var parsed map[string]interface{}
				if err := json.Unmarshal(res.Content, &parsed); err != nil {
					t.Fatalf("invalid singbox json: %v", err)
				}
				if parsed["version"] != float64(2) {
					t.Fatalf("expected singbox rule-set version 2, got %v", parsed["version"])
				}
			}
		})
	}
}

func TestParseRuleCompoundLogicalRule(t *testing.T) {
	raw := "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
	parsed, ok := clash.ParseRule(raw)
	if !ok {
		t.Fatalf("expected compound rule to parse")
	}
	if parsed.Type != "AND" || parsed.Value != "((NETWORK,UDP),(DST-PORT,443))" || parsed.Policy != "REJECT" {
		t.Fatalf("unexpected parsed rule: %+v", parsed)
	}
	without, ok := parsed.WithoutPolicy()
	if !ok || without != "AND,((NETWORK,UDP),(DST-PORT,443))" {
		t.Fatalf("unexpected WithoutPolicy result: %q (%v)", without, ok)
	}
}

func TestSingboxUseRemoteProvidersRuleSets(t *testing.T) {
	src := `
proxies:
  - name: HK-01
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-01
rule-providers:
  legacy:
    type: http
    behavior: classical
    url: https://upstream.example.com/legacy.yaml
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - MATCH,DIRECT
`
	res, err := NewService().ConvertBytesFromWithOptions("clash", "singbox", []byte(src), converter.Options{
		RemoteProviders: converter.RemoteProviderOptions{
			Enabled:  true,
			NodesURL: "https://cn.example.com/api/subscribe/nodes?target=singbox&url=src",
			RuleURLForPolicy: func(policy string) string {
				return "https://cn.example.com/api/subscribe/rules?target=singbox&policy=" + policy
			},
		},
	})
	if err != nil {
		t.Fatalf("ConvertBytesWithOptions failed: %v", err)
	}
	body := string(res.Content)
	if strings.Contains(body, "upstream.example.com") {
		t.Fatalf("expected legacy rule-provider URL to be replaced:\n%s", body)
	}
	if !strings.Contains(body, "https://cn.example.com/api/subscribe/rules?target=singbox&policy=PROXY") {
		t.Fatalf("expected singbox remote rule_set for PROXY:\n%s", body)
	}
	if !strings.Contains(body, "https://cn.example.com/api/subscribe/rules?target=singbox&policy=REJECT") {
		t.Fatalf("expected singbox remote rule_set for REJECT:\n%s", body)
	}
	if strings.Contains(body, "policy=UDP") {
		t.Fatalf("compound rule policy was misparsed:\n%s", body)
	}
}
