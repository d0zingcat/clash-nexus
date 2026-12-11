package egern

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
)

func TestConvertWithBasePreservesUserKeys(t *testing.T) {
	config := map[string]interface{}{
		"proxies": []interface{}{
			map[string]interface{}{
				"name": "new-ss", "type": "ss", "server": "example.com",
				"port": 8388, "cipher": "aes-256-gcm", "password": "pass",
			},
		},
		"proxy-groups": []interface{}{
			map[string]interface{}{"name": "PROXY", "type": "select", "proxies": []interface{}{"new-ss"}},
		},
		"rules": []interface{}{"MATCH,PROXY"},
	}
	base := `
http_port: 9999
mitm:
  ca_p12: base64data
  ca_passphrase: secret
  hostnames:
    includes:
      - '*.example.com'
modules:
  - name: adblock
    url: https://example.com/m.yaml
    enabled: true
proxies:
  - shadowsocks:
      name: old-ss
policy_groups:
  - select:
      name: OLD
rules:
  - reject:
      match: old.example.com
`

	content, warnings, err := New().ConvertWithOptions(config, nil, converter.Options{EgernBase: []byte(base)})
	if err != nil {
		t.Fatalf("ConvertWithOptions() error = %v", err)
	}
	var got map[string]interface{}
	if err := yaml.Unmarshal(content, &got); err != nil {
		t.Fatal(err)
	}

	if got["http_port"] != 9999 {
		t.Fatalf("http_port = %#v, want 9999 (base preserved)", got["http_port"])
	}
	mitm, ok := got["mitm"].(map[string]interface{})
	if !ok || mitm["ca_p12"] != "base64data" {
		t.Fatalf("mitm not preserved: %#v", got["mitm"])
	}
	mods, ok := got["modules"].([]interface{})
	if !ok || len(mods) != 1 {
		t.Fatalf("modules not preserved: %#v", got["modules"])
	}
	proxies, ok := got["proxies"].([]interface{})
	if !ok || len(proxies) != 1 {
		t.Fatalf("proxies = %#v, want 1 regenerated entry", got["proxies"])
	}
	entry := proxies[0].(map[string]interface{})
	ss, ok := entry["shadowsocks"].(map[string]interface{})
	if !ok || ss["name"] != "new-ss" {
		t.Fatalf("proxies not regenerated from subscription: %#v", proxies)
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "preserved") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a preserved-keys warning, got %v", warnings)
	}
}

func TestConvertWithBaseDropsStaleManagedKeys(t *testing.T) {
	config := map[string]interface{}{
		"proxies": []interface{}{
			map[string]interface{}{
				"name": "only-ss", "type": "ss", "server": "example.com",
				"port": 8388, "cipher": "aes-256-gcm", "password": "pass",
			},
		},
	}
	base := "rules:\n  - reject:\n      match: old.example.com\nmitm:\n  ca_p12: data\n"

	content, _, err := New().ConvertWithOptions(config, nil, converter.Options{EgernBase: []byte(base)})
	if err != nil {
		t.Fatalf("ConvertWithOptions() error = %v", err)
	}
	var got map[string]interface{}
	if err := yaml.Unmarshal(content, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["rules"]; ok {
		t.Fatalf("stale base rules should be dropped when subscription has none: %#v", got["rules"])
	}
	if got["mitm"].(map[string]interface{})["ca_p12"] != "data" {
		t.Fatalf("mitm not preserved: %#v", got["mitm"])
	}
}

func TestConvertWithInvalidBaseFails(t *testing.T) {
	_, _, err := New().ConvertWithOptions(map[string]interface{}{}, nil, converter.Options{EgernBase: []byte("mitm:\n  - [")})
	if err == nil {
		t.Fatal("expected error for invalid base YAML, got nil")
	}
}
