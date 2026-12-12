package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"clash-nexus/internal/app"
)

const sampleWebPartsYAML = `
proxies:
  - name: HK-01
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-01
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - DOMAIN-SUFFIX,cn.example.com,DIRECT
  - MATCH,DIRECT
`

func TestSubscribeNodesAndRulesEndpoints(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sampleWebPartsYAML))
	}))
	defer remote.Close()

	srv := NewServer(app.NewService())
	handler := srv.Handler()

	// 1. /api/subscribe/nodes
	nodesURL := "/api/subscribe/nodes?target=egern&source=clash&url=" + url.QueryEscape(remote.URL)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, nodesURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/subscribe/nodes status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Clash-Nexus-Cache") != "MISS" {
		t.Fatalf("expected cache MISS, got %q", rec.Header().Get("X-Clash-Nexus-Cache"))
	}
	if !strings.Contains(rec.Body.String(), "HK-01") || strings.Contains(rec.Body.String(), "google.com") {
		t.Fatalf("unexpected nodes body:\n%s", rec.Body.String())
	}

	// Second request hits cache.
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, nodesURL, nil))
	if rec2.Code != http.StatusOK || rec2.Header().Get("X-Clash-Nexus-Cache") != "HIT" {
		t.Fatalf("expected cache HIT, got status=%d cache=%q", rec2.Code, rec2.Header().Get("X-Clash-Nexus-Cache"))
	}

	// 2. /api/subscribe/rules (combined)
	rulesURL := "/api/subscribe/rules?target=loon&source=clash&url=" + url.QueryEscape(remote.URL)
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, rulesURL, nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("GET /api/subscribe/rules status = %d, body = %s", rec3.Code, rec3.Body.String())
	}
	if !strings.Contains(rec3.Body.String(), "google.com") || !strings.Contains(rec3.Body.String(), "cn.example.com") {
		t.Fatalf("unexpected combined rules body:\n%s", rec3.Body.String())
	}

	// 3. /api/subscribe/rules?policy=PROXY
	policyURL := rulesURL + "&policy=PROXY"
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, httptest.NewRequest(http.MethodGet, policyURL, nil))
	if rec4.Code != http.StatusOK {
		t.Fatalf("GET /api/subscribe/rules?policy=PROXY status = %d, body = %s", rec4.Code, rec4.Body.String())
	}
	body := rec4.Body.String()
	if !strings.Contains(body, "DOMAIN-SUFFIX,google.com") || strings.Contains(body, ",PROXY") || strings.Contains(body, "cn.example.com") {
		t.Fatalf("unexpected policy rules body:\n%s", body)
	}
}

func TestConvertJSONReturnsPoliciesAndSupportsParts(t *testing.T) {
	srv := NewServer(app.NewService())
	handler := srv.Handler()

	// Full convert returns policies list.
	payload, _ := json.Marshal(map[string]interface{}{
		"source": "clash",
		"target": "clash",
		"yaml":   sampleWebPartsYAML,
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/convert", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/convert status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Policies []string `json:"policies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Policies) != 2 || resp.Policies[0] != "PROXY" || resp.Policies[1] != "DIRECT" {
		t.Fatalf("policies = %v, want [PROXY DIRECT]", resp.Policies)
	}

	// Part = nodes
	nodesPayload, _ := json.Marshal(map[string]interface{}{
		"source": "clash",
		"target": "clash",
		"yaml":   sampleWebPartsYAML,
		"part":   "nodes",
	})
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/convert", bytes.NewReader(nodesPayload)))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "HK-01") || strings.Contains(rec2.Body.String(), "google.com") {
		t.Fatalf("unexpected part=nodes response: status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}

func TestSubscribeUseRemoteProviders(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sampleWebPartsYAML))
	}))
	defer remote.Close()

	srv := NewServer(app.NewService())
	handler := srv.Handler()

	for _, target := range []string{"clash", "stash", "egern", "qx"} {
		t.Run(target, func(t *testing.T) {
			reqURL := "http://nexus.local/api/subscribe?target=" + target + "&source=clash&use_remote_providers=1&url=" + url.QueryEscape(remote.URL)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, reqURL, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, body = %s", reqURL, rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if !strings.Contains(body, "http://nexus.local/api/subscribe/nodes") {
				t.Fatalf("expected remote nodes URL in %s output:\n%s", target, body)
			}
			if !strings.Contains(body, "http://nexus.local/api/subscribe/rules") {
				t.Fatalf("expected remote rules URL in %s output:\n%s", target, body)
			}
			if strings.Contains(body, "hk.example.com") {
				t.Fatalf("expected inline node hk.example.com to be replaced in %s output:\n%s", target, body)
			}
			if strings.Contains(body, "google.com") {
				t.Fatalf("expected inline rule google.com to be replaced in %s output:\n%s", target, body)
			}
		})
	}
}

func TestSubscribeUseRemoteProvidersReplacesExistingProviders(t *testing.T) {
	const yamlWithProviders = `
proxy-providers:
  airport-a:
    type: http
    url: https://airport.example.com/raw-sub
    interval: 3600
proxies:
  - name: HK-01
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-01
    use:
      - airport-a
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - MATCH,DIRECT
`
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(yamlWithProviders))
	}))
	defer remote.Close()

	srv := NewServer(app.NewService())
	handler := srv.Handler()

	reqURL := "http://nexus.local/api/subscribe?target=egern&source=clash&use_remote_providers=1&url=" + url.QueryEscape(remote.URL)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, reqURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "airport.example.com") {
		t.Fatalf("expected original proxy-provider URL to be replaced, got:\n%s", body)
	}
	if !strings.Contains(body, "expand_proxy_providers=1") {
		t.Fatalf("expected nodes URL to include expand_proxy_providers=1, got:\n%s", body)
	}
}
