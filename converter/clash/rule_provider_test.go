package clash

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

type stubRuleFetcher struct {
	available map[string]bool
	bodies    map[string]string
}

func (s *stubRuleFetcher) CheckURL(_ context.Context, rawURL string) bool {
	return s.available[rawURL]
}

func (s *stubRuleFetcher) Fetch(_ context.Context, provider map[string]interface{}, _ string) ([]byte, error) {
	rawURL := MapGetStr(provider, "url", "")
	body, ok := s.bodies[rawURL]
	if !ok {
		return nil, fmt.Errorf("not found: %s", rawURL)
	}
	return []byte(body), nil
}

func TestDefaultFetcherCheckURL(t *testing.T) {
	ResetURLCheckCache()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/no-head":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusPartialContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	f := NewDefaultFetcher(ts.Client(), "")
	ctx := context.Background()

	if !f.CheckURL(ctx, ts.URL+"/ok") {
		t.Fatal("expected /ok to be available")
	}
	if f.CheckURL(ctx, ts.URL+"/missing") {
		t.Fatal("expected /missing to be unavailable")
	}
	if !f.CheckURL(ctx, ts.URL+"/no-head") {
		t.Fatal("expected /no-head to fall back to GET and succeed")
	}
}

func TestInlineUnavailableRuleProviders(t *testing.T) {
	clashAvailableURL := "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Google/Google.yaml"
	loonAvailableURL := "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Loon/Google/Google.list"

	clashMissingURL := "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/CustomOnly/CustomOnly.yaml"
	clashDomainURL := "https://example.com/domain-only.yaml"

	fetcher := &stubRuleFetcher{
		available: map[string]bool{
			loonAvailableURL: true,
		},
		bodies: map[string]string{
			clashMissingURL: "payload:\n  - DOMAIN-SUFFIX,missing.example\n  - IP-CIDR,10.1.0.0/16,no-resolve\n",
			clashDomainURL:  "payload:\n  - '+.example.org'\n  - 'exact.example.org'\n",
		},
	}

	providers := map[string]interface{}{
		"Google": map[string]interface{}{
			"type":     "http",
			"behavior": "classical",
			"url":      clashAvailableURL,
		},
		"CustomOnly": map[string]interface{}{
			"type":     "http",
			"behavior": "classical",
			"url":      clashMissingURL,
		},
		"DomainOnly": map[string]interface{}{
			"type":     "http",
			"behavior": "domain",
			"url":      clashDomainURL,
		},
	}

	rules := []interface{}{
		"RULE-SET,Google,PROXY",
		"RULE-SET,CustomOnly,DIRECT",
		"RULE-SET,DomainOnly,PROXY",
		"MATCH,PROXY",
	}

	got, inlined, warnings := InlineUnavailableRuleProviders(
		context.Background(),
		rules,
		providers,
		fetcher,
		"",
		func(_ map[string]interface{}, rawURL string) (string, bool) {
			if rawURL == clashAvailableURL {
				return loonAvailableURL, true
			}
			if rawURL == clashMissingURL {
				return "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Loon/CustomOnly/CustomOnly.list", true
			}
			return "", false
		},
	)

	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	want := []interface{}{
		"RULE-SET,Google,PROXY",
		"DOMAIN-SUFFIX,missing.example,DIRECT",
		"IP-CIDR,10.1.0.0/16,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,example.org,PROXY",
		"DOMAIN,exact.example.org,PROXY",
		"MATCH,PROXY",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got rules:\n%#v\nwant:\n%#v", got, want)
	}
	if inlined["Google"] || !inlined["CustomOnly"] || !inlined["DomainOnly"] {
		t.Fatalf("unexpected inlined map: %#v", inlined)
	}
}
