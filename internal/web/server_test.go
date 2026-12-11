package web

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"clash-nexus/internal/app"
)

const testConfig = `
proxies:
  - name: direct-ss
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - direct-ss
rules:
  - MATCH,Proxy
`

func TestTargets(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/targets")
	if err != nil {
		t.Fatalf("GET /api/targets error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var body struct {
		Targets []app.Target `json:"targets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	targets := make(map[string]string, len(body.Targets))
	for _, target := range body.Targets {
		if target.Name == "" || target.Extension == "" {
			t.Fatalf("invalid target = %#v", target)
		}
		if _, exists := targets[target.Name]; exists {
			t.Fatalf("duplicate target = %q", target.Name)
		}
		targets[target.Name] = target.Extension
	}
	for name, extension := range map[string]string{
		"clash":   ".yaml",
		"egern":   ".yaml",
		"loon":    ".conf",
		"qx":      ".conf",
		"singbox": ".json",
		"stash":   ".yaml",
	} {
		if targets[name] != extension {
			t.Fatalf("target %q extension = %q, want %q; targets = %#v", name, targets[name], extension, targets)
		}
	}
}

func TestConvertJSONYAML(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target": "loon",
		"yaml":   testConfig,
	})
	defer resp.Body.Close()
	assertConverted(t, resp, "loon")
}

func TestConvertJSONSingbox(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target": "singbox",
		"yaml":   testConfig,
	})
	defer resp.Body.Close()
	body := readConvertBody(t, resp)
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(body.Content), &config); err != nil {
		t.Fatalf("sing-box content is not JSON: %v; content=%s", err, body.Content)
	}
	if config["outbounds"] == nil {
		t.Fatalf("sing-box content has no outbounds: %s", body.Content)
	}
}

func TestSubscribeSingboxContentType(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, testConfig)
	}))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/subscribe?target=singbox&url=" + urlQueryEscape(remote.URL))
	if err != nil {
		t.Fatalf("GET /api/subscribe error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body=%s", resp.StatusCode, data)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
}

func TestConvertJSONLoonToQX(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()
	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{"source": "loon", "target": "qx", "yaml": "[Rule]\nFINAL,DIRECT\n"})
	defer resp.Body.Close()
	assertConverted(t, resp, "qx")
}

func TestConvertJSONURL(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, testConfig)
	}))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target": "egern",
		"url":    remote.URL,
	})
	defer resp.Body.Close()
	assertConverted(t, resp, "egern")
}

func TestConvertJSONReturnsWarnings(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target": "egern",
		"yaml": `
rule-providers:
  Tencent:
    url: https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Providers/Ruleset/Tencent.yaml
rules:
  - RULE-SET,Tencent,DIRECT
  - MATCH,Proxy
`,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, http.StatusOK, data)
	}

	var body struct {
		Warnings []string `json:"warnings"`
		Content  string   `json:"content"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Warnings) != 1 || !strings.Contains(body.Warnings[0], "blackmatrix7") {
		t.Fatalf("warnings = %#v, want blackmatrix7 warning", body.Warnings)
	}
	if strings.Contains(body.Content, "ACL4SSR") {
		t.Fatalf("content still contains skipped ACL4SSR rule-set: %s", body.Content)
	}
}

func TestConvertJSONQXFinalProxyChainOption(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	disabled := postJSON(t, ts.URL+"/api/convert", map[string]interface{}{
		"target": "qx",
		"yaml":   testConfig,
	})
	defer disabled.Body.Close()
	disabledBody := readConvertBody(t, disabled)
	if strings.Contains(disabledBody.Content, "final, proxy, via-interface=%TUN%") {
		t.Fatalf("disabled option unexpectedly added via-interface: %s", disabledBody.Content)
	}

	enabled := postJSON(t, ts.URL+"/api/convert", map[string]interface{}{
		"target":            "qx",
		"yaml":              testConfig,
		"qxFinalProxyChain": true,
	})
	defer enabled.Body.Close()
	enabledBody := readConvertBody(t, enabled)
	if !strings.Contains(enabledBody.Content, "final, proxy, via-interface=%TUN%") {
		t.Fatalf("enabled option did not add via-interface: %s", enabledBody.Content)
	}
}

func TestSubscribe(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, testConfig)
	}))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/subscribe?target=loon&url="+urlQueryEscape(remote.URL), nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET subscribe error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, http.StatusOK, data)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !strings.Contains(string(data), "[General]") {
		t.Fatalf("subscription body does not look like Loon config: %s", data)
	}
}

func TestSubscribeLoonSource(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "[Rule]\nFINAL,DIRECT\n") }))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/subscribe?source=loon&target=clash&url=" + urlQueryEscape(remote.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "MATCH,DIRECT") {
		t.Fatalf("body = %s", body)
	}
}

func TestSubscribeQXFinalProxyChainOptionAffectsCache(t *testing.T) {
	requests := 0
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = io.WriteString(w, testConfig)
	}))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	baseEndpoint := ts.URL + "/api/subscribe?target=qx&url=" + urlQueryEscape(remote.URL)
	disabledResp, err := http.Get(baseEndpoint)
	if err != nil {
		t.Fatalf("disabled GET subscribe error = %v", err)
	}
	disabledBody, _ := io.ReadAll(disabledResp.Body)
	_ = disabledResp.Body.Close()
	if disabledResp.StatusCode != http.StatusOK {
		t.Fatalf("disabled status = %d, want %d", disabledResp.StatusCode, http.StatusOK)
	}
	if strings.Contains(string(disabledBody), "final, proxy, via-interface=%TUN%") {
		t.Fatalf("disabled subscription unexpectedly added via-interface: %s", disabledBody)
	}

	enabledResp, err := http.Get(baseEndpoint + "&qx_final_proxy_chain=1")
	if err != nil {
		t.Fatalf("enabled GET subscribe error = %v", err)
	}
	enabledBody, _ := io.ReadAll(enabledResp.Body)
	_ = enabledResp.Body.Close()
	if enabledResp.StatusCode != http.StatusOK {
		t.Fatalf("enabled status = %d, want %d", enabledResp.StatusCode, http.StatusOK)
	}
	if !strings.Contains(string(enabledBody), "final, proxy, via-interface=%TUN%") {
		t.Fatalf("enabled subscription did not add via-interface: %s", enabledBody)
	}
	if requests != 2 {
		t.Fatalf("remote requests = %d, want 2 distinct cache keys", requests)
	}
}

func TestSubscribeCachesSuccessfulConversion(t *testing.T) {
	requests := 0
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = io.WriteString(w, strings.ReplaceAll(testConfig, "direct-ss", "direct-ss-"+strconv.Itoa(requests)))
	}))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	endpoint := ts.URL + "/api/subscribe?target=loon&url=" + urlQueryEscape(remote.URL)
	firstResp, err := http.Get(endpoint)
	if err != nil {
		t.Fatalf("first GET subscribe error = %v", err)
	}
	firstBody, _ := io.ReadAll(firstResp.Body)
	_ = firstResp.Body.Close()
	if firstResp.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want %d", firstResp.StatusCode, http.StatusOK)
	}
	if firstResp.Header.Get("X-Clash-Nexus-Cache") != "MISS" {
		t.Fatalf("first cache header = %q, want MISS", firstResp.Header.Get("X-Clash-Nexus-Cache"))
	}

	secondResp, err := http.Get(endpoint)
	if err != nil {
		t.Fatalf("second GET subscribe error = %v", err)
	}
	secondBody, _ := io.ReadAll(secondResp.Body)
	_ = secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d, want %d", secondResp.StatusCode, http.StatusOK)
	}
	if secondResp.Header.Get("X-Clash-Nexus-Cache") != "HIT" {
		t.Fatalf("second cache header = %q, want HIT", secondResp.Header.Get("X-Clash-Nexus-Cache"))
	}
	if requests != 1 {
		t.Fatalf("remote requests = %d, want 1", requests)
	}
	if !bytes.Equal(firstBody, secondBody) {
		t.Fatal("cached response body differs from first response")
	}
}

func TestSubscribeRetriesAfterProviderFailure(t *testing.T) {
	providerRequests := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerRequests++
		if providerRequests == 1 {
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "proxies:\n  - {name: RecoveredNode, type: ss, server: example.com, port: 8388}\n")
	}))
	defer provider.Close()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxy-providers:\n  bbb:\n    type: http\n    url: "+provider.URL+"\nproxy-groups:\n  - {name: All, type: select, use: [bbb]}\n")
	}))
	defer remote.Close()
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()
	endpoint := ts.URL + "/api/subscribe?target=clash&expand_proxy_providers=1&url=" + urlQueryEscape(remote.URL)
	for i, wantCache := range []string{"MISS", "MISS", "HIT"} {
		resp, err := http.Get(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Clash-Nexus-Cache") != wantCache {
			t.Fatalf("request %d: status=%d cache=%q, want 200 %s", i, resp.StatusCode, resp.Header.Get("X-Clash-Nexus-Cache"), wantCache)
		}
		warnings, err := strconv.Atoi(resp.Header.Get("X-Clash-Nexus-Warning-Count"))
		if err != nil || (i == 0 && warnings == 0) || (i > 0 && warnings != 0) {
			t.Fatalf("request %d: unexpected warning count %q", i, resp.Header.Get("X-Clash-Nexus-Warning-Count"))
		}
		if strings.Contains(string(body), "RecoveredNode") != (i > 0) {
			t.Fatalf("request %d: recovered node presence does not match provider state", i)
		}
	}
	if providerRequests != 2 {
		t.Fatalf("provider requests = %d, want 2", providerRequests)
	}
}

func TestConvertFile(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("target", "loon")
	part, err := writer.CreateFormFile("file", "config.yaml")
	if err != nil {
		t.Fatalf("CreateFormFile() error = %v", err)
	}
	_, _ = part.Write([]byte(testConfig))
	_ = writer.Close()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/convert/file", &body)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST file error = %v", err)
	}
	defer resp.Body.Close()
	assertConverted(t, resp, "loon")
}

func TestConvertFileLoonToEgern(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("source", "loon")
	_ = writer.WriteField("target", "egern")
	part, _ := writer.CreateFormFile("file", "config.conf")
	_, _ = part.Write([]byte("[Rule]\nFINAL,DIRECT\n"))
	_ = writer.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/convert/file", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	assertConverted(t, resp, "egern")
}

func TestConvertRejectsBadURLScheme(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target": "loon",
		"url":    "file:///tmp/config.yaml",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

func urlQueryEscape(raw string) string {
	replacer := strings.NewReplacer(":", "%3A", "/", "%2F")
	return replacer.Replace(raw)
}

func postJSON(t *testing.T, endpoint string, payload interface{}) *http.Response {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("POST error = %v", err)
	}
	return resp
}

func assertConverted(t *testing.T, resp *http.Response, target string) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, http.StatusOK, data)
	}
	var body struct {
		Target  string `json:"target"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Target != target {
		t.Fatalf("target = %q, want %q", body.Target, target)
	}
	if strings.TrimSpace(body.Content) == "" {
		t.Fatal("content is empty")
	}
}

type convertBody struct {
	Target  string `json:"target"`
	Content string `json:"content"`
}

func readConvertBody(t *testing.T, resp *http.Response) convertBody {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, http.StatusOK, data)
	}
	var body convertBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if strings.TrimSpace(body.Content) == "" {
		t.Fatal("content is empty")
	}
	return body
}

func TestConvertJSONExpandProxyProviders(t *testing.T) {
	providerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `
proxies:
  - name: RemoteExpandedNode
    type: ss
    server: 1.1.1.1
    port: 8388
`)
	}))
	defer providerServer.Close()

	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	config := `
proxy-providers:
  p1:
    type: http
    url: ` + providerServer.URL + `
proxy-groups:
  - name: Group
    type: select
    use: [p1]
`
	// Without expand
	respNoExpand := postJSON(t, ts.URL+"/api/convert", map[string]interface{}{
		"target":               "clash",
		"yaml":                 config,
		"expandProxyProviders": false,
	})
	bodyNoExpand := readConvertBody(t, respNoExpand)
	if !strings.Contains(bodyNoExpand.Content, "proxy-providers:") {
		t.Fatalf("expected proxy-providers in unexpanded output: %s", bodyNoExpand.Content)
	}

	// With expand
	respExpand := postJSON(t, ts.URL+"/api/convert", map[string]interface{}{
		"target":               "clash",
		"yaml":                 config,
		"expandProxyProviders": true,
	})
	bodyExpand := readConvertBody(t, respExpand)
	if strings.Contains(bodyExpand.Content, "proxy-providers:") {
		t.Fatalf("proxy-providers should be removed in expanded output: %s", bodyExpand.Content)
	}
	if !strings.Contains(bodyExpand.Content, "RemoteExpandedNode") {
		t.Fatalf("expected RemoteExpandedNode in expanded output: %s", bodyExpand.Content)
	}
}

func TestSubscribeExpandProxyProvidersSegregatesCache(t *testing.T) {
	providerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `
proxies:
  - name: SubNode
    type: ss
    server: 1.1.1.1
    port: 8388
`)
	}))
	defer providerServer.Close()

	clashConfigServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `
proxy-providers:
  p1:
    type: http
    url: `+providerServer.URL+`
proxy-groups:
  - name: Group
    type: select
    use: [p1]
`)
	}))
	defer clashConfigServer.Close()

	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	base := ts.URL + "/api/subscribe?target=clash&url=" + urlQueryEscape(clashConfigServer.URL)
	unexpandedResp, err := http.Get(base + "&expand_proxy_providers=0")
	if err != nil {
		t.Fatalf("unexpanded error = %v", err)
	}
	unexpandedData, _ := io.ReadAll(unexpandedResp.Body)
	_ = unexpandedResp.Body.Close()
	if !strings.Contains(string(unexpandedData), "proxy-providers:") {
		t.Fatalf("expected proxy-providers in unexpanded: %s", unexpandedData)
	}

	expandedResp, err := http.Get(base + "&expand_proxy_providers=1")
	if err != nil {
		t.Fatalf("expanded error = %v", err)
	}
	expandedData, _ := io.ReadAll(expandedResp.Body)
	_ = expandedResp.Body.Close()
	if strings.Contains(string(expandedData), "proxy-providers:") {
		t.Fatalf("did not expect proxy-providers in expanded: %s", expandedData)
	}
	if !strings.Contains(string(expandedData), "SubNode") {
		t.Fatalf("expected SubNode in expanded: %s", expandedData)
	}
}

func TestConvertJSONEgernBasePreservesUserKeys(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target":   "egern",
		"yaml":     testConfig,
		"baseYaml": "mitm:\n  ca_p12: keepme\nmodules:\n  - url: https://example.com/m.yaml\nproxies:\n  - shadowsocks:\n      name: stale\n",
	})
	defer resp.Body.Close()
	body := readConvertBody(t, resp)
	if !strings.Contains(body.Content, "keepme") {
		t.Fatalf("base mitm not preserved: %s", body.Content)
	}
	if !strings.Contains(body.Content, "https://example.com/m.yaml") {
		t.Fatalf("base modules not preserved: %s", body.Content)
	}
	if strings.Contains(body.Content, "stale") {
		t.Fatalf("stale base proxies not replaced: %s", body.Content)
	}
	if !strings.Contains(body.Content, "direct-ss") {
		t.Fatalf("converted proxies missing: %s", body.Content)
	}
}

func TestConvertJSONBaseRejectedForNonEgern(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp := postJSON(t, ts.URL+"/api/convert", map[string]string{
		"target":   "loon",
		"yaml":     testConfig,
		"baseYaml": "mitm:\n  ca_p12: keepme\n",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, http.StatusBadRequest, data)
	}
}
