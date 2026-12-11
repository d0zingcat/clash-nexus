package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"clash-nexus/internal/app"
)

func postSubscription(t *testing.T, url string, payload map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	resp, err := http.Post(url, "application/json", strings.NewReader(string(data)))
	if err != nil {
		t.Fatalf("POST %s error = %v", url, err)
	}
	defer resp.Body.Close()
	var decoded map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.StatusCode, decoded
}

func TestConvertSubscriptionEgern(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	status, decoded := postSubscription(t, ts.URL+"/api/convert/subscription", map[string]interface{}{
		"target":    "egern",
		"urls":      []string{"https://example.com/sub1"},
		"groupType": "url-test",
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %v", status, decoded)
	}
	content, _ := decoded["content"].(string)
	if !strings.Contains(content, "https://example.com/sub1") {
		t.Fatalf("content missing subscription url:\n%s", content)
	}
}

func TestConvertSubscriptionRejectsSingbox(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	status, decoded := postSubscription(t, ts.URL+"/api/convert/subscription", map[string]interface{}{
		"target": "singbox",
		"urls":   []string{"https://example.com/sub1"},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %v", status, decoded)
	}
}

func TestSubscribeSubscriptionEgern(t *testing.T) {
	ts := httptest.NewServer(NewServer(app.NewService()).Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/subscribe/subscription?target=egern&url=https%3A%2F%2Fexample.com%2Fsub1")
	if err != nil {
		t.Fatalf("GET error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	buf := new(strings.Builder)
	chunk := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
		}
		if err != nil {
			break
		}
	}
	if !strings.Contains(buf.String(), "https://example.com/sub1") {
		t.Fatalf("subscription body missing url:\n%s", buf.String())
	}
}
