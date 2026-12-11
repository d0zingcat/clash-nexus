package app

import (
	"errors"
	"strings"
	"testing"
)

func TestConvertSubscriptionEgernPassthrough(t *testing.T) {
	service := NewService()
	result, err := service.ConvertSubscription("egern",
		[]string{"https://example.com/sub1", "https://example.com/sub2"}, "url-test", "")
	if err != nil {
		t.Fatalf("ConvertSubscription() error = %v", err)
	}
	content := string(result.Content)
	for _, sub := range []string{"https://example.com/sub1", "https://example.com/sub2"} {
		if !strings.Contains(content, sub) {
			t.Fatalf("content missing subscription url %q:\n%s", sub, content)
		}
	}
	if !strings.Contains(content, "订阅优选") {
		t.Fatalf("content missing default group name:\n%s", content)
	}
	if !strings.Contains(content, "auto_test") {
		t.Fatalf("url-test should map to Egern auto_test:\n%s", content)
	}
}

func TestConvertSubscriptionLoonPassthrough(t *testing.T) {
	service := NewService()
	result, err := service.ConvertSubscription("loon",
		[]string{"https://example.com/sub"}, "select", "")
	if err != nil {
		t.Fatalf("ConvertSubscription() error = %v", err)
	}
	content := string(result.Content)
	if !strings.Contains(content, "[Remote Proxy]") {
		t.Fatalf("loon output missing [Remote Proxy]:\n%s", content)
	}
	if !strings.Contains(content, "https://example.com/sub") {
		t.Fatalf("loon output missing subscription url:\n%s", content)
	}
}

func TestConvertSubscriptionDefaultsType(t *testing.T) {
	service := NewService()
	result, err := service.ConvertSubscription("clash",
		[]string{"https://example.com/sub"}, "", "")
	if err != nil {
		t.Fatalf("ConvertSubscription() error = %v", err)
	}
	if !strings.Contains(string(result.Content), "url-test") {
		t.Fatalf("empty type should default to url-test:\n%s", result.Content)
	}
}

func TestConvertSubscriptionRejectsSingbox(t *testing.T) {
	_, err := NewService().ConvertSubscription("singbox",
		[]string{"https://example.com/sub"}, "url-test", "")
	if !errors.Is(err, ErrUnsupportedConversion) {
		t.Fatalf("error = %v, want ErrUnsupportedConversion", err)
	}
}

func TestConvertSubscriptionRejectsBadURL(t *testing.T) {
	_, err := NewService().ConvertSubscription("egern",
		[]string{"ftp://example.com/sub"}, "url-test", "")
	if !errors.Is(err, ErrInvalidSubscription) {
		t.Fatalf("bad scheme: error = %v, want ErrInvalidSubscription", err)
	}
	if _, err := NewService().ConvertSubscription("egern", nil, "url-test", ""); !errors.Is(err, ErrInvalidSubscription) {
		t.Fatalf("empty urls: error = %v, want ErrInvalidSubscription", err)
	}
	if _, err := NewService().ConvertSubscription("egern",
		[]string{"https://example.com/sub"}, "smart", ""); !errors.Is(err, ErrInvalidSubscription) {
		t.Fatalf("bad type: error = %v, want ErrInvalidSubscription", err)
	}
}
