package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"clash-nexus/converter"
)

const sampleConfig = `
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

func TestConvertBytes(t *testing.T) {
	service := NewService()
	for _, target := range []string{"loon", "egern", "singbox"} {
		t.Run(target, func(t *testing.T) {
			result, err := service.ConvertBytes(target, []byte(sampleConfig))
			if err != nil {
				t.Fatalf("ConvertBytes() error = %v", err)
			}
			if result.Target != target {
				t.Fatalf("Target = %q, want %q", result.Target, target)
			}
			if len(result.Content) == 0 {
				t.Fatal("Content is empty")
			}
		})
	}
}

func TestConvertBytesStash(t *testing.T) {
	result, err := NewService().ConvertBytes("stash", []byte(sampleConfig))
	if err != nil {
		t.Fatalf("ConvertBytes() error = %v", err)
	}
	if result.Target != "stash" {
		t.Fatalf("Target = %q, want %q", result.Target, "stash")
	}
	if result.Extension != ".yaml" {
		t.Fatalf("Extension = %q, want %q", result.Extension, ".yaml")
	}
	if !strings.Contains(string(result.Content), "proxy-groups") {
		t.Fatalf("Content = %q, want proxy-groups", result.Content)
	}
}

func TestConvertBytesUnknownTarget(t *testing.T) {
	_, err := NewService().ConvertBytes("missing", []byte(sampleConfig))
	if !errors.Is(err, ErrUnknownTarget) {
		t.Fatalf("error = %v, want ErrUnknownTarget", err)
	}
}

func TestConvertBytesInvalidYAML(t *testing.T) {
	_, err := NewService().ConvertBytes("loon", []byte("proxies:\n  - ["))
	if !errors.Is(err, ErrInvalidYAML) {
		t.Fatalf("error = %v, want ErrInvalidYAML", err)
	}
}

func TestConvertBytesEmptyYAMLWarning(t *testing.T) {
	result, err := NewService().ConvertBytes("loon", nil)
	if err != nil {
		t.Fatalf("ConvertBytes() error = %v", err)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "empty YAML") {
		t.Fatalf("Warnings = %#v, want empty YAML warning", result.Warnings)
	}
}

func TestConvertLoonBytesToClash(t *testing.T) {
	result, err := NewService().ConvertBytesFrom("loon", "clash", []byte("[Rule]\nFINAL,DIRECT\n"))
	if err != nil {
		t.Fatalf("ConvertBytesFrom() error = %v", err)
	}
	if result.Target != "clash" || !strings.Contains(string(result.Content), "rules:") {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestConvertLoonHysteria2ToQX(t *testing.T) {
	const input = `[Proxy]
HY2 = Hysteria2,example.com,443,"auth=secret",sni=hy2.example.com,skip-cert-verify=true,salamander-password=mixed-secret,server-ports="443,20000:20100",hop-interval=30,download-bandwidth=100,udp=false
[Proxy Group]
Choose = select, HY2
[Rule]
FINAL,Choose
`
	result, err := NewService().ConvertBytesFrom("loon", "qx", []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", result.Warnings)
	}
	want := "hysteria2=example.com:443, password=auth=secret, port-hopping=443,20000-20100, port-hopping-interval=30, salamander-password=mixed-secret, download-bandwidth=100, tls-host=hy2.example.com, tls-verification=false, udp-relay=false, tag=HY2"
	for _, line := range []string{want, "static = Choose, HY2"} {
		if !strings.Contains(string(result.Content), line+"\n") {
			t.Errorf("missing line %q in:\n%s", line, result.Content)
		}
	}
}

func TestConvertClashGeckoHysteria2ToQX(t *testing.T) {
	const input = `
proxies:
  - name: HY2
    type: hysteria2
    server: "2001:db8::1"
    ports: "20000-20100, 443"
    hop-interval: "30"
    password: auth-secret
    obfs: gecko
    obfs-password: mixed-secret
`
	result, err := NewService().ConvertBytes("qx", []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", result.Warnings)
	}
	want := "hysteria2=[2001:db8::1]:20000, password=auth-secret, port-hopping=20000-20100,443, port-hopping-interval=30, gecko-password=mixed-secret, tls-verification=true, udp-relay=true, tag=HY2"
	if !strings.Contains(string(result.Content), want+"\n") {
		t.Fatalf("missing line %q in:\n%s", want, result.Content)
	}
}

type appMockFetcher struct {
	data []byte
}

func (m *appMockFetcher) Fetch(ctx context.Context, provider map[string]interface{}, basePath string) ([]byte, error) {
	return m.data, nil
}

func TestConvertClashWithExpandProxyProviders(t *testing.T) {
	mockSub := `
proxies:
  - name: ExpandedNode
    type: ss
    server: 1.2.3.4
    port: 443
`
	service := NewServiceWithFetcher(&appMockFetcher{data: []byte(mockSub)})
	config := `
proxy-providers:
  my-provider:
    type: http
    url: https://example.com/sub.yaml
proxy-groups:
  - name: PROXY
    type: select
    use:
      - my-provider
`
	res, err := service.ConvertBytesWithOptions("clash", []byte(config), converter.Options{
		ExpandProxyProviders: true,
	})
	if err != nil {
		t.Fatalf("ConvertBytesWithOptions error = %v", err)
	}
	out := string(res.Content)
	if strings.Contains(out, "proxy-providers:") {
		t.Fatalf("output should not contain proxy-providers: %s", out)
	}
	if !strings.Contains(out, "ExpandedNode") {
		t.Fatalf("output should contain ExpandedNode: %s", out)
	}
	if strings.Contains(out, "use:") {
		t.Fatalf("proxy-groups should not contain use: %s", out)
	}
}

func TestConvertExpandsProxyProvidersForEveryTarget(t *testing.T) {
	mockSub := `
proxies:
  - name: ExpandedNode
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pass
`
	config := `
proxy-providers:
  my-provider:
    type: http
    url: https://example.com/sub.yaml
proxy-groups:
  - name: PROXY
    type: select
    use:
      - my-provider
rules:
  - MATCH,PROXY
`
	for _, target := range []string{"clash", "loon", "egern", "qx", "singbox", "stash"} {
		t.Run(target, func(t *testing.T) {
			service := NewServiceWithFetcher(&appMockFetcher{data: []byte(mockSub)})
			res, err := service.ConvertBytesWithOptions(target, []byte(config), converter.Options{
				ExpandProxyProviders: true,
			})
			if err != nil {
				t.Fatalf("ConvertBytesWithOptions(%s) error = %v", target, err)
			}
			out := string(res.Content)
			if strings.Contains(out, "https://example.com/sub.yaml") {
				t.Fatalf("%s output should not reference the provider subscription: %s", target, out)
			}
			if strings.Contains(out, "proxy-providers") {
				t.Fatalf("%s output should not contain proxy-providers: %s", target, out)
			}
			if !strings.Contains(out, "ExpandedNode") {
				t.Fatalf("%s output should contain ExpandedNode: %s", target, out)
			}
		})
	}
}

func TestConvertLoonUsesSafeExpandedNamePrefix(t *testing.T) {
	mockSub := `
proxies:
  - name: Shared
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pass
`
	config := `
proxies:
  - name: Shared
    type: ss
    server: 5.6.7.8
    port: 443
    cipher: aes-128-gcm
    password: pass
proxy-providers:
  my-provider:
    type: http
    url: https://example.com/sub.yaml
proxy-groups:
  - name: PROXY
    type: select
    use:
      - my-provider
rules:
  - MATCH,PROXY
`
	service := NewServiceWithFetcher(&appMockFetcher{data: []byte(mockSub)})
	res, err := service.ConvertBytesWithOptions("loon", []byte(config), converter.Options{
		ExpandProxyProviders: true,
	})
	if err != nil {
		t.Fatalf("ConvertBytesWithOptions error = %v", err)
	}
	out := string(res.Content)
	if !strings.Contains(out, "my-provider - Shared") {
		t.Fatalf("loon output should use a plain provider prefix: %s", out)
	}
	if strings.Contains(out, "[my-provider] Shared") {
		t.Fatalf("loon output should not use a bracketed provider prefix: %s", out)
	}
}
