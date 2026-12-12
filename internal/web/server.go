// Package web provides the embedded local web UI and conversion API.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
	"clash-nexus/internal/app"
)

const (
	maxInputBytes = 5 * 1024 * 1024
	subscribeTTL  = 10 * time.Minute
)

//go:embed static/*
var staticFS embed.FS

// Server wires the conversion service into HTTP handlers.
type Server struct {
	service        *app.Service
	client         *http.Client
	subscribeCache map[string]cachedSubscription
	cacheMu        sync.Mutex
}

type cachedSubscription struct {
	result    app.Result
	expiresAt time.Time
}

// NewServer creates a local web/API server.
func NewServer(service *app.Service) *Server {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("redirected to unsupported URL scheme")
			}
			return nil
		},
	}
	if service != nil {
		service.SetClashFetcher(clash.NewDefaultFetcher(client, ""))
	}
	return &Server{
		service:        service,
		subscribeCache: map[string]cachedSubscription{},
		client:         client,
	}
}

// Handler returns all web and API routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("GET /api/targets", s.targets)
	mux.HandleFunc("POST /api/convert", s.convertJSON)
	mux.HandleFunc("POST /api/convert/file", s.convertFile)
	mux.HandleFunc("GET /api/subscribe", s.subscribe)
	mux.HandleFunc("GET /api/subscribe/nodes", s.subscribeNodes)
	mux.HandleFunc("GET /api/subscribe/rules", s.subscribeRules)
	mux.HandleFunc("POST /api/convert/subscription", s.convertSubscription)
	mux.HandleFunc("GET /api/subscribe/subscription", s.subscribeSubscription)
	mux.Handle("GET /static/", http.FileServer(http.FS(staticFS)))
	return mux
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	http.ServeFileFS(w, r, staticFS, "static/index.html")
}

func (s *Server) targets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"targets": s.service.Targets()})
}

type convertRequest struct {
	Source               string `json:"source"`
	Target               string `json:"target"`
	YAML                 string `json:"yaml"`
	URL                  string `json:"url"`
	BaseYAML             string `json:"baseYaml"`
	Part                 string `json:"part"`
	Policy               string `json:"policy"`
	QXFinalProxyChain    bool   `json:"qxFinalProxyChain"`
	ExpandProxyProviders bool   `json:"expandProxyProviders"`
	UseRemoteProviders   bool   `json:"useRemoteProviders"`
}

func (s *Server) convertJSON(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxInputBytes)
	defer r.Body.Close()

	var req convertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "request body must be JSON")
		return
	}

	data, err := s.requestData(req)
	if err != nil {
		writeAppError(w, err)
		return
	}
	options := optionsFromRequest(req)
	if req.UseRemoteProviders {
		if strings.TrimSpace(req.URL) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "useRemoteProviders requires a remote url")
			return
		}
		options.RemoteProviders = buildRemoteProviderOptions(r, req.Source, req.Target, strings.TrimSpace(req.URL), options)
	}
	s.writeConversionPart(w, req.Source, req.Target, req.Part, req.Policy, data, options)
}

func (s *Server) convertFile(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxInputBytes)
	defer r.Body.Close()

	if err := r.ParseMultipartForm(maxInputBytes); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "file upload is invalid or too large")
		return
	}
	target := strings.TrimSpace(r.FormValue("target"))
	source := strings.TrimSpace(r.FormValue("source"))
	options := optionsFromValues(r.Form)
	if baseText := strings.TrimSpace(r.FormValue("baseYaml")); baseText != "" {
		options.EgernBase = []byte(r.FormValue("baseYaml"))
	}
	if baseFile, _, err := r.FormFile("base"); err == nil {
		defer baseFile.Close()
		baseData, err := io.ReadAll(io.LimitReader(baseFile, maxInputBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "failed to read base file")
			return
		}
		if len(baseData) > maxInputBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "base must be 5 MiB or smaller")
			return
		}
		if len(bytes.TrimSpace(baseData)) > 0 {
			options.EgernBase = baseData
		}
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "file is required")
		return
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxInputBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read uploaded file")
		return
	}
	if len(data) > maxInputBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "input must be 5 MiB or smaller")
		return
	}
	s.writeConversionPart(w, source, target, r.FormValue("part"), r.FormValue("policy"), data, options)
}

type subscriptionConvertRequest struct {
	Target    string   `json:"target"`
	URLs      []string `json:"urls"`
	GroupType string   `json:"groupType"`
	GroupName string   `json:"groupName"`
}

func (s *Server) convertSubscription(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxInputBytes)
	defer r.Body.Close()

	var req subscriptionConvertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "request body must be JSON")
		return
	}
	result, err := s.service.ConvertSubscription(req.Target, req.URLs, req.GroupType, req.GroupName)
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"target":    result.Target,
		"filename":  result.Filename,
		"extension": result.Extension,
		"content":   string(result.Content),
		"warnings":  result.Warnings,
	})
}

func subscriptionURLsFromValues(values url.Values) []string {
	var urls []string
	for _, chunk := range values["url"] {
		urls = append(urls, strings.Split(chunk, ",")...)
	}
	for _, chunk := range values["urls"] {
		urls = append(urls, strings.Split(chunk, ",")...)
	}
	return urls
}

func (s *Server) subscribeSubscription(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	urls := subscriptionURLsFromValues(r.URL.Query())
	groupType := strings.TrimSpace(r.URL.Query().Get("type"))
	if groupType == "" {
		groupType = strings.TrimSpace(r.URL.Query().Get("group_type"))
	}

	cacheKey := "subscription\x00" + target + "\x00" + strings.Join(urls, ",") + "\x00" + groupType
	if result, ok := s.getCachedSubscription(cacheKey); ok {
		w.Header().Set("X-Clash-Nexus-Cache", "HIT")
		writeSubscription(w, result)
		return
	}

	result, err := s.service.ConvertSubscription(target, urls, groupType, "")
	if err != nil {
		writeAppError(w, err)
		return
	}
	s.setCachedSubscription(cacheKey, result)

	w.Header().Set("X-Clash-Nexus-Cache", "MISS")
	writeSubscription(w, result)
}

func (s *Server) subscribe(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "target is required")
		return
	}
	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "url is required")
		return
	}
	options := optionsFromValues(r.URL.Query())
	if parseBool(r.URL.Query().Get("use_remote_providers")) {
		options.RemoteProviders = buildRemoteProviderOptions(r, source, target, rawURL, options)
	}

	cacheKey := source + "\x00" + target + "\x00" + rawURL + "\x00" + optionsCacheKey(options)
	if result, ok := s.getCachedSubscription(cacheKey); ok {
		w.Header().Set("X-Clash-Nexus-Cache", "HIT")
		writeSubscription(w, result)
		return
	}

	data, err := s.fetchRemote(rawURL)
	if err != nil {
		writeAppError(w, err)
		return
	}
	var result app.Result
	if source == "" || strings.EqualFold(source, "clash") {
		result, err = s.service.ConvertBytesWithOptions(target, data, options)
	} else {
		result, err = s.service.ConvertBytesFromWithOptions(source, target, data, options)
	}
	if err != nil {
		writeAppError(w, err)
		return
	}
	s.setCachedSubscription(cacheKey, result)

	w.Header().Set("X-Clash-Nexus-Cache", "MISS")
	writeSubscription(w, result)
}

func (s *Server) subscribeNodes(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "target is required")
		return
	}
	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "url is required")
		return
	}
	options := optionsFromValues(r.URL.Query())

	cacheKey := "nodes\x00" + source + "\x00" + target + "\x00" + rawURL + "\x00" + optionsCacheKey(options)
	if result, ok := s.getCachedSubscription(cacheKey); ok {
		w.Header().Set("X-Clash-Nexus-Cache", "HIT")
		writeSubscription(w, result)
		return
	}

	data, err := s.fetchRemote(rawURL)
	if err != nil {
		writeAppError(w, err)
		return
	}
	result, err := s.service.ConvertNodesFrom(source, target, data, options)
	if err != nil {
		writeAppError(w, err)
		return
	}
	s.setCachedSubscription(cacheKey, result)

	w.Header().Set("X-Clash-Nexus-Cache", "MISS")
	writeSubscription(w, result)
}

func (s *Server) subscribeRules(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	policy := strings.TrimSpace(r.URL.Query().Get("policy"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "target is required")
		return
	}
	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "url is required")
		return
	}
	options := optionsFromValues(r.URL.Query())

	cacheKey := "rules\x00" + source + "\x00" + target + "\x00" + rawURL + "\x00" + policy + "\x00" + optionsCacheKey(options)
	if result, ok := s.getCachedSubscription(cacheKey); ok {
		w.Header().Set("X-Clash-Nexus-Cache", "HIT")
		writeSubscription(w, result)
		return
	}

	data, err := s.fetchRemote(rawURL)
	if err != nil {
		writeAppError(w, err)
		return
	}
	result, err := s.service.ConvertRulesFrom(source, target, data, policy, options)
	if err != nil {
		writeAppError(w, err)
		return
	}
	s.setCachedSubscription(cacheKey, result)

	w.Header().Set("X-Clash-Nexus-Cache", "MISS")
	writeSubscription(w, result)
}

func (s *Server) getCachedSubscription(key string) (app.Result, bool) {
	now := time.Now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	cached, ok := s.subscribeCache[key]
	if !ok {
		return app.Result{}, false
	}
	if now.After(cached.expiresAt) {
		delete(s.subscribeCache, key)
		return app.Result{}, false
	}
	return cached.result, true
}

func (s *Server) setCachedSubscription(key string, result app.Result) {
	// A provider failure can still produce a partial config. Retry on the next
	// subscription request rather than retaining missing nodes for the full TTL.
	if len(result.Warnings) > 0 {
		return
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.subscribeCache[key] = cachedSubscription{
		result:    result,
		expiresAt: time.Now().Add(subscribeTTL),
	}
}

func writeSubscription(w http.ResponseWriter, result app.Result) {
	w.Header().Set("X-Clash-Nexus-Warning-Count", strconv.Itoa(len(result.Warnings)))
	switch result.Extension {
	case ".yaml", ".yml":
		w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
	case ".json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", `inline; filename="`+result.Filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result.Content)
}

func (s *Server) requestData(req convertRequest) ([]byte, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, httpError{status: http.StatusBadRequest, code: "bad_request", message: "target is required"}
	}
	yamlText := strings.TrimSpace(req.YAML)
	rawURL := strings.TrimSpace(req.URL)
	switch {
	case yamlText != "" && rawURL != "":
		return nil, httpError{status: http.StatusBadRequest, code: "bad_request", message: "provide either yaml or url, not both"}
	case yamlText != "":
		if len([]byte(req.YAML)) > maxInputBytes {
			return nil, httpError{status: http.StatusRequestEntityTooLarge, code: "too_large", message: "input must be 5 MiB or smaller"}
		}
		return []byte(req.YAML), nil
	case rawURL != "":
		return s.fetchRemote(rawURL)
	default:
		return nil, httpError{status: http.StatusBadRequest, code: "bad_request", message: "yaml or url is required"}
	}
}

func (s *Server) fetchRemote(raw string) ([]byte, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, httpError{status: http.StatusBadRequest, code: "bad_url", message: "url is invalid"}
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, httpError{status: http.StatusBadRequest, code: "bad_url", message: "url must use http or https"}
	}

	req, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, httpError{status: http.StatusBadRequest, code: "bad_url", message: "url is invalid"}
	}
	req.Header.Set("User-Agent", "clash-nexus/1.0")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, httpError{status: http.StatusBadGateway, code: "fetch_failed", message: fmt.Sprintf("failed to fetch url: %v", err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, httpError{status: http.StatusBadGateway, code: "fetch_failed", message: fmt.Sprintf("url returned HTTP %d", resp.StatusCode)}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxInputBytes+1))
	if err != nil {
		return nil, httpError{status: http.StatusBadGateway, code: "fetch_failed", message: "failed to read url response"}
	}
	if len(data) > maxInputBytes {
		return nil, httpError{status: http.StatusRequestEntityTooLarge, code: "too_large", message: "remote input must be 5 MiB or smaller"}
	}
	return data, nil
}

func (s *Server) writeConversionPart(w http.ResponseWriter, source, target, part, policy string, data []byte, options converter.Options) {
	part = strings.ToLower(strings.TrimSpace(part))
	if part == "" && len(bytes.TrimSpace(options.EgernBase)) > 0 && !strings.EqualFold(strings.TrimSpace(target), "egern") {
		writeError(w, http.StatusBadRequest, "bad_request", "base is only supported for target egern")
		return
	}
	var result app.Result
	var err error
	switch part {
	case "nodes":
		result, err = s.service.ConvertNodesFrom(source, strings.TrimSpace(target), data, options)
	case "rules":
		result, err = s.service.ConvertRulesFrom(source, strings.TrimSpace(target), data, policy, options)
	case "", "full":
		if strings.TrimSpace(source) == "" || strings.EqualFold(strings.TrimSpace(source), "clash") {
			result, err = s.service.ConvertBytesWithOptions(strings.TrimSpace(target), data, options)
		} else {
			result, err = s.service.ConvertBytesFromWithOptions(source, strings.TrimSpace(target), data, options)
		}
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "part must be full, nodes, or rules")
		return
	}
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"target":    result.Target,
		"filename":  result.Filename,
		"extension": result.Extension,
		"content":   string(result.Content),
		"warnings":  result.Warnings,
		"policies":  result.Policies,
	})
}

func optionsFromRequest(req convertRequest) converter.Options {
	return converter.Options{
		QXFinalProxyChain:    req.QXFinalProxyChain,
		ExpandProxyProviders: req.ExpandProxyProviders,
		EgernBase:            []byte(req.BaseYAML),
	}
}

func optionsFromValues(values url.Values) converter.Options {
	return converter.Options{
		QXFinalProxyChain:    parseBool(values.Get("qx_final_proxy_chain")),
		ExpandProxyProviders: parseBool(values.Get("expand_proxy_providers")),
	}
}

func optionsCacheKey(options converter.Options) string {
	qx := "0"
	if options.QXFinalProxyChain {
		qx = "1"
	}
	expand := "0"
	if options.ExpandProxyProviders {
		expand = "1"
	}
	remote := "0"
	if options.RemoteProviders.Enabled {
		remote = "1&nodes=" + options.RemoteProviders.NodesURL
	}
	return "qx_final_proxy_chain=" + qx + "&expand_proxy_providers=" + expand + "&use_remote_providers=" + remote
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		if idx := strings.Index(proto, ","); idx != -1 {
			proto = strings.TrimSpace(proto[:idx])
		}
		scheme = proto
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		host = "127.0.0.1:8080"
	}
	return scheme + "://" + host
}

func buildRemoteProviderOptions(r *http.Request, source, target, rawURL string, options converter.Options) converter.RemoteProviderOptions {
	origin := requestOrigin(r)
	buildURL := func(path, policy string) string {
		u, _ := url.Parse(origin + path)
		q := u.Query()
		q.Set("target", strings.TrimSpace(target))
		if s := strings.TrimSpace(source); s != "" {
			q.Set("source", s)
		}
		q.Set("url", rawURL)
		if strings.EqualFold(strings.TrimSpace(target), "qx") && options.QXFinalProxyChain {
			q.Set("qx_final_proxy_chain", "1")
		}
		if options.ExpandProxyProviders || path == "/api/subscribe/nodes" {
			q.Set("expand_proxy_providers", "1")
		}
		if policy != "" {
			q.Set("policy", policy)
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	return converter.RemoteProviderOptions{
		Enabled:  true,
		NodesURL: buildURL("/api/subscribe/nodes", ""),
		RuleURLForPolicy: func(policy string) string {
			return buildURL("/api/subscribe/rules", policy)
		},
	}
}

func parseBool(raw string) bool {
	value, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && value
}

type httpError struct {
	status  int
	code    string
	message string
}

func (e httpError) Error() string { return e.message }

func writeAppError(w http.ResponseWriter, err error) {
	var hErr httpError
	if errors.As(err, &hErr) {
		writeError(w, hErr.status, hErr.code, hErr.message)
		return
	}
	switch {
	case errors.Is(err, app.ErrUnknownTarget):
		writeError(w, http.StatusBadRequest, "unknown_target", err.Error())
	case errors.Is(err, app.ErrUnknownSource), errors.Is(err, app.ErrInvalidLoon), errors.Is(err, app.ErrUnsupportedConversion):
		writeError(w, http.StatusBadRequest, "invalid_conversion", err.Error())
	case errors.Is(err, app.ErrInvalidSubscription):
		writeError(w, http.StatusBadRequest, "invalid_subscription", err.Error())
	case errors.Is(err, app.ErrInvalidYAML):
		writeError(w, http.StatusBadRequest, "invalid_yaml", err.Error())
	case errors.Is(err, app.ErrConvertFailed):
		writeError(w, http.StatusInternalServerError, "conversion_failed", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

func writeError(w http.ResponseWriter, status int, code string, message string) {
	writeJSON(w, status, map[string]interface{}{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ListenAndServe starts the local web server.
func ListenAndServe(addr string, service *app.Service) error {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("invalid addr %q: %w", addr, err)
	}
	return http.ListenAndServe(addr, NewServer(service).Handler())
}
