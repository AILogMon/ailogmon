// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package readapi answers read-only queries about the evidence files and the
// decision log over HTTP (docs/api.md).
package readapi

// SECURITY CONTEXT
// Entry Points  : HTTP requests; evidence files and a decision log, possibly altered
// Trust Boundary: requests until the key is checked; every byte of the files
// Data Sinks    : HTTP responses for one tenant; the log, which gets no file content
// Auth Required : Yes - a bearer key on all /v1 routes; /healthz has no data
// Sensitive Data: Yes - redacted events, findings, names of approvers; use TLS
// Known Risks   : text that monitored agents chose can hold instructions for the
//                 reader's own agent. It is marked in openapi.json, not removed
// Created       : 2026-12-25

import (
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/detect"
)

const (
	defaultLimit  = 100
	maxLimit      = 1000
	maxQuery      = 4096 // bytes
	maxHeader     = 16 << 10
	maxConcurrent = 16
)

//go:embed openapi.json
var openAPI []byte

// Config says what a Server serves.
type Config struct {
	Tenant      string // the only one whose records are returned
	Key         string // that clients present; not empty
	Evidence    []string
	DecisionLog string               // may be empty
	Verifier    cryptosuite.Verifier // may be nil
	MaxBytes    int                  // of events, and of findings, kept in memory
	// MaxCheckBytes is how much one check reads.
	MaxCheckBytes int64
	CheckEvery    time.Duration
}

// Server answers queries. Follow and Check must run to give it data.
type Server struct {
	cfg      Config
	store    *store
	slots    chan struct{}
	agentsMu sync.Mutex
}

// New fails if a file cannot be opened, for example after a typing error.
func New(cfg Config) (*Server, error) {
	if cfg.Key == "" || cfg.Tenant == "" || len(cfg.Evidence) == 0 {
		return nil, errors.New("a key, a tenant and an evidence file are required")
	}
	paths := cfg.Evidence
	if cfg.DecisionLog != "" {
		paths = append(paths[:len(paths):len(paths)], cfg.DecisionLog)
	}
	for _, path := range paths {
		f, _, err := openRegular(path)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", path, err)
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	return &Server{cfg: cfg, store: newStore(cfg.Tenant, cfg.MaxBytes, len(cfg.Evidence)), slots: make(chan struct{}, maxConcurrent)}, nil
}

// HTTPServer returns a server with all its limits set.
func (s *Server) HTTPServer(tlsCfg *tls.Config) *http.Server {
	return &http.Server{Handler: s, TLSConfig: tlsCfg, MaxHeaderBytes: maxHeader,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
}

// failure is an error for the client. Its text never holds input.
type failure struct {
	status int
	text   string
}

func (f failure) Error() string { return f.text }

type route struct {
	params []string // that it accepts
	get    func(*Server, *query) (any, error)
}

var routes = map[string]route{
	"/v1/agents":       {[]string{"limit", "cursor"}, (*Server).agents},
	"/v1/findings":     {[]string{"agent", "severity", "rule", "session", "since", "until", "limit", "cursor"}, (*Server).findings},
	"/v1/events":       {[]string{"agent", "session", "since", "until", "limit", "cursor"}, (*Server).events},
	"/v1/decisions":    {[]string{"agent", "limit", "cursor"}, (*Server).decisions},
	"/v1/evidence":     {nil, (*Server).evidence},
	"/v1/openapi.json": {nil, func(*Server, *query) (any, error) { return json.RawMessage(openAPI), nil }},
}

func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, release, err := s.answer(w.Header(), req)
	// [SECURE]: a slot is held until the answer is written, so that slow
	// readers cannot make the process keep more answers than there are slots.
	defer release()
	status := http.StatusOK
	var b []byte
	if err == nil {
		b, err = json.Marshal(body)
	}
	if err != nil {
		f := failure{http.StatusInternalServerError, "internal error"}
		_ = errors.As(err, &f)
		status = f.status
		b, _ = json.Marshal(map[string]string{"error": f.text})
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// The encoder escapes HTML characters also in records kept as they were.
	_ = json.NewEncoder(w).Encode(json.RawMessage(b))
}

// answer returns the body for a request. Call release once it is written.
func (s *Server) answer(h http.Header, req *http.Request) (body any, release func(), err error) {
	release = func() {}
	health := req.URL.Path == "/healthz"
	// [SECURE]: the key comes before anything else, also for unknown paths.
	key, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !health && (!ok || subtle.ConstantTimeCompare([]byte(key), []byte(s.cfg.Key)) != 1) {
		h.Set("WWW-Authenticate", "Bearer")
		return nil, release, failure{http.StatusUnauthorized, "unauthorized"}
	}
	r, ok := routes[req.URL.Path]
	if !health && !ok {
		return nil, release, failure{http.StatusNotFound, "not found"}
	}
	if req.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		return nil, release, failure{http.StatusMethodNotAllowed, "only GET is allowed"}
	}
	if health {
		return map[string]string{"status": "ok"}, release, nil
	}
	q, err := parseQuery(req.URL.RawQuery, r.params)
	if err != nil {
		return nil, release, err
	}
	select {
	case s.slots <- struct{}{}:
		release = func() { <-s.slots }
	default:
		h.Set("Retry-After", "1")
		return nil, release, failure{http.StatusServiceUnavailable, "too many requests at the same time"}
	}
	body, err = r.get(s, q)
	return body, release, err
}

// parseQuery refuses everything it does not know, so that a mistyped filter
// does not return more than was asked for.
func parseQuery(raw string, params []string) (*query, error) {
	if len(raw) > maxQuery {
		return nil, failure{http.StatusRequestURITooLong, fmt.Sprintf("the query is longer than %d bytes", maxQuery)}
	}
	bad := func(text string) (*query, error) { return nil, failure{http.StatusBadRequest, text} }
	values, err := url.ParseQuery(raw)
	if err != nil {
		return bad("the query is not valid")
	}
	q := &query{limit: defaultLimit}
	for name, v := range values {
		if !slices.Contains(params, name) {
			return bad("unknown parameter; this route accepts: " + strings.Join(params, ", "))
		}
		if len(v) != 1 {
			return bad(name + " is given more than once")
		}
		var err error
		switch name {
		case "agent":
			q.agent = &v[0]
		case "session":
			q.session = &v[0]
		case "rule":
			q.rule = &v[0]
		case "cursor":
			q.cursor = v[0]
		case "severity":
			if q.severity = slices.Index(severities, detect.Severity(v[0])); q.severity < 0 {
				return bad("severity must be info, medium, high or critical")
			}
		case "limit":
			if q.limit, err = strconv.Atoi(v[0]); err != nil || q.limit < 1 || q.limit > maxLimit {
				return bad(fmt.Sprintf("limit must be 1 to %d", maxLimit))
			}
		case "since":
			q.since, err = time.Parse(time.RFC3339, v[0])
		case "until":
			q.until, err = time.Parse(time.RFC3339, v[0])
		}
		if err != nil {
			return bad(name + " must be a time such as 2026-01-31T08:00:00Z")
		}
	}
	return q, nil
}

// Page is the answer of the routes that return a list.
type Page struct {
	Data       []json.RawMessage `json:"data"`
	NextCursor string            `json:"next_cursor,omitempty"` // empty on the last page
	Source     *Source           `json:"source,omitempty"`
	CheckedAt  time.Time         `json:"checked_at,omitzero"` // of decisions
}

func newPage(l *list, epoch string, q *query) (*Page, error) {
	items, next, err := l.page(epoch, q)
	if err != nil {
		return nil, failure{http.StatusBadRequest, err.Error()}
	}
	return &Page{Data: items, NextCursor: next}, nil
}

func (s *Server) records(l *list, q *query) (any, error) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	p, err := newPage(l, s.store.epoch, q)
	if err != nil {
		return nil, err
	}
	p.Source = s.store.source(l.dropped)
	return p, nil
}

func (s *Server) findings(q *query) (any, error) { return s.records(&s.store.findings, q) }

func (s *Server) events(q *query) (any, error) {
	if q.agent == nil && q.session == nil {
		return nil, failure{http.StatusBadRequest, "agent or session is required"}
	}
	return s.records(&s.store.events, q)
}

func (s *Server) agents(q *query) (any, error) {
	s.agentsMu.Lock() // one at a time: this reads every record
	defer s.agentsMu.Unlock()
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	l, err := s.store.agents()
	if err != nil {
		return nil, err
	}
	p, err := newPage(l, s.store.epoch, q)
	if err != nil {
		return nil, err
	}
	p.Source = s.store.source(s.store.events.dropped || s.store.findings.dropped)
	return p, nil
}

func (s *Server) decisions(q *query) (any, error) {
	if s.cfg.DecisionLog == "" {
		return nil, failure{http.StatusNotFound, "no decision log is configured"}
	}
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	if s.store.decisions == nil {
		return nil, failure{http.StatusServiceUnavailable, "the decision log is not read yet or did not pass its check"}
	}
	p, err := newPage(s.store.decisions, s.store.decisionsLog, q)
	if err != nil {
		return nil, err
	}
	p.CheckedAt = s.store.decisionsAt
	return p, nil
}

func (s *Server) evidence(*query) (any, error) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	if s.store.report == nil {
		return nil, failure{http.StatusServiceUnavailable, "the first check is not finished"}
	}
	return s.store.report, nil
}
