// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package readapi

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/output"
)

const arn = "arn:aws:bedrock-agentcore:ap-southeast-1:111122223333:runtime/claims"

var testKey = strings.Repeat("k", 32)

// fixture writes an evidence file as serve does, and serves it.
type fixture struct {
	t     *testing.T
	path  string
	out   *os.File
	w     *output.Writer
	chain *evidence.Chain
	n     int
	srv   *Server
	fol   *follower
	br    *bufio.Reader
}

func newFixture(t *testing.T, change func(*Config)) *fixture {
	t.Helper()
	x := &fixture{t: t, path: filepath.Join(t.TempDir(), "evidence.jsonl"), chain: evidence.NewChain()}
	x.create()
	x.chain.EventsWritten = true
	cfg := Config{Tenant: "acme", Key: testKey, Evidence: []string{x.path}, MaxBytes: 1 << 20, MaxCheckBytes: 1 << 20, CheckEvery: time.Hour}
	if change != nil {
		change(&cfg)
	}
	var err error
	if x.srv, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	x.fol = &follower{store: x.srv.store, path: x.path}
	x.br = bufio.NewReaderSize(nil, 4096)
	return x
}

func (x *fixture) create() {
	x.t.Helper()
	f, err := os.OpenFile(x.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		x.t.Fatal(err)
	}
	x.t.Cleanup(func() { f.Close() })
	x.out, x.w = f, output.New(f)
	x.w.Events = true
}

func at(n int) time.Time { return time.Unix(1_765_000_000+int64(n), 0).UTC() }

// add writes an event and, with a severity, its finding.
func (x *fixture) add(tenant, agent, session string, sev detect.Severity) event.Event {
	x.t.Helper()
	x.n++
	e := event.Event{TenantID: tenant, AgentID: agent, SessionID: session, AgentVersion: "1", Platform: event.PlatformSDK, TraceID: "t",
		EventID: fmt.Sprintf("%s/%d", tenant, x.n), End: at(x.n), ReceivedAt: at(x.n), ObjectiveText: "<" + tenant + " objective>"}
	if err := x.chain.Append(&e); err != nil {
		x.t.Fatal(err)
	}
	x.w.Event(e)
	if sev != "" {
		x.w.Finding(detect.Finding{ID: fmt.Sprint(x.n), Time: at(x.n), Rule: "rule-" + string(sev), Kind: "violation", Class: "M4", Severity: sev,
			Summary: tenant + " summary", TenantID: tenant, Platform: "sdk", AgentID: agent, AgentVersion: "1", SessionID: session,
			ProfileID: "p", VersionResolved: true, EventID: e.EventID, EventHash: e.Hash})
	}
	return e
}

func (x *fixture) write(s string) {
	x.t.Helper()
	if _, err := x.out.WriteString(s); err != nil {
		x.t.Fatal(err)
	}
}

func (x *fixture) poll() { x.fol.poll(context.Background(), x.br) }

func (x *fixture) do(method, target, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	x.srv.ServeHTTP(rec, req)
	return rec
}

func (x *fixture) get(target string, into any) {
	x.t.Helper()
	rec := x.do("GET", target, testKey)
	if rec.Code != 200 {
		x.t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
		x.t.Fatal(err)
	}
}

func (x *fixture) page(target string) Page {
	x.t.Helper()
	var p Page
	x.get(target, &p)
	return p
}

// ids returns the finding IDs of a page.
func ids(t *testing.T, p Page) string {
	t.Helper()
	var out []string
	for _, b := range p.Data {
		var f detect.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		out = append(out, f.ID)
	}
	return strings.Join(out, " ")
}

func TestAccess(t *testing.T) {
	x := newFixture(t, nil)
	x.add("acme", "a", "s", detect.SevHigh)
	x.poll()
	x.srv.check(context.Background())
	for path := range routes {
		for _, key := range []string{"", "wrong", testKey + "x", testKey[1:]} {
			rec := x.do("GET", path, key)
			if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" || rec.Body.String() != `{"error":"unauthorized"}`+"\n" {
				t.Errorf("%s with key %q: %d %s", path, key, rec.Code, rec.Body)
			}
		}
		for _, m := range []string{"HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
			if rec := x.do(m, path, testKey); rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
				t.Errorf("%s %s: %d", m, path, rec.Code)
			}
		}
	}
	// The key must be in the header, and with the scheme.
	req := httptest.NewRequest("GET", "/v1/agents?key="+testKey, nil)
	req.Header.Set("Authorization", testKey)
	rec := httptest.NewRecorder()
	if x.srv.ServeHTTP(rec, req); rec.Code != 401 {
		t.Errorf("a key without its scheme: %d", rec.Code)
	}
	for target, want := range map[string]int{"/v1/other": 404, "/": 404, "/v1/agents/": 404, "/v1/findings": 200, "/v1/decisions": 404} {
		rec := x.do("GET", target, testKey)
		h := rec.Header()
		if rec.Code != want || h.Get("Content-Type") != "application/json" || h.Get("X-Content-Type-Options") != "nosniff" ||
			h.Get("Cache-Control") != "no-store" || h.Get("Access-Control-Allow-Origin") != "" || !json.Valid(rec.Body.Bytes()) {
			t.Errorf("%s: %d %v %s", target, rec.Code, h, rec.Body)
		}
	}
	if rec := x.do("GET", "/v1/other", ""); rec.Code != 401 {
		t.Errorf("an unknown path without a key: %d", rec.Code)
	}
	if rec := x.do("GET", "/healthz", ""); rec.Code != 200 || rec.Body.String() != `{"status":"ok"}`+"\n" {
		t.Errorf("healthz: %d %s", rec.Code, rec.Body)
	}
	if rec := x.do("POST", "/healthz", ""); rec.Code != 405 {
		t.Errorf("POST healthz: %d", rec.Code)
	}
}

func TestBadQueries(t *testing.T) {
	x := newFixture(t, nil)
	x.poll()
	for target, want := range map[string]int{
		"/v1/findings?severity=secretvalue":         400,
		"/v1/findings?limit=0":                      400,
		"/v1/findings?limit=1001":                   400,
		"/v1/findings?limit=secretvalue":            400,
		"/v1/findings?since=secretvalue":            400,
		"/v1/findings?until=secretvalue":            400,
		"/v1/findings?cursor=secretvalue":           400,
		"/v1/findings?secretvalue=1":                400,
		"/v1/findings?agent=a&agent=secretvalue":    400,
		"/v1/findings?agent=%zzsecretvalue":         400,
		"/v1/events":                                400,
		"/v1/events?since=2026-01-01T00:00:00Z":     400,
		"/v1/evidence?agent=secretvalue":            400,
		"/v1/agents?agent=secretvalue":              400,
		"/v1/evidence":                              503,
		"/v1/findings?agent=" + long("secretvalue"): 414,
	} {
		if rec := x.do("GET", target, testKey); rec.Code != want || strings.Contains(rec.Body.String(), "secretvalue") || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("%.60s: %d %s", target, rec.Code, rec.Body)
		}
	}
}

func long(s string) string { return strings.Repeat(s, maxQuery/len(s)+1) }

// Findings come in one shape, whichever format the file has.
func TestFindings(t *testing.T) {
	for _, asOCSF := range []bool{true, false} {
		x := newFixture(t, nil)
		x.w.OCSF = asOCSF
		x.add("acme", arn, "s1", detect.SevInfo)
		x.add("acme", arn, "s2", detect.SevMedium)
		x.add("acme", "b", "s1", detect.SevHigh)
		x.add("acme", arn, "s1", detect.SevCritical)
		x.poll()
		for q, want := range map[string]string{
			"":                              "4 3 2 1",
			"severity=high":                 "4 3",
			"agent=" + url.QueryEscape(arn): "4 2 1",
			"rule=rule-high":                "3",
			"session=s1&agent=b":            "3",
			"agent=":                        "",
			"since=" + at(2).Format(time.RFC3339) + "&until=" + at(4).Format(time.RFC3339): "3 2",
		} {
			if got := ids(t, x.page("/v1/findings?"+q)); got != want {
				t.Errorf("OCSF %v, %q: got %q, want %q", asOCSF, q, got, want)
			}
		}
		var f detect.Finding
		if err := json.Unmarshal(x.page("/v1/findings?limit=1").Data[0], &f); err != nil {
			t.Fatal(err)
		}
		hash := f.EventHash
		f.EventHash = ""
		want := detect.Finding{ID: "4", Time: at(4), Rule: "rule-critical", Kind: "violation", Class: "M4", Severity: detect.SevCritical,
			Summary: "acme summary", TenantID: "acme", Platform: "sdk", AgentID: arn, AgentVersion: "1", SessionID: "s1", ProfileID: "p",
			VersionResolved: true, EventID: "acme/4"}
		if f != want || !strings.HasPrefix(hash, "sha256:") {
			t.Errorf("OCSF %v:\n got %+v\nwant %+v", asOCSF, f, want)
		}
	}
}

func TestPaging(t *testing.T) {
	x := newFixture(t, nil)
	for i := range 7 {
		x.add("acme", fmt.Sprintf("a%d", i%4), "s", detect.SevHigh)
		x.add("other", "x", "s", detect.SevHigh)
	}
	x.poll()
	for route, want := range map[string]int{"/v1/findings?limit=3": 7, "/v1/events?session=s&limit=3": 7, "/v1/agents?limit=3": 4} {
		seen, cursor := map[string]bool{}, ""
		for range 4 {
			p := x.page(route + cursor)
			for _, b := range p.Data {
				if seen[string(b)] {
					t.Errorf("%s: twice: %s", route, b)
				}
				seen[string(b)] = true
			}
			if p.NextCursor == "" {
				break
			}
			if len(p.Data) != 3 {
				t.Errorf("%s: a page of %d", route, len(p.Data))
			}
			cursor = "&cursor=" + p.NextCursor
		}
		if len(seen) != want {
			t.Errorf("%s: %d records, want %d", route, len(seen), want)
		}
	}
	// New records do not disturb a reader in the middle.
	p := x.page("/v1/findings?limit=2")
	x.add("acme", "a", "s", detect.SevHigh)
	x.poll()
	if got := ids(t, x.page("/v1/findings?limit=2&cursor="+p.NextCursor)); got != "9 7" {
		t.Errorf("second page %q", got)
	}
}

func TestPageBytes(t *testing.T) {
	l := &list{}
	for i := range 3 {
		l.add(record{seq: uint64(i) + 1, body: make([]byte, maxPageBytes*2/3)}, maxPageBytes*3)
	}
	items, next, err := l.page("e", &query{limit: 10})
	if len(items) != 1 || next != "e.3" || err != nil {
		t.Fatalf("%d records, next %q, %v", len(items), next, err)
	}
}

func TestEventsAsStored(t *testing.T) {
	x := newFixture(t, nil)
	e := x.add("acme", arn, "s", "")
	x.add("acme", arn, "", "")
	x.poll()
	p := x.page("/v1/events?session=s&agent=" + url.QueryEscape(arn))
	if len(p.Data) != 1 {
		t.Fatalf("%d events", len(p.Data))
	}
	stored, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Data[0]) != string(stored) {
		t.Errorf("got  %s\nwant %s", p.Data[0], stored)
	}
	if p := x.page("/v1/events?session=trace:t"); len(p.Data) != 1 {
		t.Errorf("an event without a session is not found by its trace: %d", len(p.Data))
	}
}

// The answer has the bytes that the hash covers, also if the text had bytes
// that were not valid UTF-8. Text that is not as AILogMon writes it does not get out.
func TestEventBytes(t *testing.T) {
	x := newFixture(t, nil)
	// Whether AILogMon writes a bad byte as the escape depends on the Go
	// version it was built with, so the line is made here.
	b, err := json.Marshal(event.Event{TenantID: "acme", AgentID: "a", SessionID: "s", EventID: "1", PrevHash: "p", Hash: "h",
		ObjectiveText: "bad BYTE, good \uFFFD, text \\ufffd <&> \u2028"})
	if err != nil {
		t.Fatal(err)
	}
	stored := strings.Replace(string(b), "BYTE", `\ufffd`, 1)
	x.write(`{"type":"event","event":` + stored + "}\n")
	x.write(`{"type":"event","event":{"tenant_id":"other","tenant_id":"acme","agent_id":"a","session_id":"s2","secret":"\ufffd"}}` + "\n")
	x.poll()
	rec := x.do("GET", "/v1/events?session=s", testKey)
	var p Page
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || len(p.Data) != 1 {
		t.Fatal(err, len(p.Data))
	}
	if string(p.Data[0]) != stored {
		t.Errorf("got  %s\nwant %s", p.Data[0], stored)
	}
	if p := x.page("/v1/events?session=s2"); len(p.Data) != 1 || strings.Contains(string(p.Data[0]), "other") || strings.Contains(string(p.Data[0]), "secret") {
		t.Errorf("unknown text: %s", p.Data)
	}
}

func TestAgents(t *testing.T) {
	x := newFixture(t, nil)
	x.add("acme", arn, "s1", detect.SevHigh)
	x.add("acme", arn, "s2", detect.SevInfo)
	x.add("acme", "", "s3", "")
	x.add("other", "x", "s", detect.SevHigh)
	x.poll()
	p := x.page("/v1/agents")
	var a Agent
	if len(p.Data) != 2 {
		t.Fatalf("%d agents: %s", len(p.Data), p.Data)
	}
	if err := json.Unmarshal(p.Data[0], &a); err != nil {
		t.Fatal(err)
	}
	want := Agent{AgentID: arn, FirstSeen: at(1), LastSeen: at(2), Versions: []string{"1"}, Platforms: []string{"sdk"}, Sessions: 2, Events: 2,
		Findings: map[detect.Severity]int{"info": 1, "medium": 0, "high": 1, "critical": 0}}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("got %+v\nwant %+v", a, want)
	}
}

// Nothing about another tenant gets out, in counts or in the check.
func TestOneTenant(t *testing.T) {
	log := filepath.Join(t.TempDir(), "decisions.jsonl")
	dl, err := evidence.OpenDecisionLog(log, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()
	for i, tenant := range []string{"other", "acme", "other", "acme"} {
		if err := dl.Append(evidence.Decision{Time: at(i), TenantID: tenant, AgentID: "agent-of-" + tenant, Action: evidence.ActionBaselineApprove, By: tenant}); err != nil {
			t.Fatal(err)
		}
	}
	x := newFixture(t, func(c *Config) { c.DecisionLog = log })
	for _, tenant := range []string{"other", "acme", "other", "other"} {
		x.add(tenant, "agent-of-"+tenant, "s-"+tenant, detect.SevHigh)
	}
	if _, err := x.chain.CloseIdle(0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := x.chain.Flush(x.w); err != nil {
		t.Fatal(err)
	}
	x.poll()
	x.srv.check(context.Background())
	for _, target := range []string{"/v1/agents", "/v1/findings", "/v1/events?agent=agent-of-other", "/v1/events?agent=agent-of-acme", "/v1/decisions", "/v1/decisions?agent=agent-of-other", "/v1/evidence"} {
		rec := x.do("GET", target, testKey)
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "other\"") || strings.Contains(rec.Body.String(), "log_seq") {
			t.Errorf("%s: %d %s", target, rec.Code, rec.Body)
		}
	}
	var ev Evidence
	x.get("/v1/evidence", &ev)
	if ev.Result != evidence.Verified || ev.Events != 1 || ev.Anchors != 1 || ev.Findings != 1 || ev.UnmatchedFindings != 0 || ev.Decisions != 2 ||
		len(ev.IssueCounts) != 0 || len(ev.Limits) == 0 || time.Since(ev.CheckedAt) > time.Minute {
		t.Errorf("evidence: %+v", ev)
	}
	p := x.page("/v1/decisions?limit=1")
	if len(p.Data) != 1 || p.NextCursor == "" || p.CheckedAt.IsZero() || p.Source != nil {
		t.Fatalf("decisions: %+v", p)
	}
	if p = x.page("/v1/decisions?cursor=" + p.NextCursor); len(p.Data) != 1 || p.NextCursor != "" {
		t.Errorf("the second page of decisions: %+v", p)
	}
	// The result stays until the next check, and a changed record is then found.
	b, err := os.ReadFile(x.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(x.path, []byte(strings.Replace(string(b), "acme objective", "ACME objective", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var again Evidence
	if x.get("/v1/evidence", &again); !reflect.DeepEqual(again, ev) {
		t.Errorf("computed again on a request: %+v", again)
	}
	x.srv.check(context.Background())
	if x.get("/v1/evidence", &again); again.Result != evidence.Tampered || again.IssueCounts[evidence.Tampered] != 1 {
		t.Errorf("after a change: %+v", again)
	}
}

func TestCheckFails(t *testing.T) {
	log := filepath.Join(t.TempDir(), "decisions.jsonl")
	if err := os.WriteFile(log, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	x := newFixture(t, func(c *Config) { c.DecisionLog, c.MaxCheckBytes = log, 100 })
	x.add("acme", "a", "s", "")
	x.srv.check(context.Background())
	var ev Evidence
	if x.get("/v1/evidence", &ev); ev.Result != notChecked || !strings.Contains(ev.Reason, "larger than the limit") {
		t.Errorf("too large: %+v", ev)
	}
	if rec := x.do("GET", "/v1/decisions", testKey); rec.Code != 503 || strings.Contains(rec.Body.String(), log) {
		t.Errorf("a damaged decision log: %d %s", rec.Code, rec.Body)
	}
	if err := os.Remove(x.path); err != nil {
		t.Fatal(err)
	}
	x.srv.check(context.Background())
	if x.get("/v1/evidence", &ev); ev.Result != notChecked || ev.Reason != "a file could not be read" {
		t.Errorf("missing: %+v", ev)
	}
}

func TestDamagedLines(t *testing.T) {
	x := newFixture(t, nil)
	x.add("acme", "a", "s", detect.SevHigh)
	x.write("{\"type\":\"event\",\"ev\n\nnull\n")                                      // cut; blank; no record
	x.write(`{"type":"event","event":{"end":5}}` + "\n")                               // wrong type
	x.write(`{"type":"finding","finding":{"tenant_id":"acme","severity":"x"}}` + "\n") // unknown severity
	x.write(strings.Repeat("x", 10_000) + "\n")                                        // longer than the buffer
	x.write(`{"type":"finding","finding":{"tenant_id":"other","severity":"x"}}` + "\n")
	x.add("acme", "a", "s", detect.SevHigh)
	x.write(`{"type":"event",`)
	x.poll()
	p := x.page("/v1/findings")
	if got := ids(t, p); got != "2 1" || p.Source.SkippedLines != 5 || p.Source.UnfinishedLines != 1 || p.Source.Loading {
		t.Fatalf("findings %q, %+v", got, p.Source)
	}
	// The end of the line arrives later.
	x.write(`"event":{"tenant_id":"acme","agent_id":"late"}}` + "\n")
	x.poll()
	if p := x.page("/v1/events?agent=late"); len(p.Data) != 1 || p.Source.SkippedLines != 5 || p.Source.UnfinishedLines != 0 {
		t.Fatalf("%d events, %+v", len(p.Data), p.Source)
	}
	// A long line that arrives in parts counts once.
	for range 3 {
		x.write(strings.Repeat("y", 5000))
		x.poll()
	}
	x.write("\n")
	x.add("acme", "a", "s", detect.SevHigh)
	x.poll()
	if p := x.page("/v1/findings"); ids(t, p) != "3 2 1" || p.Source.SkippedLines != 6 {
		t.Fatalf("%s, %+v", ids(t, p), p.Source)
	}
}

func TestOldestDropped(t *testing.T) {
	x := newFixture(t, func(c *Config) { c.MaxBytes = 5000 })
	x.add("acme", "a", "s", detect.SevCritical)
	x.poll()
	if p := x.page("/v1/findings"); p.Source.OlderNotLoaded {
		t.Error("nothing was dropped yet")
	}
	for range 50 {
		x.add("acme", "a", "s", "")
	}
	x.poll()
	p := x.page("/v1/events?agent=a")
	if n := len(p.Data); n < 2 || n > 20 || !p.Source.OlderNotLoaded || !strings.Contains(string(p.Data[0]), "acme/51") {
		t.Errorf("%d events kept, %+v", n, p.Source)
	}
	// Many events do not push out findings.
	if p := x.page("/v1/findings"); ids(t, p) != "1" || p.Source.OlderNotLoaded {
		t.Errorf("findings: %s %+v", ids(t, p), p.Source)
	}
	if p := x.page("/v1/agents"); !p.Source.OlderNotLoaded {
		t.Error("agents do not say that records are missing")
	}
}

func TestFileTruncatedOrReplaced(t *testing.T) {
	for name, change := range map[string]func(x *fixture) error{
		"truncated": func(x *fixture) error { return os.Truncate(x.path, 0) },
		"truncated and grown": func(x *fixture) error {
			err := os.Truncate(x.path, 0)
			x.add("acme", strings.Repeat("long", 700), "s", "")
			return err
		},
		"replaced": func(x *fixture) error {
			err := os.Rename(x.path, x.path+".1")
			x.create()
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newFixture(t, nil)
			x.add("acme", "a", "s", detect.SevHigh)
			x.add("acme", "a", "s", detect.SevHigh)
			x.poll()
			cursor := x.page("/v1/findings?limit=1").NextCursor
			if err := change(x); err != nil {
				t.Fatal(err)
			}
			x.add("acme", "a", "s", detect.SevHigh)
			x.poll()
			x.poll()
			p := x.page("/v1/findings")
			if want := fmt.Sprint(x.n); ids(t, p) != want || p.Source.FileResets != 1 {
				t.Errorf("findings %q, want %q, %+v", ids(t, p), want, p.Source)
			}
			if rec := x.do("GET", "/v1/findings?cursor="+cursor, testKey); rec.Code != 400 {
				t.Errorf("an old cursor: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// When only the older file is replaced, its records stay older than those of
// the live file, in the answers and when memory is short.
func TestOlderFileReplaced(t *testing.T) {
	x := newFixture(t, nil)
	x.add("acme", "a", "s", detect.SevHigh)
	x.add("acme", "a", "s", detect.SevHigh)
	old := x.path + ".1"
	if err := os.Rename(x.path, old); err != nil {
		t.Fatal(err)
	}
	older, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	x.create()
	x.add("acme", "a", "s", detect.SevHigh)
	x.srv.store.files = make([]fileState, 2)
	fs := []*follower{{store: x.srv.store, path: old, file: 0}, {store: x.srv.store, path: x.path, file: 1}}
	poll := func() { pollAll(context.Background(), x.br, fs) }
	see := func(want string, resets, unavailable int) {
		t.Helper()
		if p := x.page("/v1/findings"); ids(t, p) != want || p.Source.FileResets != resets || p.Source.FilesUnavailable != unavailable {
			t.Errorf("findings %q, want %q, %+v", ids(t, p), want, p.Source)
		}
	}
	replace := func() {
		t.Helper()
		if err := os.WriteFile(old+".new", older, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(old+".new", old); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	see("3 2 1", 0, 0)
	replace()
	poll()
	see("3 2 1", 1, 0)
	poll()
	see("3 2 1", 1, 0)

	// The live file is away at that moment: it is read again when it is back.
	replace()
	if err := os.Rename(x.path, x.path+".x"); err != nil {
		t.Fatal(err)
	}
	poll()
	see("2 1 3", 2, 1)
	if err := os.Rename(x.path+".x", x.path); err != nil {
		t.Fatal(err)
	}
	poll()
	see("3 2 1", 2, 0)

	x.srv.store.limit = 1 // only the newest record fits
	replace()
	poll()
	see("3", 3, 0)
}

func TestFileUnavailable(t *testing.T) {
	x := newFixture(t, nil)
	x.add("acme", "a", "s", detect.SevHigh)
	x.poll()
	if err := os.Rename(x.path, x.path+".x"); err != nil {
		t.Fatal(err)
	}
	x.poll()
	if p := x.page("/v1/findings"); ids(t, p) != "1" || p.Source.FilesUnavailable != 1 {
		t.Errorf("away: %+v", p.Source)
	}
	if err := os.Rename(x.path+".x", x.path); err != nil {
		t.Fatal(err)
	}
	x.poll()
	if p := x.page("/v1/findings"); ids(t, p) != "1" || p.Source.FilesUnavailable != 0 || p.Source.FileResets != 0 {
		t.Errorf("back: %+v", p.Source)
	}
}

func TestNewRefuses(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "f")
	if err := os.WriteFile(good, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"no key":          {Tenant: "t", Evidence: []string{good}},
		"no tenant":       {Key: "k", Evidence: []string{good}},
		"no file":         {Key: "k", Tenant: "t"},
		"missing":         {Key: "k", Tenant: "t", Evidence: []string{good + "x"}},
		"directory":       {Key: "k", Tenant: "t", Evidence: []string{dir}},
		"no decision log": {Key: "k", Tenant: "t", Evidence: []string{good}, DecisionLog: good + "x"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConcurrentLimit(t *testing.T) {
	x := newFixture(t, nil)
	for range maxConcurrent {
		x.srv.slots <- struct{}{}
	}
	if rec := x.do("GET", "/v1/findings", testKey); rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
		t.Errorf("busy: %d", rec.Code)
	}
	if rec := x.do("GET", "/healthz", ""); rec.Code != 200 {
		t.Errorf("healthz while busy: %d", rec.Code)
	}
	<-x.srv.slots
	for range 3 { // the slot is given back
		if rec := x.do("GET", "/v1/findings", testKey); rec.Code != 200 {
			t.Errorf("free: %d", rec.Code)
		}
	}
}

// slowWriter is a client that does not read.
type slowWriter struct {
	*httptest.ResponseRecorder
	writing, resume chan struct{}
}

func (w slowWriter) Write(b []byte) (int, error) {
	w.writing <- struct{}{}
	<-w.resume
	return w.ResponseRecorder.Write(b)
}

func TestSlowReadersHoldSlots(t *testing.T) {
	x := newFixture(t, nil)
	x.poll()
	w := slowWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	for range maxConcurrent {
		go func() {
			req := httptest.NewRequest("GET", "/v1/findings", nil)
			req.Header.Set("Authorization", "Bearer "+testKey)
			own := w
			own.ResponseRecorder = httptest.NewRecorder()
			x.srv.ServeHTTP(own, req)
			done <- struct{}{}
		}()
	}
	for range maxConcurrent {
		<-w.writing
	}
	if rec := x.do("GET", "/v1/findings", testKey); rec.Code != 503 {
		t.Errorf("while all slots are being written: %d", rec.Code)
	}
	close(w.resume)
	for range maxConcurrent {
		<-done
	}
	if rec := x.do("GET", "/v1/findings", testKey); rec.Code != 200 || len(x.srv.slots) != 0 {
		t.Errorf("after the writes: %d, %d slots in use", rec.Code, len(x.srv.slots))
	}
}

func TestServerLimits(t *testing.T) {
	x := newFixture(t, nil)
	hs := x.srv.HTTPServer(nil)
	if hs.ReadHeaderTimeout <= 0 || hs.ReadTimeout <= 0 || hs.WriteTimeout <= 0 || hs.IdleTimeout <= 0 {
		t.Errorf("a timeout is not set: %+v", hs)
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = hs
	ts.Start()
	defer ts.Close()
	req, err := http.NewRequest("GET", ts.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Long", strings.Repeat("x", 2*maxHeader))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("a long header: %d", resp.StatusCode)
	}
}

// Run with -race: the file grows and is checked while clients read.
func TestReadWhileGrowing(t *testing.T) {
	x := newFixture(t, func(c *Config) { c.CheckEvery = time.Millisecond })
	ts := httptest.NewServer(x.srv)
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 3)
	go func() { x.srv.Follow(ctx); done <- struct{}{} }()
	go func() { x.srv.Check(ctx); done <- struct{}{} }()
	go func() {
		for i := 0; ctx.Err() == nil; i++ {
			for _, target := range []string{"/v1/agents", "/v1/findings", "/v1/events?session=s", "/v1/evidence"} {
				req, _ := http.NewRequest("GET", ts.URL+target, nil)
				req.Header.Set("Authorization", "Bearer "+testKey)
				resp, err := ts.Client().Do(req)
				if err != nil {
					t.Error(err)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
		done <- struct{}{}
	}()
	const n = 300
	for range n {
		x.add("acme", "a", "s", detect.SevHigh)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		p := x.page("/v1/findings?limit=1000")
		if len(p.Data) == n && p.Source.SkippedLines == 0 && p.Source.FileResets == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d findings, %+v", len(p.Data), p.Source)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	for range 3 {
		<-done
	}
}

// openapi.json must describe exactly the routes, parameters and fields.
func TestOpenAPI(t *testing.T) {
	x := newFixture(t, nil)
	var doc struct {
		Paths map[string]map[string]struct {
			Parameters []struct{ Name, In string }
		}
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct{ Description string }
			}
		}
	}
	x.get("/v1/openapi.json", &doc)
	paths := slices.Sorted(maps.Keys(doc.Paths))
	if want := slices.Sorted(maps.Keys(routes)); !slices.Equal(paths, append([]string{"/healthz"}, want...)) {
		t.Errorf("paths %q, routes %q", paths, want)
	}
	for path, methods := range doc.Paths {
		var names []string
		for _, p := range methods["get"].Parameters {
			names = append(names, p.Name)
		}
		if len(methods) != 1 || !slices.Equal(names, routes[path].params) {
			t.Errorf("%s: %d methods, parameters %q, want %q", path, len(methods), names, routes[path].params)
		}
	}
	for name, v := range map[string]any{"Finding": detect.Finding{}, "Event": event.Event{}, "Decision": evidence.Decision{}, "Agent": Agent{}, "Source": Source{}, "Evidence": Evidence{}} {
		var want []string
		for _, f := range reflect.VisibleFields(reflect.TypeOf(v)) {
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if tag != "" && tag != "-" && !(name == "Decision" && (tag == "log_seq" || tag == "prev_hash")) {
				want = append(want, tag)
			}
		}
		slices.Sort(want)
		if got := slices.Sorted(maps.Keys(doc.Components.Schemas[name].Properties)); !slices.Equal(got, want) {
			t.Errorf("%s: fields %q, want %q", name, got, want)
		}
	}
	for _, f := range []string{"Event.objective_text", "Event.tool_name", "Event.args", "Finding.summary", "Finding.agent_id", "Decision.items", "Agent.versions"} {
		schema, field, _ := strings.Cut(f, ".")
		if !strings.HasPrefix(doc.Components.Schemas[schema].Properties[field].Description, "UNTRUSTED") {
			t.Errorf("%s is not marked as untrusted", f)
		}
	}
}
