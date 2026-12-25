// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package pack

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/ocsf"
	"github.com/AILogMon/ailogmon/internal/output"
	"github.com/AILogMon/ailogmon/internal/profile"
)

const nasty = `<script>alert(1)</script>"'><img src=x onerror=alert(2)>{{.M}}` + "\u202e\x1b[2J"

var day = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (cryptosuite.Signer, cryptosuite.Verifier) {
	t.Helper()
	priv, pub, err := cryptosuite.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := cryptosuite.ParseSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	v, err := cryptosuite.ParseVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

// source writes a log with one session of agents a and b for each of three
// days, closed at 0:00, and a decision log.
func source(t *testing.T, signer cryptosuite.Signer) Options {
	t.Helper()
	dir := t.TempDir()
	var buf bytes.Buffer
	out := output.New(&buf)
	out.Events = true
	chain := evidence.NewChain()
	chain.EventsWritten, chain.Signer = true, signer
	for d := range 3 {
		at := day.AddDate(0, 0, d)
		for _, agent := range []string{"a", "b"} {
			tool, sess := nasty, fmt.Sprintf("%s-%d", agent, d)
			if agent == "b" {
				tool = "secret-tool-of-b"
			}
			e := event.Event{TenantID: "t", AgentID: agent, SessionID: sess, EventID: sess, Operation: "execute_tool", ToolName: tool,
				ResourceAction: "read", ResourceURI: "https://" + agent + ".example/", DataClass: "class-" + agent, Outcome: "error", ErrorType: "timeout",
				ReceivedAt: at.Add(-time.Hour), Args: map[string]string{"arg-of-" + agent: "1"}}
			if err := chain.Append(&e); err != nil {
				t.Fatal(err)
			}
			out.Event(e)
			f := detect.Finding{ID: sess, Time: at, Rule: "rule-of-" + agent, Severity: detect.SevHigh, Summary: tool, TenantID: "t", AgentID: agent, SessionID: sess, EventHash: e.Hash}
			out.OCSF = !out.OCSF
			out.Finding(f)
			if _, err := chain.CloseSession("t", agent, sess, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := chain.Flush(out); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "d.jsonl")
	log, err := evidence.OpenDecisionLog(logPath, signer)
	if err != nil {
		t.Fatal(err)
	}
	profiles := []*profile.Profile{
		{Agent: profile.Agent{ID: "a", Version: "1"}, Content: []byte("one")},
		{Agent: profile.Agent{ID: "a", Version: "2"}, Content: []byte("two")},
		{Agent: profile.Agent{ID: "a", Version: "3"}, Content: []byte("three")},
		{Agent: profile.Agent{ID: "b", Version: "1"}, Content: []byte("other agent")},
	}
	for _, d := range []evidence.Decision{
		{Time: day, Action: evidence.ActionProfileInUse, AgentVersion: "1", ProfileDigest: cryptosuite.Sum([]byte("one"))},
		{Time: day, Action: evidence.ActionProfileInUse, AgentVersion: "2", ProfileDigest: cryptosuite.Sum([]byte("changed"))},
		{Time: day, Action: evidence.ActionBaselineApprove, By: "early approver", Reason: "r", Items: []string{"tool=x"}},
		{Time: day.AddDate(0, 0, 1), Action: evidence.ActionBaselineApprove, By: nasty, Reason: nasty, Items: make([]string, maxRows+7)},
	} {
		d.TenantID, d.AgentID, d.OSAccount = "t", "a", "uid 1"
		if err := log.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(dir, "e.jsonl")
	if err := os.WriteFile(evPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{Tool: "test", Created: day, Scope: evidence.Scope{TenantID: "t", AgentID: "a", From: day.AddDate(0, 0, 1), To: day.AddDate(0, 0, 2)},
		Evidence: []*Input{input(t, evPath)}, DecisionLog: input(t, logPath), Profiles: profiles}
}

func input(t *testing.T, path string) *Input {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return &Input{Name: filepath.Base(path), File: f}
}

func build(t *testing.T, o Options) (*Pack, []byte) {
	t.Helper()
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := p.Write(&b); err != nil {
		t.Fatal(err)
	}
	return p, b.Bytes()
}

type entry struct{ name, body string }

func unzip(t *testing.T, b []byte) []entry {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out []entry
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, entry{f.Name, string(body)})
	}
	return out
}

func rezip(t *testing.T, entries []entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, e := range entries {
		w, err := z.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func check(t *testing.T, b []byte, v cryptosuite.Verifier) (*evidence.Report, *Info) {
	t.Helper()
	rep, info, err := Check(bytes.NewReader(b), int64(len(b)), v, evidence.DefaultMaxLine)
	if err != nil {
		t.Fatal(err)
	}
	return rep, info
}

func body(t *testing.T, b []byte, name string) string {
	t.Helper()
	for _, e := range unzip(t, b) {
		if e.name == name {
			return e.body
		}
	}
	t.Fatalf("no %s", name)
	return ""
}

func TestPack(t *testing.T) {
	signer, v := newKey(t)
	o := source(t, signer)
	o.Signer, o.Verifier = signer, v
	p, b := build(t, o)
	if p.Source.Result != evidence.Verified {
		t.Fatalf("%+v", p.Source.Issues)
	}
	if rep, info := check(t, b, v); rep.Result != evidence.Verified || info.Signature != "valid" || !rep.SignaturesChecked || rep.Events != 1 || rep.Anchors != 6 {
		t.Fatalf("%+v %+v", info, rep)
	}
	if rep, info := check(t, b, nil); rep.Result != evidence.Verified || info.Signature != "not checked" {
		t.Fatalf("%+v %+v", info, rep)
	}

	// Only the session that closed on the second day, and only of agent a.
	ev := body(t, b, evidenceName)
	if strings.Count(ev, "\n") != 8 || !strings.Contains(ev, `"event_id":"a-1"`) {
		t.Errorf("evidence:\n%s", ev)
	}
	source, err := os.ReadFile(o.Evidence[0].File.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.SplitAfter(ev, "\n") {
		if !bytes.Contains(source, []byte(l)) {
			t.Errorf("not an original line: %s", l)
		}
	}
	for _, e := range unzip(t, b) {
		for _, secret := range []string{"secret-tool-of-b", "rule-of-b", "arg-of-b", "b.example", "class-b", "other agent"} {
			if strings.Contains(e.body, secret) && !strings.Contains(secret, " ") || e.body == "other agent" {
				t.Errorf("%s has %q of another agent", e.name, secret)
			}
		}
	}
	log, err := os.ReadFile(o.DecisionLog.File.Name())
	if err != nil || body(t, b, decisionsName) != string(log) {
		t.Error("the decision log is not the original", err)
	}

	report := body(t, b, reportName)
	for _, bad := range []string{"<script", "<img", "onerror=alert(2)>", "\u202e", "\x1b", "http-equiv=\"refresh", "src=\"", "href=", "early approver"} {
		if strings.Contains(report, bad) {
			t.Errorf("the report has %q", bad)
		}
	}
	for _, want := range []string{"<strong>VERIFIED</strong>", "default-src &#39;none&#39;", "&lt;script&gt;", "profiles/1.json match", "profiles/2.json MISMATCH", "profiles/3.json not recorded",
		"The first 200 of 207 are shown", "1 sessions closed in the period, with 1 events", "timeout", "https://a.example/", "class-a", "the session anchors of all agents", "the whole decision log",
		"-from 2026-03-02T00:00:00Z -to 2026-03-03T00:00:00Z evidence.jsonl", "newest anchors of each log"} {
		if !strings.Contains(report, want) && !strings.Contains(report, strings.ReplaceAll(want, "&#39;", "'")) {
			t.Errorf("the report does not say %q", want)
		}
	}
	if strings.Index(report, "VERIFIED</strong>") > strings.Index(report, "<table>") {
		t.Error("the result is not first")
	}
}

func TestCheckFindsChanges(t *testing.T) {
	signer, v := newKey(t)
	_, other := newKey(t)
	o := source(t, signer)
	o.Signer, o.Verifier = signer, v
	_, b := build(t, o)
	entries := unzip(t, b)
	bad := func(name string, entries []entry, v cryptosuite.Verifier) {
		t.Helper()
		if rep, _ := check(t, rezip(t, entries), v); rep.Result != evidence.Tampered {
			t.Errorf("%s: %s", name, rep.Result)
		}
	}
	if rep, _ := check(t, rezip(t, entries), v); rep.Result != evidence.Verified {
		t.Fatalf("unchanged: %+v", rep.Issues)
	}
	for i, e := range entries {
		var keys = []cryptosuite.Verifier{v, nil}
		mod := append([]entry{}, entries...)
		at := len(e.body) / 2
		mod[i].body = e.body[:at] + string(rune(e.body[at]^1)) + e.body[at+1:]
		if e.name == signatureName {
			keys = keys[:1] // without a key nobody can see that a signature is wrong
		}
		for _, k := range keys {
			bad("changed "+e.name, mod, k)
		}
		mod[i].body = e.body + "\n"
		bad("longer "+e.name, mod, nil)
		bad("without "+e.name, append(append([]entry{}, entries[:i]...), entries[i+1:]...), nil)
		bad("twice "+e.name, append(append([]entry{}, entries...), e), nil)
	}
	for _, name := range []string{"extra.txt", "../evidence.jsonl", "/etc/passwd", "profiles/", "profiles/9.json", "profiles/../report.html"} {
		bad("extra "+name, append(append([]entry{}, entries...), entry{name, ""}), nil)
	}
	bad("other key", entries, other)

	// Whoever computes the manifest again is only found by the signature.
	forge := func(change func(*Manifest)) []entry {
		var m Manifest
		if err := json.Unmarshal([]byte(body(t, b, manifestName)), &m); err != nil {
			t.Fatal(err)
		}
		var err error
		change(&m)
		if m.Digest, err = m.digest(); err != nil {
			t.Fatal(err)
		}
		raw, err := m.encode()
		if err != nil {
			t.Fatal(err)
		}
		out := append([]entry{}, entries...)
		for i := range out {
			if out[i].name == manifestName {
				out[i].body = string(raw)
			}
		}
		return out
	}
	forged := forge(func(m *Manifest) { m.Tool = "x" })
	bad("forged manifest", forged, v)
	if rep, _ := check(t, rezip(t, forged), nil); rep.Result != evidence.Verified || !strings.Contains(strings.Join(rep.Limits, " "), "compute the manifest again") {
		t.Errorf("the limit is not stated: %+v", rep)
	}
	unsigned := forge(func(m *Manifest) { m.SignedBy, m.SignedRecords = "", 0 })
	if rep, info := check(t, rezip(t, unsigned[:len(unsigned)-1]), v); rep.Result != evidence.Incomplete || info.Signature != "none" || !rep.SignaturesChecked {
		t.Errorf("stripped signature: %s %+v", rep.Result, info)
	}
	bad("unknown result", forge(func(m *Manifest) { m.Result = "FINE" }), nil)
	bad("no report", forge(func(m *Manifest) { m.Files = m.Files[:1] }), nil)
	newer := rezip(t, forge(func(m *Manifest) { m.Format = 2 }))
	if _, _, err := Check(bytes.NewReader(newer), int64(len(newer)), nil, evidence.DefaultMaxLine); err == nil {
		t.Error("accepted an unknown format")
	}
}

// A signed pack of evidence that is not signed can still be checked.
func TestSignedPackOfUnsignedEvidence(t *testing.T) {
	signer, v := newKey(t)
	o := source(t, nil)
	o.Signer = signer
	_, b := build(t, o)
	if rep, info := check(t, b, v); rep.Result != evidence.Verified || info.Signature != "valid" || rep.SignaturesChecked {
		t.Fatalf("%+v %+v", info, rep)
	}
}

func TestCheckIsBounded(t *testing.T) {
	many := make([]entry, maxEntries+1)
	for i := range many {
		many[i].name = fmt.Sprint(i)
	}
	_, b := build(t, source(t, nil))
	bomb := unzip(t, b)
	for i := range bomb {
		if bomb[i].name == evidenceName {
			bomb[i].body = strings.Repeat("\n", 32<<20)
		}
	}
	for name, z := range map[string][]byte{"entries": rezip(t, many), "bomb": rezip(t, bomb), "not a zip": []byte("PK"), "cut": b[:len(b)-30]} {
		if _, _, err := Check(bytes.NewReader(z), int64(len(z)), nil, evidence.DefaultMaxLine); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	big := rezip(t, []entry{{manifestName, strings.Repeat(" ", maxSmall+1)}})
	if rep, info := check(t, big, nil); rep.Result != evidence.Tampered || info.Manifest != nil {
		t.Errorf("large manifest: %+v", rep)
	}
}

func TestPackOfBadSource(t *testing.T) {
	change := func(t *testing.T, in **Input, f func(string) string) {
		t.Helper()
		b, err := os.ReadFile((*in).File.Name())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "changed.jsonl")
		if err := os.WriteFile(path, []byte(f(string(b))), 0o600); err != nil {
			t.Fatal(err)
		}
		*in = input(t, path)
	}
	for name, tc := range map[string]struct {
		change func(string) string
		want   evidence.Status
		says   string
	}{
		"own event":   {func(s string) string { return strings.Replace(s, "https://a.example/", "https://x.example/", 3) }, evidence.Tampered, "content does not match its hash"},
		"other agent": {func(s string) string { return strings.Replace(s, "secret-tool-of-b", "x", 1) }, evidence.Tampered, "0 are listed below for this agent, and 1 are about other agents"},
		"open session": {func(s string) string {
			c := evidence.NewChain()
			e := event.Event{TenantID: "t", AgentID: "a", SessionID: "open", EventID: "o", ReceivedAt: day.AddDate(0, 0, 1)}
			if err := c.Append(&e); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			return s + `{"type":"event","event":` + string(b) + "}\n"
		}, evidence.Incomplete, "Left out: 1 events and 0 findings of 1 sessions"},
		"not JSON": {func(s string) string { return "x\n" + s }, evidence.Unreadable, "could not be read"},
	} {
		o := source(t, nil)
		change(t, &o.Evidence[0], tc.change)
		p, b := build(t, o)
		report := body(t, b, reportName)
		if p.Source.Result != tc.want || !strings.Contains(report, "<strong>"+string(tc.want)+"</strong>") || !strings.Contains(report, tc.says) {
			t.Errorf("%s: %s\n%s", name, p.Source.Result, report)
		}
		if strings.Contains(report, "secret-tool-of-b") {
			t.Errorf("%s: the report has a tool of another agent", name)
		}
		if rep, _ := check(t, b, nil); rep.Result != tc.want {
			t.Errorf("%s: the pack is %s", name, rep.Result)
		}
	}
}

func TestNothingToPack(t *testing.T) {
	for name, change := range map[string]func(*Options){
		"agent":        func(o *Options) { o.Scope.AgentID = "none" },
		"tenant":       func(o *Options) { o.Scope.TenantID = "none" },
		"period":       func(o *Options) { o.Scope.From, o.Scope.To = day.AddDate(1, 0, 0), time.Time{} },
		"swapped logs": func(o *Options) { o.DecisionLog, o.Evidence[0] = o.Evidence[0], o.DecisionLog },
		"only decisions as evidence": func(o *Options) {
			o.Evidence, o.DecisionLog = append(o.Evidence, o.DecisionLog), nil
		},
	} {
		o := source(t, nil)
		change(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSourceChangedWhilePacking(t *testing.T) {
	o := source(t, nil)
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	path := o.Evidence[0].File.Name()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[0] = ' '
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Write(io.Discard); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal(err)
	}
}

func TestOCSFFinding(t *testing.T) {
	a := newActivity()
	b, err := json.Marshal(ocsf.FromFinding(detect.Finding{Time: day, Rule: "r", Class: "M1", Severity: detect.SevInfo, SessionID: "s"}))
	if err != nil {
		t.Fatal(err)
	}
	a.line(b)
	if f := a.Findings().Rows[0]; f.Rule != "r" || f.Class != "M1" || f.Severity != "info" || f.SessionID != "s" || !f.Time.Equal(day) {
		t.Fatalf("%+v", f)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"a": "'a'", "a b;$(x)`y`": "'a b;$(x)`y`'", "it's": `'it'\''s'`, `a\x"`: `'a\x"'`,
		"\x1b'\"": `$'\x1b\'\"'`, "\u202e": `$'\u202e'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestProfileRows(t *testing.T) {
	use := func(at time.Time, content string) evidence.Decision {
		return evidence.Decision{Action: evidence.ActionProfileInUse, Time: at, AgentVersion: "1", ProfileID: content, ProfileDigest: cryptosuite.Sum([]byte(content))}
	}
	p := &Pack{Options: Options{Scope: evidence.Scope{AgentID: "a", From: day, To: day.AddDate(0, 0, 2)},
		Profiles: []*profile.Profile{{Agent: profile.Agent{ID: "a", Version: "1"}, Content: []byte("new")}}},
		decisions: []evidence.Decision{use(day.Add(-2), "older"), use(day.Add(-1), "old"), use(day, "new"), use(day.AddDate(0, 0, 2), "later")}}
	rows := p.profileRows()
	if len(rows) != 2 || rows[0].ID != "old" || rows[0].Status != "replaced by a later record" || rows[1].ID != "new" || rows[1].Status != "match" {
		t.Fatalf("%+v", rows)
	}
}
