// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package pack

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
			bomb[i].body = strings.Repeat(strings.Repeat(" ", 1023)+"\n", 32<<10)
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

func change(t *testing.T, in **Input, f func(string) string) {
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

func TestPackOfBadSource(t *testing.T) {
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
		"\x1b'\"\\": `$'\x1b\'"\\'`, "\u202e": `$'\xe2\x80\xae'`, "\x1bfg1": `$'\x1b\x66g1'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// A shell without a UTF-8 locale, as in most containers, must get the same
// bytes: bash leaves \u202e in $'...' as it is there.
func TestShellQuoteInAnyLocale(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	for _, in := range []string{"a\nb", "it's", "caf\u00e9", "caf\u00e9\n1", "a\u202eb", "\U000e0001", "\x1bfa1\\'\"x"} {
		for _, locale := range []string{"C", "C.UTF-8"} {
			cmd := exec.Command(bash, "-c", "printf %s "+shellQuote(in))
			cmd.Env = append(os.Environ(), "LC_ALL="+locale)
			if got, err := cmd.Output(); err != nil || string(got) != in {
				t.Errorf("LC_ALL=%s, %s: got %q, want %q, %v", locale, shellQuote(in), got, in, err)
			}
		}
	}
}

func TestReportTables(t *testing.T) {
	o := source(t, nil)
	change(t, &o.Evidence[0], func(s string) string {
		for _, f := range []string{`"rule":"last","severity":"info"`, `"rule":"first","severity":"critical"`, `"rule":"` + strings.Repeat("x", maxWord+1) + `","severity":"medium"`} {
			s += `{"type":"finding","finding":{"time":"2026-03-02T00:00:00Z","tenant_id":"t","agent_id":"a",` + f + "}}\n"
		}
		return s
	})
	_, b := build(t, o)
	report := body(t, b, reportName)
	at := 0
	for _, sev := range severities {
		i := strings.Index(report[at:], `<tr><td colspan="2">`+sev+`</td><td class="n">1</td></tr>`)
		if i < 0 {
			t.Fatalf("%s is missing or not in order", sev)
		}
		at += i
	}
	for _, want := range []string{`<td colspan="2">execute_tool</td><td class="n">`, `<td colspan="2">class-a</td><td class="n">`, `<td colspan="2">timeout</td><td class="n">`,
		`<td>read</td><td class="n">`, "<td>first</td>", `<td class="id">` + strings.Repeat("x", maxWord+1) + "</td>"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report does not have %s", want)
		}
	}
	if strings.Contains(report, `<td></td><td class="n">`) {
		t.Error("an empty column")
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
	if len(rows) != 2 || rows[0].ID != "old" || rows[0].Status != "MISMATCH: the file is not the one in use; a later record of this version has another digest" || rows[1].ID != "new" || rows[1].Status != "match" {
		t.Fatalf("%+v", rows)
	}
}

// joined accepts the signatures of all its verifiers.
type joined []cryptosuite.Verifier

func (j joined) KeyIDs() []string {
	var out []string
	for _, v := range j {
		out = append(out, v.KeyIDs()...)
	}
	return out
}

func (j joined) Verify(ctx context.Context, p cryptosuite.Purpose, digest string, sig cryptosuite.Signature) error {
	err := cryptosuite.ErrNotApproved
	for _, v := range j {
		if err = v.Verify(ctx, p, digest, sig); err == nil {
			return nil
		}
	}
	return err
}

// Whoever holds only the key of the pack removes the signatures of the
// records. They must not get a good result from somebody who has both keys.
func TestStrippedRecordSignatures(t *testing.T) {
	recordKey, recordV := newKey(t)
	packKey, packV := newKey(t)
	both := joined{recordV, packV}
	o := source(t, recordKey)
	o.Signer, o.Verifier = packKey, recordV
	_, good := build(t, o)
	if rep, info := check(t, good, both); rep.Result != evidence.Verified || info.RecordsUnsigned || !rep.SignaturesChecked {
		t.Fatalf("%+v %+v", info, rep)
	}

	// The logs of source are the same without a key, but for the signatures.
	o = source(t, nil)
	o.Signer = packKey
	_, stripped := build(t, o)
	if rep, info := check(t, stripped, both); rep.Result != evidence.Tampered || info.Signature != "valid" || info.RecordsUnsigned {
		t.Errorf("both keys: %s %+v", rep.Result, info)
	}
	if rep, info := check(t, stripped, packV); rep.Result != evidence.Verified || !info.RecordsUnsigned || rep.SignaturesChecked {
		t.Errorf("only the key of the pack: %s %+v", rep.Result, info)
	}
}

func TestReportAsksForRecordKey(t *testing.T) {
	recordKey, recordV := newKey(t)
	packKey, _ := newKey(t)
	for name, tc := range map[string]struct {
		records cryptosuite.Signer
		v       cryptosuite.Verifier
		keys    int
		says    bool
	}{
		"not checked": {recordKey, nil, 2, true},
		"checked":     {recordKey, recordV, 2, false},
		"not signed":  {nil, nil, 1, false},
	} {
		o := source(t, tc.records)
		o.Signer, o.Verifier = packKey, tc.v
		_, b := build(t, o)
		report := body(t, b, reportName)
		cmd := regexp.MustCompile("ailogmon verify -pack [^<]*").FindString(report)
		if strings.Count(cmd, "-public-key FILE") != tc.keys || strings.Contains(report, "no key was given to check them") != tc.says {
			t.Errorf("%s: %s", name, cmd)
		}
	}
}

func TestCheckLayout(t *testing.T) {
	_, b := build(t, source(t, nil))
	entries := unzip(t, b)
	// zipped writes the entries again, after a change by fn.
	zipped := func(fn func(z *zip.Writer, i int, h *zip.FileHeader)) []byte {
		var out bytes.Buffer
		z := zip.NewWriter(&out)
		for i, e := range entries {
			h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
			fn(z, i, h)
			w, err := z.CreateHeader(h)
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
		return out.Bytes()
	}
	if rep, _ := check(t, zipped(func(*zip.Writer, int, *zip.FileHeader) {}), nil); rep.Result != evidence.Verified {
		t.Fatalf("unchanged: %+v", rep.Issues)
	}
	le := binary.LittleEndian
	// insert puts data at a place and corrects all offsets after it, so that
	// the central directory is right and does not show the data.
	insert := func(at int, data []byte) []byte {
		out := append(append(bytes.Clone(b[:at]), data...), b[at:]...)
		end := len(out) - endLen
		dir := int(le.Uint32(out[end+16:])) + len(data)
		le.PutUint32(out[end+16:], uint32(dir))
		for p := dir; p < end; p += 46 + int(le.Uint16(out[p+28:])) {
			if off := le.Uint32(out[p+42:]); int(off) >= at {
				le.PutUint32(out[p+42:], off+uint32(len(data)))
			}
		}
		return out
	}
	hidden := []byte("PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	hidden = le.AppendUint32(hidden, crc32.ChecksumIEEE([]byte("forged")))
	hidden = append(hidden, "\x06\x00\x00\x00\x06\x00\x00\x00\x0b\x00\x00\x00report.htmlforged"...)
	second := bytes.Index(b[1:], []byte("PK\x03\x04")) + 1
	directory := int(le.Uint32(b[len(b)-endLen+16:]))
	renamed := bytes.Replace(b, []byte("report.html"), []byte("resort.html"), 1) // the local one comes first
	endComment := append(bytes.Clone(b), "note"...)
	le.PutUint16(endComment[len(b)-2:], 4)

	// The same directory again after other data, with an end record that is
	// right for it. The files before are as Write wrote them.
	again := func(directory []byte) []byte {
		out := append(bytes.Clone(b), "hidden"...)
		start := len(out)
		end := bytes.Clone(b[len(b)-endLen:])
		le.PutUint32(end[12:], uint32(len(directory)))
		le.PutUint32(end[16:], uint32(start))
		return append(append(out, directory...), end...)
	}
	entriesAt := b[directory : len(b)-endLen]
	firstEnd := 46 + int(le.Uint16(entriesAt[28:]))
	// field returns the directory with more data after its first entry, whose
	// length is in the two bytes at.
	field := func(at int, data string) []byte {
		out := append(append(bytes.Clone(entriesAt[:firstEnd]), data...), entriesAt[firstEnd:]...)
		le.PutUint16(out[at:], uint16(len(data)))
		return out
	}
	// Go before 1.27 reads 64-bit records if the size of the directory is
	// 65535. They point to the first directory.
	wide := append(bytes.Clone(b), make([]byte, 1<<16)...)
	end64 := len(wide)
	wide = append(wide, "PK\x06\x06\x2c\x00\x00\x00\x00\x00\x00\x00\x2d\x00\x2d\x00\x00\x00\x00\x00\x00\x00\x00\x00"...)
	for _, n := range []int{len(entries), len(entries), len(entriesAt), directory} {
		wide = le.AppendUint64(wide, uint64(n))
	}
	wide = le.AppendUint64(append(wide, "PK\x06\x07\x00\x00\x00\x00"...), uint64(end64))
	wide = append(wide, "\x01\x00\x00\x00PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00"...)
	wide = append(le.AppendUint32(wide, uint32(len(wide)-16-65535)), 0, 0)

	// Refused before the entries are read: their number has no limit there.
	if _, err := openZip(bytes.NewReader(wide), int64(len(wide))); !errors.Is(err, errLayout) {
		t.Errorf("64-bit records: %v", err)
	}

	// The first entry as a raw one, with data after the end of the compressed one.
	var trailing bytes.Buffer
	z := zip.NewWriter(&trailing)
	for i, e := range entries {
		var data bytes.Buffer
		fw, err := flate.NewWriter(&data, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(fw, e.body); err != nil {
			t.Fatal(err)
		}
		if err := fw.Close(); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			data.WriteString("hidden")
		}
		w, err := z.CreateRaw(&zip.FileHeader{Name: e.name, Method: zip.Deflate, Flags: 8, CreatorVersion: 20, ReaderVersion: 20, CRC32: crc32.ChecksumIEEE([]byte(e.body)),
			CompressedSize64: uint64(data.Len()), UncompressedSize64: uint64(len(e.body))})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}

	for name, changed := range map[string][]byte{
		"prefix":                  append([]byte("#!/bin/sh\n"), b...),
		"prefix, right offsets":   insert(0, []byte("#!/bin/sh\n")),
		"hidden first report":     insert(0, hidden),
		"hidden report":           insert(second, hidden),
		"hidden last report":      insert(directory, hidden),
		"other local name":        renamed,
		"comment":                 endComment,
		"data after the end":      append(bytes.Clone(b), "note"...),
		"data after deflate":      trailing.Bytes(),
		"second directory":        again(entriesAt),
		"second with extra field": again(field(30, "xx\x01\x00!")),
		"second with comment":     again(field(32, "note")),
		"64-bit records":          wide,
		"data beside directory":   insertBeforeEnd(b, []byte("note")),
		"comment of an entry":     zipped(func(_ *zip.Writer, i int, h *zip.FileHeader) { h.Comment = strings.Repeat("x", i%2) }),
		"extra field":             zipped(func(_ *zip.Writer, i int, h *zip.FileHeader) { h.Extra = []byte("xx\x01\x00!")[:5*(i%2)] }),
		"time":                    zipped(func(_ *zip.Writer, _ int, h *zip.FileHeader) { h.Modified = day }),
		"attributes":              zipped(func(_ *zip.Writer, _ int, h *zip.FileHeader) { h.ExternalAttrs = 1 }),
		"not compressed":          zipped(func(_ *zip.Writer, _ int, h *zip.FileHeader) { h.Method = zip.Store }),
		"comment of the zip file": zipped(func(z *zip.Writer, _ int, _ *zip.FileHeader) { _ = z.SetComment("note") }),
	} {
		rep, _ := check(t, changed, nil)
		if rep.Result != evidence.Tampered || !strings.Contains(fmt.Sprint(rep.Issues), errLayout.Error()) {
			t.Errorf("%s: %s %+v", name, rep.Result, rep.Issues)
		}
	}

	// More entries than the end record says are not even listed.
	many := rezip(t, make([]entry, maxEntries*3))
	le.PutUint16(many[len(many)-endLen+10:], 1)
	if _, err := openZip(bytes.NewReader(many), int64(len(many))); err != errLayout {
		t.Error(err)
	}
}

// insertBeforeEnd puts data after the last entry of the central directory.
func insertBeforeEnd(b, data []byte) []byte {
	at := len(b) - endLen
	out := append(append(bytes.Clone(b[:at]), data...), b[at:]...)
	size := out[at+len(data)+12:]
	binary.LittleEndian.PutUint32(size, binary.LittleEndian.Uint32(size)+uint32(len(data)))
	return out
}

func TestTooManyLines(t *testing.T) {
	_, b := build(t, source(t, nil))
	entries := unzip(t, b)
	for i := range entries {
		if entries[i].name == evidenceName {
			entries[i].body = strings.Repeat("\n", maxLines+1)
		}
	}
	// This makes the zip file large enough for the limit of the ratio.
	noise := make([]byte, 100<<10)
	for i := range noise {
		noise[i] = byte(rand.Uint32())
	}
	big := rezip(t, append(entries, entry{"noise", string(noise)}))
	if _, _, err := Check(bytes.NewReader(big), int64(len(big)), nil, evidence.DefaultMaxLine); err == nil || !strings.Contains(err.Error(), "lines") {
		t.Fatal(err)
	}
	l := sizeLimit(3)
	if _, err := l.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("d")); err != errTooLarge {
		t.Fatal(err)
	}
}

func TestReportCountsLeftFindings(t *testing.T) {
	o := source(t, nil)
	change(t, &o.Evidence[0], func(s string) string {
		hash := ""
		for l := range strings.Lines(s) {
			var e struct{ Event event.Event }
			if json.Unmarshal([]byte(l), &e) == nil && e.Event.EventID == "b-1" {
				hash = e.Event.Hash
			}
		}
		if hash == "" {
			t.Fatal("no event of agent b")
		}
		return s + `{"type":"finding","finding":{"time":"2026-03-02T00:00:00Z","tenant_id":"t","agent_id":"a","summary":"stray","event_hash":"` + hash + `"}}` + "\n"
	})
	_, b := build(t, o)
	if report := body(t, b, reportName); !strings.Contains(report, "Left out: 1 findings that name this agent") || strings.Contains(report, "stray") {
		t.Error("the report does not count the finding")
	}
}
