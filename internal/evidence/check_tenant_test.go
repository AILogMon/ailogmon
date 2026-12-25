// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
)

func TestCheckOneTenant(t *testing.T) {
	c := NewChain()
	c.EventsWritten = true
	var lines []string
	for i, tenant := range []string{"a", "b", "a", "b"} {
		e := event.Event{TenantID: tenant, AgentID: "agent-" + tenant, SessionID: string(rune('0' + i)), EventID: "e", ToolName: "tool-" + tenant}
		if err := c.Append(&e); err != nil {
			t.Fatal(err)
		}
		a, err := c.CloseSession(tenant, e.AgentID, e.SessionID, e.End)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, jsonLine(t, map[string]any{"type": "event", "event": e}),
			`{"type":"finding","finding":{"tenant_id":"`+tenant+`","event_hash":"`+e.Hash+`"}}`,
			`{"class_uid":2004,"metadata":{"tenant_uid":"`+tenant+`"},"unmapped":{"ailogmon.event_hash":"`+e.Hash+`"}}`,
			jsonLine(t, map[string]any{"type": "session_anchor", "anchor": a}))
	}
	check := func(tenant string, lines ...string) *Report {
		c := NewChecker()
		c.Tenant = tenant
		if err := c.Read("f", strings.NewReader(strings.Join(lines, "\n")+"\n")); err != nil {
			t.Fatal(err)
		}
		return c.Report()
	}
	rep := check("a", lines...)
	if rep.Result != Verified || rep.Events != 2 || rep.Anchors != 2 || rep.Findings != 4 || len(rep.Agents) != 1 || rep.Agents[0].TenantID != "a" || len(rep.Logs) != 1 {
		t.Errorf("%+v", rep)
	}
	if rep := check("c", lines...); rep.Events+rep.Anchors+rep.Findings+len(rep.Agents)+len(rep.Logs) != 0 || rep.Result != Incomplete {
		t.Errorf("a tenant without records: %+v", rep)
	}
	// Nobody can say whose a changed record was, so both hear of it. Only its
	// own tenant hears a name.
	changed := []string{strings.Replace(strings.Join(lines, "\n"), "tool-b", "TOOL-b", 1)}
	a, b := check("a", changed...), check("b", changed...)
	if a.Result != Tampered || len(a.Issues) != 1 || a.Issues[0].TenantID+a.Issues[0].AgentID+a.Issues[0].SessionID != "" || a.Issues[0].Line != 5 {
		t.Errorf("a: %s %+v", a.Result, a.Issues)
	}
	if b.Result != Tampered || len(b.Issues) != 1 || b.Issues[0].TenantID != "b" {
		t.Errorf("b: %s %+v", b.Result, b.Issues)
	}
	// What is only incomplete in another tenant is not this one's matter.
	open := event.Event{TenantID: "b", AgentID: "agent-b", SessionID: "open", EventID: "e"}
	if err := c.Append(&open); err != nil {
		t.Fatal(err)
	}
	live := append(slices.Clone(lines), jsonLine(t, map[string]any{"type": "event", "event": open}))
	if a, b := check("a", live...), check("b", live...); a.Result != Verified || b.Result != Incomplete {
		t.Errorf("an open session of b: a: %s, b: %s", a.Result, b.Result)
	}
	// The newest records of a are gone, and only the next anchor in the log,
	// of b, shows it. Both must hear of it, without a name.
	gap := append(append([]string{}, lines[:8]...), lines[12:]...)
	for _, tenant := range []string{"a", "b"} {
		rep := check(tenant, gap...)
		if rep.Result != Tampered || len(rep.Issues) != 1 || rep.Issues[0].TenantID != "" {
			t.Errorf("%s: %s %+v", tenant, rep.Result, rep.Issues)
		}
	}
}

func checkTenant(t *testing.T, tenant string, sc *Scope, publicKey []byte, files ...[]string) *Report {
	t.Helper()
	c := NewChecker()
	c.Tenant, c.Scope = tenant, sc
	if publicKey != nil {
		var err error
		if c.Verifier, err = cryptosuite.ParseVerifier(publicKey); err != nil {
			t.Fatal(err)
		}
	}
	for _, lines := range files {
		if err := c.Read("f", strings.NewReader(strings.Join(lines, "\n")+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	return c.Report()
}

func eventIn(t *testing.T, line string) event.Event {
	t.Helper()
	var env struct{ Event event.Event }
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatal(err)
	}
	return env.Event
}

// Another tenant's name on a record must not hide that it was changed.
func TestCheckTenantRelabelled(t *testing.T) {
	key, pub := newKey(t)
	evidence, decisions := logSample(t, key).lines, decisionLines(t, key)
	relabel := func(lines []string, which func(line string) bool) []string {
		out, n := slices.Clone(lines), 0
		for i, l := range out {
			if which(l) {
				out[i] = strings.Replace(l, `"tenant_id":"t"`, `"tenant_id":"other"`, 1)
				n++
			}
		}
		if n == 0 {
			t.Fatal("nothing was changed")
		}
		return out
	}
	isType := func(typ string) func(string) bool {
		return func(l string) bool { return strings.Contains(l, `"type":"`+typ+`"`) }
	}
	all := func(string) bool { return true }
	unsigned := func(lines []string) []string { // with a correct hash
		d := decisionOf(t, lines[2])
		d.TenantID, d.Signature = "other", nil
		return append(slices.Clone(lines[:2]), forgeDecision(t, d))
	}
	rehashed := func(lines []string) []string { // the last anchor, with a correct hash and the old signature
		a := anchorOf(t, lines[len(lines)-1])
		a.TenantID = "other"
		return append(slices.Clone(lines[:len(lines)-1]), rehash(t, a))
	}
	for name, tc := range map[string]struct {
		lines   []string
		message string
		needKey bool
	}{
		"events":            {relabel(evidence, isType("event")), "content does not match its hash", false},
		"anchors":           {relabel(evidence, isType("session_anchor")), "content does not match its hash", false},
		"all evidence":      {relabel(evidence, all), "content does not match its hash", false},
		"decisions":         {relabel(decisions, all), "content does not match its hash", false},
		"unsigned decision": {unsigned(decisions), "the decision is not signed", false},
		"anchor, new hash":  {rehashed(evidence), "signature: ", true},
	} {
		for _, k := range [][]byte{nil, pub} {
			if k == nil && tc.needKey {
				continue
			}
			rep := checkTenant(t, "t", nil, k, tc.lines)
			want(t, rep, Tampered, tc.message)
			for _, is := range rep.Issues {
				if is.TenantID == "other" {
					t.Errorf("%s: names the other tenant: %+v", name, is)
				}
			}
		}
	}
}

// With new hashes the content of a relabelled record is good. Its links still
// show it, unless everything after it was changed too.
func TestCheckTenantRelabelledWithNewHashes(t *testing.T) {
	r := newLogRecorder(t)
	r.event("a", "s")
	r.event("a", "s")
	first, second := eventIn(t, r.lines[0]), eventIn(t, r.lines[1])
	second.TenantID = "other"
	open := []string{r.lines[0], forge(t, second, first.Hash)}
	want(t, checkTenant(t, "t", nil, nil, open), Tampered, "prev_hash points to an event of another chain")

	r.close("a", "s")
	want(t, checkTenant(t, "t", nil, nil, append(open, r.lines[2])), Tampered, "the last event this anchor covers is missing")

	// All of it, with all links: like removed records. The report says so.
	first.TenantID = "other"
	moved := forge(t, first, first.PrevHash)
	second = eventIn(t, forge(t, second, eventIn(t, moved).Hash))
	a := anchorOf(t, r.lines[2])
	a.TenantID, a.SessionFinalHash = "other", second.Hash
	rep := checkTenant(t, "t", nil, nil, []string{moved, jsonLine(t, map[string]any{"type": "event", "event": second}), rehash(t, a)})
	want(t, rep, Incomplete, "the files have no evidence records of this tenant")
	if !strings.Contains(strings.Join(rep.Limits, "\n"), "changed to name another tenant") {
		t.Errorf("limits: %q", rep.Limits)
	}
}

func TestCheckTenantAndScope(t *testing.T) {
	c := NewChain()
	c.EventsWritten = true
	var anchors, lines []string
	for i, tenant := range []string{"a", "b", "b"} {
		e := event.Event{TenantID: tenant, AgentID: "x", SessionID: string(rune('0' + i)), EventID: "e"}
		if err := c.Append(&e); err != nil {
			t.Fatal(err)
		}
		a, err := c.CloseSession(tenant, "x", e.SessionID, time.Unix(int64(i)+1, 0))
		if err != nil {
			t.Fatal(err)
		}
		anchors = append(anchors, jsonLine(t, map[string]any{"type": "session_anchor", "anchor": a}))
		lines = append(lines, jsonLine(t, map[string]any{"type": "event", "event": e}), anchors[i])
	}
	// Only anchors of b are in the period, and only those of a are asked for.
	want(t, checkTenant(t, "a", &Scope{From: time.Unix(2, 0)}, nil, lines), Incomplete, "no anchor and no decision in the files is in the scope")
	// A decision of b in the period says nothing about a.
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	log, err := OpenDecisionLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if err := log.Append(Decision{Time: time.Unix(9, 0), Action: ActionBaselineApprove, TenantID: "b", AgentID: "x"}); err != nil {
		t.Fatal(err)
	}
	decision, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	with := append(slices.Clone(lines), strings.TrimSpace(string(decision)))
	want(t, checkTenant(t, "a", &Scope{From: time.Unix(2, 0)}, nil, with), Incomplete, "no anchor and no decision in the files is in the scope")
	// All anchors are outside the scope and without events, but one is of a.
	if rep := checkTenant(t, "a", &Scope{From: time.Unix(9, 0)}, nil, anchors); rep.OutOfScope != 1 {
		t.Errorf("out of scope: %d", rep.OutOfScope)
	}
}

func TestCheckTenantFiles(t *testing.T) {
	mine, others := newLogRecorder(t), newLogRecorder(t)
	mine.event("a", "s")
	mine.close("a", "s")
	e := event.Event{TenantID: "other", AgentID: "x", SessionID: "s", EventID: "e"}
	if err := others.chain.Append(&e); err != nil {
		t.Fatal(err)
	}
	other := []string{jsonLine(t, map[string]any{"type": "event", "event": e})}
	if rep := checkTenant(t, "t", nil, nil, mine.lines, other); rep.Result != Verified {
		t.Errorf("a file of another tenant: %s %+v", rep.Result, rep.Issues)
	}
	want(t, checkTenant(t, "t", nil, nil, mine.lines, []string{""}), Incomplete, "the file has no evidence records")
	rep := checkTenant(t, "t", nil, nil, other)
	want(t, rep, Incomplete, "the files have no evidence records of this tenant")
	if !strings.Contains(strings.Join(rep.Limits, "\n"), "nothing was checked for it") {
		t.Errorf("limits: %q", rep.Limits)
	}
}
