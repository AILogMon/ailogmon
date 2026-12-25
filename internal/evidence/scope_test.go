// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func scopedReport(t *testing.T, sc *Scope, lines []string) (*Checker, *Report) {
	t.Helper()
	c := NewChecker()
	c.Scope = sc
	if err := c.Read("f", strings.NewReader(strings.Join(lines, "\n")+"\n")); err != nil {
		t.Fatal(err)
	}
	return c, c.Report()
}

// twoAgents has a late segment of a's session and a session of b:
//
//	0 a  1 a  2 b  3 anchor a  4 anchor b  5 late a  6 late a  7 anchor a (segment 1)
func twoAgents(t *testing.T) (*recorder, *Scope) {
	r := newLogRecorder(t)
	r.event("a", "s")
	r.event("a", "s")
	r.event("b", "s")
	r.close("a", "s")
	r.close("b", "s")
	r.event("a", "s")
	r.event("a", "s")
	r.close("a", "s")
	return r, &Scope{TenantID: "t", AgentID: "a", From: anchorOf(t, r.lines[7]).ClosedAt}
}

func without(lines []string, drop ...int) []string {
	var out []string
	for i, l := range lines {
		if !slices.Contains(drop, i) {
			out = append(out, l)
		}
	}
	return out
}

func TestScope(t *testing.T) {
	r, sc := twoAgents(t)
	_, rep := scopedReport(t, sc, without(r.lines, 0, 1, 2))
	want(t, rep, Verified, "")
	if rep.Scope != sc || rep.OutOfScope != 2 || !strings.Contains(rep.Limits[0], "Only the events in the scope") {
		t.Fatalf("the report does not show the scope: %+v", rep)
	}
	want(t, verifyLines(t, without(r.lines, 0, 1, 2)), Tampered, "is missing")
	// Everything in the scope still counts.
	for _, drop := range []int{5, 6} {
		_, rep := scopedReport(t, sc, without(r.lines, 0, 1, 2, drop))
		want(t, rep, Tampered, "missing")
	}
	// All anchors still count.
	for _, drop := range []int{3, 4} {
		_, rep := scopedReport(t, sc, without(r.lines, 0, 1, 2, drop))
		want(t, rep, Tampered, "missing")
	}
	changed := slices.Clone(r.lines)
	changed[4] = strings.Replace(changed[4], `"session_events":1`, `"session_events":2`, 1)
	_, rep = scopedReport(t, sc, without(changed, 0, 1, 2))
	want(t, rep, Tampered, "content does not match")
	// Events outside the scope are checked if they are there.
	changed = slices.Clone(r.lines)
	changed[2] = strings.Replace(changed[2], `"scope":"x"`, `"scope":"z"`, 1)
	_, rep = scopedReport(t, sc, changed)
	want(t, rep, Tampered, "content does not match")
	// A wrong scope must not look like a good result.
	_, rep = scopedReport(t, &Scope{AgentID: "typo"}, r.lines)
	want(t, rep, Incomplete, "no anchor and no decision in the files is in the scope")
	// The segment number is checked against the anchor outside the scope.
	a := anchorOf(t, r.lines[7])
	a.Segment = 2
	_, rep = scopedReport(t, sc, append(without(r.lines, 0, 1, 2, 7), rehash(t, a)))
	want(t, rep, Tampered, "segment 2, but the chain is at segment 1")
}

func TestScopePeriod(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		from, to time.Time
		in       bool
	}{
		{at, time.Time{}, true}, {at.Add(1), time.Time{}, false},
		{time.Time{}, at, false}, {time.Time{}, at.Add(1), true}, {time.Time{}, time.Time{}, true},
	} {
		if got := (&Scope{From: tc.from, To: tc.to}).InPeriod(at); got != tc.in {
			t.Errorf("from %v to %v: %v", tc.from, tc.to, got)
		}
	}
}

func TestSelect(t *testing.T) {
	r, sc := twoAgents(t)
	hash := r.event("a", "open").Hash
	inScope := eventOf(t, r.lines[6]).hash
	finding := func(agent, hash, extra string) string {
		return `{"type":"finding","finding":{"time":"2030-01-01T00:00:00Z","tenant_id":"t","agent_id":"` + agent + `","event_hash":"` + hash + `"}` + extra + `}`
	}
	ocsf := func(agent, hash string) string {
		return `{"class_uid":2004,"time":1893456000000,"metadata":{"tenant_uid":"t"},"resources":[{"uid":"` + agent + `"}],"unmapped":{"ailogmon.event_hash":"` + hash + `"}}`
	}
	lines := append(slices.Clone(r.lines),
		finding("a", inScope, ""), ocsf("a", inScope), // selected
		finding("b", inScope, ""), ocsf("b", inScope), // of another agent by their own words
		finding("a", hash, ""),                       // of an open session
		finding("a", "x", ""), finding("b", "x", ""), // no event
		finding("a", inScope, `,"event":{"agent_id":"b"}`), // holds more than its record
		`{"type":"event","event":{"agent_id":"b","agent_id":"a"}}`,
		finding("a", eventOf(t, r.lines[2]).hash, ""), // about an event of another agent
		finding("a", eventOf(t, r.lines[0]).hash, ""), // of an earlier period
		finding("a", "x", `,"event":1`))               // no event, holds more
	c, _ := scopedReport(t, nil, lines)
	s := c.Select(sc)
	var got []string
	if err := s.Copy(0, strings.NewReader(strings.Join(lines, "\n")), DefaultMaxLine, func(l []byte) error {
		got = append(got, strings.TrimSuffix(string(l), "\n"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var exp []string
	for _, i := range []int{3, 4, 5, 6, 7, 9, 10, 14} {
		exp = append(exp, lines[i])
	}
	if !slices.Equal(got, exp) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(exp, "\n"))
	}
	if s.Sessions != 1 || s.Anchors != 1 || s.NoEvents != 0 || s.OpenSessions != 1 || s.OpenEvents != 1 || s.OpenFindings != 1 || s.LooseFindings != 1 || s.LeftFindings != 3 {
		t.Errorf("%+v", s)
	}
}

func eventOf(t *testing.T, line string) *record {
	t.Helper()
	c := NewChecker()
	if err := c.Read("f", strings.NewReader(line)); err != nil || len(c.events.list) != 1 {
		t.Fatal("not an event", err)
	}
	return &record{hash: c.events.list[0].hash}
}

// The line of an event in the scope can be left out. Its findings count.
func TestSelectWithoutLine(t *testing.T) {
	r, sc := twoAgents(t)
	hash := eventOf(t, r.lines[6]).hash
	lines := slices.Clone(r.lines)
	lines[6] = strings.TrimSuffix(lines[6], "}") + `,"finding":1}`
	lines = append(lines, `{"type":"finding","finding":{"tenant_id":"t","agent_id":"a","event_hash":"`+hash+`"}}`)
	c, _ := scopedReport(t, nil, lines)
	if s := c.Select(sc); s.LeftFindings != 1 || s.lines[position{0, len(lines)}] {
		t.Errorf("%+v", s)
	}
}

func TestScopeWithOnlyDecisions(t *testing.T) {
	r, sc := twoAgents(t)
	sc.From = time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		agent string
		at    time.Time
		want  Status
		says  bool
	}{{"a", sc.From, Verified, true}, {"b", sc.From, Incomplete, false}, {"a", sc.From.Add(-1), Incomplete, false}} {
		path := filepath.Join(t.TempDir(), "d.jsonl")
		log, err := OpenDecisionLog(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := log.Append(Decision{Time: tc.at, Action: ActionBaselineApprove, TenantID: "t", AgentID: tc.agent}); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, rep := scopedReport(t, sc, append(slices.Clone(r.lines), strings.TrimSpace(string(b))))
		if says := strings.Contains(strings.Join(rep.Limits, " "), "The scope has only decisions"); rep.Result != tc.want || says != tc.says {
			t.Errorf("%s %v: %s, %v", tc.agent, tc.at, rep.Result, says)
		}
	}
}
