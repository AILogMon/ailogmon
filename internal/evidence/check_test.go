// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
)

// recorder writes lines as internal/output does, which cannot be imported here.
// Its anchors are as older versions wrote them, unless logged is set.
type recorder struct {
	logged bool
	t      *testing.T
	chain  *Chain
	now    time.Time
	n      int
	lines  []string
}

func newRecorder(t *testing.T) *recorder {
	return &recorder{t: t, chain: NewChain(), now: time.Unix(1_765_000_000, 0)}
}

func jsonLine(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (r *recorder) event(agent, sess string) event.Event {
	r.t.Helper()
	r.n++
	r.now = r.now.Add(time.Second)
	e := event.Event{TenantID: "t", AgentID: agent, SessionID: sess, EventID: fmt.Sprint(r.n), ToolName: "a<b>&c",
		Args: map[string]string{"scope": "x", "Scope": "y", "hash": "h", "prev_hash": "p"}, ReceivedAt: r.now}
	if err := r.chain.Append(&e); err != nil {
		r.t.Fatal(err)
	}
	r.lines = append(r.lines, jsonLine(r.t, map[string]any{"type": "event", "event": e}))
	return e
}

func (r *recorder) close(agent, sess string) {
	r.t.Helper()
	r.now = r.now.Add(time.Second)
	a, err := r.chain.CloseSession("t", agent, sess, r.now)
	if err != nil {
		r.t.Fatal(err)
	}
	if !r.logged {
		a.LogID, a.LogSeq, a.LogPrevHash = "", 0, ""
		if a.Hash, err = hashJSON(a); err != nil {
			r.t.Fatal(err)
		}
		r.chain.log.Agents[agentKey("t", agent)] = a.Hash
	}
	r.lines = append(r.lines, jsonLine(r.t, map[string]any{"type": "session_anchor", "anchor": a}))
}

// restart forgets all chains, as a new process does.
func (r *recorder) restart() { r.chain = NewChain() }

// sample is one run with two sessions, one of them with a late event.
//
//	0 s1  1 s2  2 s1  3 s1  4 anchor s1  5 late s1  6 anchor s2  7 anchor s1 (segment 1)
func sample(t *testing.T) *recorder {
	r := newRecorder(t)
	r.event("a", "s1")
	r.event("a", "s2")
	r.event("a", "s1")
	r.event("a", "s1")
	r.close("a", "s1")
	r.event("a", "s1")
	r.close("a", "s2")
	r.close("a", "s1")
	return r
}

func verifyLines(t *testing.T, lines []string) *Report {
	t.Helper()
	return verifyText(t, strings.Join(lines, "\n")+"\n")
}

func verifyText(t *testing.T, text string) *Report {
	t.Helper()
	c := NewChecker()
	if err := c.Read("f", strings.NewReader(text)); err != nil {
		t.Fatal(err)
	}
	return c.Report()
}

func want(t *testing.T, rep *Report, st Status, message string) {
	t.Helper()
	if rep.Result != st {
		t.Fatalf("result %s, want %s: %+v", rep.Result, st, rep.Issues)
	}
	if message != "" && !slices.ContainsFunc(rep.Issues, func(i Issue) bool { return i.Status == st && strings.Contains(i.Message, message) }) {
		t.Fatalf("no %s issue says %q: %+v", st, message, rep.Issues)
	}
}

func TestCheckUntouched(t *testing.T) {
	r := sample(t)
	rep := verifyLines(t, r.lines)
	want(t, rep, Verified, "")
	if len(rep.Issues) != 0 || len(rep.Agents) != 1 {
		t.Fatalf("%+v", rep)
	}
	got := *rep.Agents[0]
	if got != (AgentSummary{TenantID: "t", AgentID: "a", Starts: 1, Anchors: 3, Sessions: 2, SessionStarts: 2, Events: 5, AnchoredEvents: 5}) {
		t.Fatalf("%+v", got)
	}
	// Only the links count, not the order of lines.
	rev := slices.Clone(r.lines)
	slices.Reverse(rev)
	want(t, verifyLines(t, rev), Verified, "")
	// No line break at the end, CRLF and blank lines change no record.
	want(t, verifyText(t, strings.Join(r.lines, "\r\n\n")), Verified, "")
}

// Events and anchors of one set can be split over files, given in any order.
func TestCheckSeveralFiles(t *testing.T) {
	r := sample(t)
	c := NewChecker()
	for i, part := range [][]string{r.lines[5:], r.lines[:5]} {
		if err := c.Read(fmt.Sprint(i), strings.NewReader(strings.Join(part, "\n"))); err != nil {
			t.Fatal(err)
		}
	}
	want(t, c.Report(), Verified, "")
	want(t, verifyLines(t, r.lines[5:]), Tampered, "missing")
}

func TestCheckRemovedLine(t *testing.T) {
	r := sample(t)
	for i := range r.lines {
		rep := verifyLines(t, slices.Delete(slices.Clone(r.lines), i, i+1))
		if i == len(r.lines)-1 {
			// The newest anchor: the same as a crash before it was written.
			want(t, rep, Incomplete, "no anchor covers")
			continue
		}
		want(t, rep, Tampered, "missing")
		is := rep.Issues[0]
		if is.File != "f" || is.Line == 0 || is.TenantID != "t" || is.AgentID != "a" || is.SessionID == "" {
			t.Fatalf("line %d: issue does not say where: %+v", i, is)
		}
	}
}

// The last event of the only session: what is left shows that events were written.
func TestCheckRemovedLastEvent(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.event("a", "s")
	r.close("a", "s")
	want(t, verifyLines(t, []string{r.lines[0], r.lines[2]}), Tampered, "last event this anchor covers is missing")
}

// No change of a single byte may leave the file verified.
func TestCheckEveryByte(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.close("a", "s")
	text := strings.Join(r.lines, "\n") + "\n"
	for i := range text[:len(text)-1] {
		for _, x := range []byte{text[i] ^ 0x20, text[i] ^ 1, ' '} {
			if x == text[i] || text[i] == '\n' && x != 0x2a && x != 0x0b {
				continue
			}
			mod := text[:i] + string(rune(x)) + text[i+1:]
			if rep := verifyText(t, mod); rep.Result == Verified {
				t.Fatalf("byte %d %q changed to %q still verifies", i, text[i], x)
			}
		}
	}
}

func TestCheckChangedContent(t *testing.T) {
	base := sample(t).lines
	for _, tc := range []struct {
		name          string
		line          int
		old, new, why string
	}{
		{"value", 2, `"operation":""`, `"operation":"chat"`, "does not match"},
		{"anchor value", 4, `"session_events":3`, `"session_events":2`, "does not match"},
		{"unknown field", 2, `"operation"`, `"extra":1,"operation"`, "does not match"},
		{"duplicate key", 2, `"operation":""`, `"operation":"evil","operation":""`, "appears twice"},
		{"other case", 2, `"operation":""`, `"operation":"","Operation":""`, "only in case"},
		{"nested duplicate", 2, `"scope":"x"`, `"scope":"z","scope":"x"`, "appears twice"},
		{"space", 2, `"operation":""`, `"operation": ""`, "does not match"},
		{"escape in hash", 2, `"hash":"sha256:`, `"hash":"\u0073ha256:`, "not as AILogMon writes"},
		{"weak algorithm", 2, `,"hash":"sha256:`, `,"hash":"md5:`, "not approved"},
		{"no hash", 2, `,"hash":"sha256:`, `,"hush":"sha256:`, "missing or not as"},
		{"beside the event", 2, `"type":"event"`, `"note":"x","type":"event"`, "no other"},
		{"second event", 2, `"type":"event"`, `"event":{},"type":"event"`, "appears twice"},
		{"type key case", 2, `"type":"event"`, `"Type":"event"`, "looks like"},
		{"type value case", 2, `"type":"event"`, `"type":"Event"`, "looks like"},
		{"not an event", 2, `"operation":""`, `"operation":7`, "not a valid event"},
		{"not an anchor", 4, `"session_events":3`, `"session_events":"3"`, "not a valid anchor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := slices.Clone(base)
			lines[tc.line] = strings.Replace(lines[tc.line], tc.old, tc.new, 1)
			if lines[tc.line] == base[tc.line] {
				t.Fatal("the test changed nothing")
			}
			rep := verifyLines(t, lines)
			want(t, rep, Tampered, tc.why)
			if !slices.ContainsFunc(rep.Issues, func(i Issue) bool { return i.Line == tc.line+1 }) {
				t.Fatalf("wrong line: %+v", rep.Issues)
			}
		})
	}
}

// A newer version may add fields. They are covered by the hash, so this is no
// tampering, but this version cannot vouch for what it does not know.
func TestCheckNewerField(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	var rec map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	var e event.Event
	if err := json.Unmarshal(rec["event"], &e); err != nil {
		t.Fatal(err)
	}
	hashed := strings.Replace(string(rec["event"]), `,"hash":"`+e.Hash+`"`, "", 1)
	hashed = `{"zz_new":1,` + hashed[1:]
	h := cryptosuite.Sum([]byte(hashed))
	link := `"prev_hash":"` + e.PrevHash + `"`
	raw := strings.Replace(hashed, link, link+`,"hash":"`+h+`"`, 1)
	rep := verifyLines(t, []string{`{"event":` + raw + `,"type":"event"}`})
	want(t, rep, Incomplete, `"zz_new" is not known`)
}

// forge writes e into the chain after prev with a correct hash.
func forge(t *testing.T, e event.Event, prev string) string {
	t.Helper()
	e.PrevHash, e.Hash = prev, ""
	h, err := Hash(&e)
	if err != nil {
		t.Fatal(err)
	}
	e.Hash = h
	return jsonLine(t, map[string]any{"type": "event", "event": e})
}

func TestCheckAdded(t *testing.T) {
	r := newRecorder(t)
	first := r.event("a", "s")
	second := r.event("a", "s")
	r.close("a", "s")
	other := r.event("a", "other")
	r.close("a", "other")

	want(t, verifyLines(t, append(slices.Clone(r.lines), r.lines[0])), Tampered, "duplicated line")
	want(t, verifyLines(t, append(slices.Clone(r.lines), r.lines[2])), Tampered, "duplicated line")
	extra := event.Event{TenantID: "t", AgentID: "a", SessionID: "s", EventID: "forged"}
	want(t, verifyLines(t, append(slices.Clone(r.lines), forge(t, extra, first.Hash))), Tampered, "fork")
	want(t, verifyLines(t, append(slices.Clone(r.lines), forge(t, extra, other.Hash))), Tampered, "another chain")
	// After the last event it looks like a late event at a crash.
	want(t, verifyLines(t, append(slices.Clone(r.lines), forge(t, extra, second.Hash))), Incomplete, "no anchor covers")
}

func TestCheckAnchorContradictions(t *testing.T) {
	r := newRecorder(t)
	first := r.event("a", "s")
	last := r.event("a", "s")
	other := r.event("a", "other")
	good := Anchor{TenantID: "t", AgentID: "a", SessionID: "s", SessionEvents: 2, SessionFinalHash: last.Hash, ClosedAt: r.now, PrevHash: Genesis}
	line := func(a Anchor) string {
		h, err := hashJSON(a)
		if err != nil {
			t.Fatal(err)
		}
		a.Hash = h
		return jsonLine(t, map[string]any{"type": "session_anchor", "anchor": a})
	}
	events := r.lines[:2]
	check := func(why string, anchors ...Anchor) {
		t.Helper()
		lines := slices.Clone(events)
		for _, a := range anchors {
			lines = append(lines, line(a))
		}
		want(t, verifyLines(t, lines), Tampered, why)
	}
	want(t, verifyLines(t, append(slices.Clone(events), line(good))), Verified, "")
	a := good
	a.SessionEvents = 3
	check("counts 3 events, but the chain has 2", a)
	a = good
	a.Segment = 1
	check("segment", a)
	a = good
	a.ClosedAt = a.ClosedAt.Add(time.Hour)
	check("already anchored", good, a)
	a = good
	a.PrevHash = first.Hash
	check("anchor before this one is missing", a)
	events = r.lines[:3]
	a.PrevHash, a.SessionFinalHash = Genesis, other.Hash
	check("another session", a)
}

func TestCheckCycles(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.event("a", "s")
	r.event("a", "s")
	r.close("a", "s")
	var env struct{ Event event.Event }
	if err := json.Unmarshal([]byte(r.lines[0]), &env); err != nil {
		t.Fatal(err)
	}
	var third struct{ Event event.Event }
	if err := json.Unmarshal([]byte(r.lines[2]), &third); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{env.Event.Hash, third.Event.Hash} { // itself, then all three
		lines := slices.Clone(r.lines)
		lines[0] = strings.Replace(lines[0], env.Event.PrevHash, target, 1)
		want(t, verifyLines(t, lines), Tampered, "cycle")
	}
}

func TestCheckIncomplete(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.event("a", "s")
	r.event("a", "s")
	r.close("a", "s")
	want(t, verifyLines(t, r.lines[:3]), Incomplete, "no anchor covers this event (3 in this session)")
	want(t, verifyLines(t, r.lines[3:]), Incomplete, "written without -events, or all removed")
	want(t, verifyText(t, r.lines[0]+"\n"+r.lines[1][:40]), Incomplete, "cut short")
	// Events are chained and written in separate steps, so a crash or a live
	// file can lack one while several later ones are written. Only an anchor
	// after the gap contradicts that.
	want(t, verifyLines(t, []string{r.lines[0], r.lines[2]}), Incomplete, "removed, or not written yet")
	want(t, verifyLines(t, r.lines[1:3]), Incomplete, "removed, or not written yet")
	want(t, verifyLines(t, r.lines[1:]), Tampered, "the event before this one is missing")
	for _, text := range []string{"", "\n\n", `{"class_uid":2004}` + "\n"} {
		want(t, verifyText(t, text), Incomplete, "no evidence records")
	}
	want(t, NewChecker().Report(), Incomplete, "")
	want(t, verifyLines(t, append(slices.Clone(r.lines), `{"type":"later"}`, `[1]`)), Incomplete, "not a record")
}

// An event that an anchor covers was removed, and open events follow it.
func TestCheckMissingAnchoredEventBeforeOpenOnes(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.close("a", "s")
	r.event("a", "s")
	r.event("a", "s")
	want(t, verifyLines(t, r.lines[1:]), Tampered, "last event this anchor covers is missing")
}

// These tests document Limits: the check cannot show these changes. If one
// fails because the check now finds the change, update Limits and the docs.
func TestCheckLimitsRemoved(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s1")
	r.close("a", "s1")
	r.event("a", "s2") // 2, 3: the newest session of a, in the middle
	r.close("a", "s2")
	r.event("b", "s1")
	r.close("b", "s1")
	r.restart()
	r.event("b", "s2")
	r.close("b", "s2")
	want(t, verifyLines(t, r.lines), Verified, "")
	want(t, verifyLines(t, r.lines[4:]), Verified, "")                                // all of agent a
	want(t, verifyLines(t, slices.Delete(slices.Clone(r.lines), 2, 4)), Verified, "") // newest session of a
	want(t, verifyLines(t, r.lines[:6]), Verified, "")                                // the last run
	// An older session is linked, so its removal shows.
	want(t, verifyLines(t, r.lines[2:]), Tampered, "anchor before this one is missing")
	// Newest events without an anchor.
	r.event("b", "s2")
	want(t, verifyLines(t, r.lines), Incomplete, "no anchor covers")
	want(t, verifyLines(t, r.lines[:8]), Verified, "")
}

func TestCheckLimitsAppended(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.close("a", "s")
	var env struct{ Anchor Anchor }
	if err := json.Unmarshal([]byte(r.lines[1]), &env); err != nil {
		t.Fatal(err)
	}
	// Built from the file alone, without the chain of the run that wrote it.
	for name, prev := range map[string]string{"new run": Genesis, "after the newest anchor": env.Anchor.Hash} {
		e := event.Event{TenantID: "t", AgentID: "a", SessionID: "forged", PrevHash: Genesis}
		h, err := Hash(&e)
		if err != nil {
			t.Fatal(err)
		}
		a := Anchor{TenantID: "t", AgentID: "a", SessionID: "forged", SessionEvents: 1, SessionFinalHash: h, ClosedAt: r.now, PrevHash: prev}
		if a.Hash, err = hashJSON(a); err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			lines := append(slices.Clone(r.lines), forge(t, e, Genesis), jsonLine(t, map[string]any{"type": "session_anchor", "anchor": a}))
			want(t, verifyLines(t, lines), Verified, "")
		})
	}
}

func TestCheckRestarts(t *testing.T) {
	r := newRecorder(t)
	for range 2 {
		r.event("a", "s")
		r.close("a", "s")
		r.restart()
	}
	// After the retention time a session starts again in the same run.
	r.event("a", "s")
	r.close("a", "s")
	if _, err := r.chain.CloseIdle(time.Hour, r.now.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	r.event("a", "s")
	r.close("a", "s")
	rep := verifyLines(t, r.lines)
	want(t, rep, Verified, "")
	if a := rep.Agents[0]; a.Starts != 3 || a.SessionStarts != 4 || a.Sessions != 1 {
		t.Fatalf("%+v", *a)
	}
	// An older run without -events does not make a later live one tampered.
	want(t, verifyLines(t, []string{r.lines[1], r.lines[2]}), Incomplete, "")
}

// Agents choose their IDs. A "|" in one must not join two chains.
func TestCheckSeparatorInID(t *testing.T) {
	r := newRecorder(t)
	r.event("a|b", "s")
	r.event("a", "b|s")
	r.close("a|b", "s")
	r.close("a", "b|s")
	want(t, verifyLines(t, r.lines), Verified, "")
}

func TestCheckFindings(t *testing.T) {
	r := newRecorder(t)
	e := r.event("a", "s")
	r.close("a", "s")
	native := func(h string) string {
		return jsonLine(t, map[string]any{"type": "finding", "finding": map[string]any{"event_hash": h}})
	}
	ocsf := func(h string) string {
		return jsonLine(t, map[string]any{"class_uid": 2004, "unmapped": map[string]any{"ailogmon.event_hash": h}})
	}
	rep := verifyLines(t, append(slices.Clone(r.lines), native(e.Hash), ocsf(e.Hash)))
	want(t, rep, Verified, "")
	if rep.Findings != 2 || rep.UnmatchedFindings != 0 {
		t.Fatalf("%+v", rep)
	}
	rep = verifyLines(t, append(slices.Clone(r.lines), native(Genesis), ocsf("")))
	want(t, rep, Incomplete, "its event is not in the files")
	if rep.UnmatchedFindings != 2 || rep.Issues[0].Line != 3 {
		t.Fatalf("%+v", rep)
	}
}

func TestCheckUnreadableLines(t *testing.T) {
	r := newRecorder(t)
	r.event("a", "s")
	r.close("a", "s")
	deep := strings.Repeat("[", 1_000_000)
	for _, bad := range []string{"log text", `{"type":`, deep, "\x00"} {
		rep := verifyLines(t, []string{r.lines[0], bad, r.lines[1]})
		want(t, rep, Unreadable, "not valid JSON")
		if len(rep.Issues) != 1 || rep.Issues[0].Line != 2 {
			t.Fatalf("%+v", rep.Issues)
		}
	}
	c := NewChecker()
	c.MaxLine = 4096
	if err := c.Read("f", strings.NewReader(r.lines[0]+"\n"+strings.Repeat("x", 300_000)+"\n"+r.lines[1]+"\n")); err != nil {
		t.Fatal(err)
	}
	rep := c.Report()
	want(t, rep, Unreadable, "longer than 4096 bytes")
	if rep.Issues[0].Line != 2 || rep.Anchors != 1 || rep.LongLines != 1 {
		t.Fatalf("%+v", rep)
	}
	// Tampering wins over a line that could not be read.
	want(t, verifyLines(t, []string{r.lines[0], r.lines[0], "x", r.lines[1]}), Tampered, "")

	broken := io.MultiReader(strings.NewReader(r.lines[0]+"\n"), iotest.ErrReader(errors.New("disk")))
	if err := NewChecker().Read("f", broken); err == nil || !strings.Contains(err.Error(), "line 2: disk") {
		t.Fatalf("read error: %v", err)
	}
}

func TestCheckBoundsReport(t *testing.T) {
	r := newRecorder(t)
	r.event("a", strings.Repeat("s", 10_000))
	lines := slices.Repeat([]string{"x"}, MaxIssues+5)
	rep := verifyLines(t, append(lines, r.lines...))
	want(t, rep, Unreadable, "")
	if len(rep.Issues) != MaxIssues+1 || rep.IssueCounts[Unreadable] != MaxIssues+5 {
		t.Fatalf("%d issues, counts %v", len(rep.Issues), rep.IssueCounts)
	}
	if n := len(rep.Issues[MaxIssues].SessionID); n > maxText+3 {
		t.Fatalf("session ID of %d bytes in the report", n)
	}
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte(`{"event":{"prev_hash":"a","hash":"a"},"type":"event"}`))
	f.Add([]byte(`{"anchor":{"prev_hash":"a","hash":"b"},"type":"session_anchor"}` + "\n" + `{"type":"finding","finding":[{}]}`))
	f.Add([]byte(`{"class_uid":2004,"unmapped":1e999}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c := NewChecker()
		if err := c.Read("f", strings.NewReader(string(b))); err != nil {
			t.Fatal(err)
		}
		if rep := c.Report(); rep.Result == Verified {
			t.Fatalf("%q verified", b)
		}
	})
}
