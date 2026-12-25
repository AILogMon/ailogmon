// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
)

// newLogRecorder writes anchors as this version does.
func newLogRecorder(t *testing.T) *recorder {
	r := newRecorder(t)
	r.logged, r.chain.EventsWritten = true, true
	return r
}

func newKey(t *testing.T) (cryptosuite.Signer, []byte) {
	t.Helper()
	priv, pub, err := cryptosuite.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := cryptosuite.ParseSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

func verifySigned(t *testing.T, lines []string, publicKeys ...[]byte) *Report {
	t.Helper()
	c := NewChecker()
	var err error
	if c.Verifier, err = cryptosuite.ParseVerifier(publicKeys...); err != nil {
		t.Fatal(err)
	}
	if err := c.Read("f", strings.NewReader(strings.Join(lines, "\n")+"\n")); err != nil {
		t.Fatal(err)
	}
	return c.Report()
}

func anchorOf(t *testing.T, line string) Anchor {
	t.Helper()
	var env struct{ Anchor Anchor }
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatal(err)
	}
	return env.Anchor
}

// rehash returns the line of an anchor with a correct hash.
func rehash(t *testing.T, a Anchor) string {
	t.Helper()
	var err error
	if a.Hash, err = hashJSON(a); err != nil {
		t.Fatal(err)
	}
	return jsonLine(t, map[string]any{"type": "session_anchor", "anchor": a})
}

// logSample is one log of three agents. Lines 2i and 2i+1 are the event and
// the anchor with sequence number i+1.
func logSample(t *testing.T, s cryptosuite.Signer) *recorder {
	r := newLogRecorder(t)
	r.chain.Signer = s
	for _, agent := range []string{"a", "b", "a", "c"} {
		r.event(agent, "s")
		r.close(agent, "s")
	}
	return r
}

func TestLogUntouched(t *testing.T) {
	r := logSample(t, nil)
	rep := verifyLines(t, r.lines)
	want(t, rep, Verified, "")
	last := anchorOf(t, r.lines[7])
	if len(rep.Logs) != 1 || rep.Logs[0] != (LogSummary{LogID: last.LogID, FirstSeq: 1, LastSeq: 4, Head: last.Hash}) {
		t.Fatalf("%+v", rep.Logs)
	}
}

func TestLogRemoved(t *testing.T) {
	r := logSample(t, nil)
	drop := func(anchors ...int) (out []string) {
		for i, l := range r.lines {
			if !slices.Contains(anchors, i/2+1) {
				out = append(out, l)
			}
		}
		return out
	}
	want(t, verifyLines(t, drop(2)), Tampered, "anchors 2 to 2 of log") // all of agent b
	want(t, verifyLines(t, drop(3)), Tampered, "anchors 3 to 3 of log") // the newest of agent a
	want(t, verifyLines(t, drop(2, 3)), Tampered, "anchors 2 to 3 of log")
	rep := verifyLines(t, drop(1, 2)) // the beginning
	want(t, rep, Tampered, "anchors 1 to 2 of log")
	if rep.Logs[0].FirstSeq != 3 {
		t.Fatalf("%+v", rep.Logs)
	}
	// Limits: the newest anchor, and a whole log.
	want(t, verifyLines(t, drop(4)), Verified, "")
	first := len(r.lines)
	r.restart()
	r.chain.EventsWritten = true
	r.event("a", "s")
	r.close("a", "s")
	rep = verifyLines(t, r.lines)
	want(t, rep, Verified, "")
	if len(rep.Logs) != 2 {
		t.Fatalf("%+v", rep.Logs)
	}
	want(t, verifyLines(t, r.lines[first:]), Verified, "")
	r.lines = r.lines[:first]
	// Events that the anchor says were written, all removed.
	want(t, verifyLines(t, []string{r.lines[1], r.lines[3], r.lines[5], r.lines[7]}), Tampered, "says that its events were written")
}

// Runs with and without -events can share a log.
func TestLogEventsNotWritten(t *testing.T) {
	r := newLogRecorder(t)
	r.chain.EventsWritten = false
	r.event("a", "s")
	r.close("a", "s")
	r.chain.EventsWritten = true
	r.event("a", "s2")
	r.close("a", "s2")
	want(t, verifyLines(t, r.lines[1:]), Incomplete, "written without -events")
}

func TestLogContradictions(t *testing.T) {
	r := logSample(t, nil)
	for name, tc := range map[string]struct {
		change func(*Anchor)
		why    string
	}{
		"no log ID":       {func(a *Anchor) { a.LogID = "" }, "not as AILogMon writes"},
		"no sequence":     {func(a *Anchor) { a.LogSeq = 0 }, "not as AILogMon writes"},
		"largest":         {func(a *Anchor) { a.LogSeq = math.MaxUint64 }, "are missing"},
		"starts late":     {func(a *Anchor) { a.LogPrevHash = Genesis }, "not as AILogMon writes"},
		"same sequence":   {func(a *Anchor) { a.LogSeq = 3 }, "fork"},
		"other previous":  {func(a *Anchor) { a.LogPrevHash = anchorOf(t, r.lines[1]).Hash }, "does not follow anchor 3"},
		"only the events": {func(a *Anchor) { a.LogID, a.LogSeq, a.LogPrevHash = "", 0, "" }, "not as AILogMon writes"},
	} {
		t.Run(name, func(t *testing.T) {
			a := anchorOf(t, r.lines[7])
			tc.change(&a)
			want(t, verifyLines(t, append(slices.Clone(r.lines[:7]), rehash(t, a))), Tampered, tc.why)
		})
	}
}

func TestLogRepeatedAnchor(t *testing.T) {
	s, pub := newKey(t)
	r := logSample(t, s)
	want(t, verifySigned(t, append(slices.Clone(r.lines), r.lines[7], r.lines[1], r.lines[7]), pub), Verified, "")
	// A repeated event, or an anchor with another signature, is no repeat.
	want(t, verifyLines(t, append(slices.Clone(r.lines), r.lines[0])), Tampered, "duplicated line")
	a := anchorOf(t, r.lines[7])
	a.Signature = nil
	want(t, verifyLines(t, append(slices.Clone(r.lines), rehash(t, a))), Tampered, "duplicated line")
}

func TestSigned(t *testing.T) {
	s, pub := newKey(t)
	other, otherPub := newKey(t)
	r := logSample(t, s)
	rep := verifySigned(t, r.lines, pub)
	want(t, rep, Verified, "")
	if !rep.SignaturesChecked || rep.SignedAnchors != 4 {
		t.Fatalf("%+v", rep)
	}
	want(t, verifySigned(t, r.lines, otherPub), Tampered, "signed by another key")
	rep = verifyLines(t, r.lines)
	want(t, rep, Verified, "")
	if rep.SignaturesChecked || rep.SignedAnchors != 4 {
		t.Fatalf("%+v", rep)
	}

	// The key changes in the middle of the log.
	r.chain.Signer = other
	r.event("a", "s2")
	r.close("a", "s2")
	want(t, verifySigned(t, r.lines, pub, otherPub), Verified, "")
	want(t, verifySigned(t, r.lines, pub), Tampered, "signed by another key")
	lines := r.lines[:8]

	with := func(change func(*Anchor)) []string {
		a := anchorOf(t, lines[7])
		change(&a)
		return append(slices.Clone(lines[:7]), rehash(t, a))
	}
	want(t, verifySigned(t, with(func(a *Anchor) { a.Signature = nil }), pub), Tampered, "not signed")
	want(t, verifySigned(t, with(func(a *Anchor) { a.ClosedAt = a.ClosedAt.Add(1) }), pub), Tampered, "signature is not valid")

	// Made up from the file alone, with correct hashes: a new run, a new
	// session, and more events in an anchored session.
	last := anchorOf(t, lines[7])
	for name, tc := range map[string]struct {
		a         Anchor
		prevEvent string
	}{
		"run":          {Anchor{SessionID: "x", LogID: "x", LogSeq: 1, LogPrevHash: Genesis, PrevHash: Genesis}, Genesis},
		"older format": {Anchor{SessionID: "x", PrevHash: Genesis}, Genesis},
		"session":      {Anchor{SessionID: "x", LogID: last.LogID, LogSeq: 5, LogPrevHash: last.Hash, PrevHash: last.Hash}, Genesis},
		"events":       {Anchor{SessionID: "s", LogID: last.LogID, LogSeq: 5, LogPrevHash: last.Hash, PrevHash: last.Hash, Segment: 1}, last.SessionFinalHash},
	} {
		t.Run(name, func(t *testing.T) {
			e := event.Event{TenantID: "t", AgentID: "c", SessionID: tc.a.SessionID, PrevHash: tc.prevEvent}
			h, err := Hash(&e)
			if err != nil {
				t.Fatal(err)
			}
			tc.a.TenantID, tc.a.AgentID, tc.a.SessionEvents, tc.a.SessionFinalHash = "t", "c", 1, h
			forged := append(slices.Clone(lines), forge(t, e, tc.prevEvent), rehash(t, tc.a))
			want(t, verifyLines(t, forged), Verified, "") // the limit without a key
			want(t, verifySigned(t, forged, pub), Tampered, "not signed")
		})
	}
}

// No change of a single byte may leave a signed file verified.
func TestSignedEveryByte(t *testing.T) {
	s, pub := newKey(t)
	r := newLogRecorder(t)
	r.chain.Signer = s
	r.event("a", "s")
	r.close("a", "s")
	for n, line := range r.lines {
		for i := range line {
			for _, x := range []byte{line[i] ^ 0x20, line[i] ^ 1, ' '} {
				if x == line[i] {
					continue
				}
				lines := slices.Clone(r.lines)
				lines[n] = line[:i] + string(rune(x)) + line[i+1:]
				if verifySigned(t, lines, pub).Result == Verified {
					t.Fatalf("line %d byte %d %q changed to %q still verifies", n+1, i, line[i], x)
				}
			}
		}
	}
}

func TestLimitsDependOnTheCheck(t *testing.T) {
	s, pub := newKey(t)
	signed := logSample(t, s).lines
	for name, tc := range map[string]struct {
		rep     *Report
		yes, no []string
	}{
		"signed":     {verifySigned(t, signed, pub), []string{"newest anchors of each log", "holds the signing key", "no anchor covers are not signed", "Findings"}, []string{"No signatures", "recompute every hash", "older version", "have no anchors"}},
		"not signed": {verifyLines(t, signed), []string{"newest anchors of each log", "No signatures were checked", "already anchored", "recompute every hash", "Findings"}, []string{"signing key", "older version"}},
		"older":      {verifyLines(t, sample(t).lines), []string{"older version", "all records of one agent", "newest sessions"}, []string{"each log"}},
		"mixed":      {verifyLines(t, append(sample(t).lines, signed...)), []string{"older version", "newest anchors of each log"}, nil},
		"no anchors": {verifyLines(t, signed[:1]), []string{"have no anchors"}, []string{"older version", "each log"}},
	} {
		text := strings.Join(tc.rep.Limits, "\n")
		for _, w := range tc.yes {
			if !strings.Contains(text, w) {
				t.Errorf("%s: does not say %q", name, w)
			}
		}
		for _, w := range tc.no {
			if strings.Contains(text, w) {
				t.Errorf("%s: says %q", name, w)
			}
		}
	}
}
