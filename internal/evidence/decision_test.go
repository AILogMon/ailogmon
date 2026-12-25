// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

func appendDecisions(t *testing.T, path string, s cryptosuite.Signer, reasons ...string) {
	t.Helper()
	for _, reason := range reasons { // each in a process of its own
		l, err := OpenDecisionLog(path, s)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Append(Decision{Time: time.Unix(1, 0).UTC(), TenantID: "t", AgentID: "a", Action: ActionBaselineApprove,
			Items: []string{"tool=a<b>&c"}, By: "x", OSAccount: "o", Reason: reason}); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func decisionLines(t *testing.T, s cryptosuite.Signer) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "d.jsonl")
	appendDecisions(t, path, s, "one", "two", "three")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func decisionOf(t *testing.T, line string) Decision {
	t.Helper()
	var env struct{ Decision Decision }
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatal(err)
	}
	return env.Decision
}

// forgeDecision returns the line of a decision with a correct hash.
func forgeDecision(t *testing.T, d Decision) string {
	t.Helper()
	var err error
	if d.Hash, err = hashJSON(d); err != nil {
		t.Fatal(err)
	}
	return jsonLine(t, map[string]any{"type": "decision", "decision": d})
}

func TestDecisionLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	s, pub := newKey(t)
	appendDecisions(t, path, s, "one", "two")
	v, err := cryptosuite.ParseVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadDecisions(path, v)
	if err != nil || len(got) != 2 || got[0].Reason != "one" || got[1].Seq != 2 || got[1].PrevHash != got[0].Hash || got[1].LogID != got[0].LogID {
		t.Fatalf("%+v %v", got, err)
	}
	if fi, err := os.Stat(path); err != nil || os.PathSeparator == '/' && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	// A signed log is not continued without a key.
	l, err := OpenDecisionLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Decision{}); err == nil || !strings.Contains(err.Error(), "-signing-key") {
		t.Fatal(err)
	}
	if _, err := OpenDecisionLog(path, s); !errors.Is(err, ErrStateInUse) {
		t.Fatalf("second writer: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDecisionLogTampered(t *testing.T) {
	s, pub := newKey(t)
	other, _ := newKey(t)
	good := decisionLines(t, nil)
	signed := decisionLines(t, s)
	rep := verifySigned(t, signed, pub)
	want(t, rep, Verified, "")
	if rep.Decisions != 3 || rep.SignedDecisions != 3 || rep.Anchors != 0 || rep.SignedAnchors != 0 || len(rep.Logs) != 0 ||
		len(rep.DecisionLogs) != 1 || rep.DecisionLogs[0].LastSeq != 3 || len(rep.Agents) != 0 {
		t.Fatalf("%+v", rep)
	}

	extra := decisionOf(t, good[0])
	extra.LogID = "other"
	fork := decisionOf(t, good[1])
	fork.Reason = "forged"
	tail := decisionOf(t, signed[2])
	tail.Signature = nil
	for name, tc := range map[string]struct {
		lines []string
		why   string
	}{
		"changed":    {[]string{good[0], strings.Replace(good[1], "two", "2wo", 1), good[2]}, "content does not match"},
		"re-hashed":  {[]string{good[0], forgeDecision(t, fork), good[2]}, "does not follow decision 2"},
		"removed":    {[]string{good[0], good[2]}, "decisions 2 to 2 of log"},
		"first gone": {good[1:], "decisions 1 to 1 of log"},
		"repeated":   {[]string{good[0], good[1], good[1], good[2]}, "duplicated line"},
		"fork":       {append(slices.Clone(good), forgeDecision(t, fork)), "fork"},
		"other log":  {[]string{good[0], forgeDecision(t, extra), good[1], good[2]}, "of another log"},
		"unsigned":   {[]string{signed[0], signed[1], forgeDecision(t, tail)}, "not signed, but one before it is"},
		"disguised":  {append(slices.Clone(good), strings.Replace(good[2], `"decision",`, `"Decision",`, 1)), "looks like an evidence record"},
	} {
		t.Run(name, func(t *testing.T) {
			want(t, verifyLines(t, tc.lines), Tampered, tc.why)
			path := filepath.Join(t.TempDir(), "d.jsonl")
			text := []byte(strings.Join(tc.lines, "\n") + "\n")
			if err := os.WriteFile(path, text, 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := ReadDecisions(path, nil); err == nil || !strings.Contains(err.Error(), "TAMPERED") || got != nil {
				t.Errorf("read: %v", err)
			}
			if _, err := OpenDecisionLog(path, nil); err == nil {
				t.Error("opened for writing")
			}
			if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, text) {
				t.Errorf("the file changed (%v)", err)
			}
		})
	}
	want(t, verifyLines(t, good[:2]), Verified, "") // the limit: the newest

	// Turning signing on in a log is no problem without a public key.
	path := filepath.Join(t.TempDir(), "d.jsonl")
	appendDecisions(t, path, nil, "one")
	appendDecisions(t, path, s, "two", "three")
	if got, err := ReadDecisions(path, nil); err != nil || len(got) != 3 {
		t.Fatalf("%d records, %v", len(got), err)
	}

	want(t, verifySigned(t, good, pub), Tampered, "the decision is not signed")
	want(t, verifySigned(t, decisionLines(t, other), pub), Tampered, "signed by another key")
	d := decisionOf(t, signed[2])
	d.Reason = "forged"
	want(t, verifySigned(t, append(slices.Clone(signed[:2]), forgeDecision(t, d)), pub), Tampered, "signature is not valid")
}

// A signature over the same hash is not valid for the other kind of record.
func TestSignatureStaysWithItsKind(t *testing.T) {
	s, pub := newKey(t)
	d := decisionOf(t, decisionLines(t, s)[0])
	sig, err := s.Sign(context.Background(), cryptosuite.ForAnchor, d.Hash)
	if err != nil {
		t.Fatal(err)
	}
	d.Signature = &sig
	want(t, verifySigned(t, []string{forgeDecision(t, d)}, pub), Tampered, "signature is not valid")

	r := logSample(t, s)
	a := anchorOf(t, r.lines[7])
	if sig, err = s.Sign(context.Background(), cryptosuite.ForDecision, a.Hash); err != nil {
		t.Fatal(err)
	}
	a.Signature = &sig
	want(t, verifySigned(t, append(slices.Clone(r.lines[:7]), rehash(t, a)), pub), Tampered, "signature is not valid")
}

func TestDecisionLogAfterCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	good := strings.Join(decisionLines(t, nil), "\n")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Only the line break is missing: the next record gets its own line.
	write(good)
	appendDecisions(t, path, nil, "four")
	if got, err := ReadDecisions(path, nil); err != nil || len(got) != 4 {
		t.Fatalf("%d records, %v", len(got), err)
	}
	for _, cut := range []string{good[:len(good)-10], good[:20]} {
		write(cut)
		if _, err := OpenDecisionLog(path, nil); err == nil || !strings.Contains(err.Error(), "remove this line") {
			t.Fatalf("cut line: %v", err)
		}
	}
	write("") // the first write failed
	appendDecisions(t, path, nil, "one")
	write(logSample(t, nil).lines[0] + "\n" + logSample(t, nil).lines[1] + "\n")
	if _, err := OpenDecisionLog(path, nil); err == nil {
		t.Fatal("an evidence file was accepted")
	}
	write(strings.Join(sample(t).lines, "\n") + "\n")
	if _, err := OpenDecisionLog(path, nil); err == nil || !strings.Contains(err.Error(), "other records") {
		t.Fatalf("an evidence file: %v", err)
	}
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink("d.jsonl", link); err == nil {
		if _, err := OpenDecisionLog(link, nil); err == nil || !strings.Contains(err.Error(), "regular") {
			t.Fatalf("link: %v", err)
		}
	}
}

// After a failed write that is still in the file, a record would damage the log.
func TestDecisionLogBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	l, err := OpenDecisionLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.broken = errNotUndone
	if err := l.Append(Decision{}); !errors.Is(err, errNotUndone) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("something was written: %v", err)
	}
}

// A record that could not be read back must not be written.
func TestDecisionTooLong(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	l, err := OpenDecisionLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Append(Decision{Items: []string{strings.Repeat("x", DefaultMaxLine)}}); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the log was created: %v", err)
	}
}
