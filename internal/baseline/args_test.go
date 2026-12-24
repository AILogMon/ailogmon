// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/mapping"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

// Synthetic personal data and secrets, built at run time so that no
// realistic literal is in the repository.
var (
	mailA = "wei.lim@" + "example.com"
	mailB = "siti.tan@" + "example.com"
	token = "github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "d3"
	pad   = strings.Repeat("x", 49) + " "

	noteSessions int
)

// noteEvent maps a real span, so Args and RawArgs are what production sets.
// Each event has its own session, so there are no tool sequences.
func noteEvent(at time.Time, note string) *event.Event {
	sp := td.ToolSpan(1, "crm.note", td.S("ailogmon.args.note", note))
	sp.EndTimeUnixNano = uint64(at.UnixNano())
	e := mapping.Spans("t", []*tracepb.ResourceSpans(td.Batch(sp)), at)[0]
	noteSessions++
	e.AgentID, e.SessionID = "a1", fmt.Sprintf("n%d", noteSessions)
	return &e
}

// activeWith returns an active learner that has learned the notes.
func activeWith(t *testing.T, notes ...string) (*Learner, time.Time) {
	t.Helper()
	l := New(nil)
	l.MinLearn, l.MinSessions = time.Hour, 0
	l.Observe(noteEvent(t0, "first"), nil)
	for _, n := range notes {
		l.Observe(noteEvent(t0, n), nil)
	}
	at := t0.Add(2 * time.Hour)
	l.Observe(noteEvent(at, "first"), nil)
	if !l.Agents()[0].Active() {
		t.Fatal("not active")
	}
	return l, at
}

func reload(t *testing.T, l *Learner, path string) *Learner {
	t.Helper()
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	m := New(nil)
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	return m
}

func expect(t *testing.T, l *Learner, at time.Time, note string, alerts bool) []detect.Finding {
	t.Helper()
	fs := l.Observe(noteEvent(at, note), nil)
	if got := fmt.Sprint(rules(fs)); (got == "[baseline_new_argument]") != alerts || (!alerts && len(fs) != 0) {
		t.Errorf("note %q: findings %s, want alert %v", note, got, alerts)
	}
	return fs
}

func argKeys(a Agent) string {
	var out []string
	for k := range a.Features {
		if kind, key := SplitKey(k); kind == KindArg {
			out = append(out, key)
		}
	}
	for k := range a.Pending {
		if kind, key := SplitKey(k); kind == KindArg {
			out = append(out, "pending "+key)
		}
	}
	return strings.Join(out, "\n")
}

func TestRedactedArgumentsStayDistinct(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	l, at := activeWith(t, "ask "+mailA, pad+token)
	for _, step := range []string{"in memory", "after save and load"} {
		t.Run(step, func(t *testing.T) {
			expect(t, l, at, "ask "+mailA, false)
			expect(t, l, at, pad+token, false)
			fs := expect(t, l, at, "ask "+mailB+step, true)
			fs = append(fs, expect(t, l, at, pad+strings.Replace(token, "A1A1", "C3"+step[:2], 1), true)...)
			for _, f := range fs {
				if strings.Contains(f.Summary, mailB) || strings.Contains(f.Summary, "github") || strings.Contains(f.Summary, "wei") {
					t.Errorf("finding shows the raw value: %s", f.Summary)
				}
			}
			expect(t, l, at, "ask "+mailB+step, false) // pending: reported once
		})
		l = reload(t, l, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{mailA, mailB, "wei", "siti.tan", "github"} {
		if bytes.Contains(b, []byte(raw)) {
			t.Errorf("baseline file holds %q", raw)
		}
	}
	if !bytes.Contains(b, []byte("note=ask [EMAIL]#h")) {
		t.Errorf("no redacted key in %s", b)
	}
}

func TestUnchangedArgumentKeys(t *testing.T) {
	long := strings.Repeat("long note ", 10)
	l, at := activeWith(t, "anyone", long)
	fs := expect(t, l, at, "org", true)
	if !strings.Contains(fs[0].Summary, "new argument: crm.note note=org not seen") {
		t.Errorf("summary %q", fs[0].Summary)
	}
	l = reload(t, l, filepath.Join(t.TempDir(), "baseline.json"))
	a := l.Agents()[0]
	for _, v := range []string{"anyone", long[:event.MaxArgLen]} {
		if a.Features[Key(KindArg, "crm.note note="+v)] == 0 {
			t.Errorf("no key for %q in\n%s", v, argKeys(a))
		}
	}
	if _, ok := a.Pending[Key(KindArg, "crm.note note=org")]; !ok || strings.Contains(argKeys(a), "#h") {
		t.Errorf("keys\n%s", argKeys(a))
	}
}

// Raw values that are equal up to the limit are one behaviour, as before,
// even when redaction pulls different text from beyond the limit into view.
func TestEqualRawValuesAreOneBehaviour(t *testing.T) {
	tail := strings.Repeat("y", event.MaxArgLen)
	l, at := activeWith(t, mailA+" "+tail+" one")
	expect(t, l, at, mailA+" "+tail[:50]+" two", false)
	l = reload(t, l, filepath.Join(t.TempDir(), "baseline.json"))
	expect(t, l, at, mailA+" "+tail[:50]+" three", false)
}

func TestCutCharacterSurvivesSave(t *testing.T) {
	// The limit falls inside a three-byte character.
	plain, secret := strings.Repeat("语", 30), "语"+mailA+strings.Repeat("语", 30)
	l, at := activeWith(t, plain, secret)
	l = reload(t, l, filepath.Join(t.TempDir(), "baseline.json"))
	expect(t, l, at, plain, false)
	expect(t, l, at, secret, false)
}

// writeV1 writes a file as versions before redaction did: raw values, cut at
// 64 bytes, and no key file.
func writeV1(t *testing.T, learned, pending []string) string {
	t.Helper()
	a := Agent{TenantID: "t", AgentID: "a1", FirstSeen: t0, LastSeen: t0, ActiveFrom: t0, Sessions: 60,
		Features: map[string]int{Key(KindTool, "crm.note"): 9}, Pending: map[string]time.Time{}}
	key := func(v string) string {
		if len(v) > 64 {
			v = v[:64]
		}
		return Key(KindArg, "crm.note note="+v)
	}
	for _, v := range learned {
		a.Features[key(v)] = 3
	}
	for _, v := range pending {
		a.Pending[key(v)] = t0
	}
	b, err := json.Marshal(map[string]any{"version": 1, "agents": []Agent{a}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConvertsVersion1(t *testing.T) {
	long := strings.Repeat("long note ", 10)
	learned := []string{"anyone", "ask " + mailA, pad + token, pad + "  " + mailA, mailA + " " + long, long, strings.Repeat("语", 30)}
	pending := []string{"org", "ask " + mailB, pad + "  " + mailB}
	path := writeV1(t, learned, pending)

	l := New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	l = reload(t, l, path) // saved before any value was seen again
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"wei", "siti.tan", "github"} {
		if bytes.Contains(saved, []byte(raw)) {
			t.Errorf("converted file holds %q", raw)
		}
	}
	l = reload(t, l, path)
	if again, _ := os.ReadFile(path); !bytes.Equal(saved, again) {
		t.Errorf("loading a converted file changed it:\n%s\n%s", saved, again)
	}
	a := l.Agents()[0]
	if len(a.Features) != 1+len(learned) || len(a.Pending) != len(pending) || a.Features[Key(KindArg, "crm.note note=anyone")] != 3 {
		t.Fatalf("lost behaviours:\n%s", argKeys(a))
	}

	at := t0.Add(time.Hour)
	for _, v := range append(learned, pending...) {
		expect(t, l, at, v, false)
	}
	expect(t, l, at, "ask siti.lim@"+"example.com", true)
	expect(t, l, at, pad+"  other"+mailA, true)

	// Seen again, a long value has its usual key, with its count.
	a = l.Agents()[0]
	if strings.Contains(argKeys(a), cutValue) || a.Features[Key(KindArg, "crm.note note="+long[:64])] != 4 {
		t.Errorf("keys\n%s", argKeys(a))
	}
}

func TestApproveRedactedArgument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	l, at := activeWith(t)
	expect(t, l, at, "ask "+mailA, true)
	expect(t, l, at, "ask "+mailB, true)
	l = reload(t, l, path)
	for k := range l.Agents()[0].Pending {
		if n := l.Approve("t", "a1", k); n != 1 {
			t.Fatalf("approved %d", n)
		}
		break
	}
	l = reload(t, l, path)
	if a := l.Agents()[0]; len(a.Pending) != 1 {
		t.Fatalf("pending %v", a.Pending)
	}
	expect(t, l, at, "ask "+mailA, false)
	expect(t, l, at, "ask "+mailB, false)
}
