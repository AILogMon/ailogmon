// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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
	return l, teach(t, l, notes...)
}

// teach makes a new learner learn the notes and become active. It returns the
// time at which it is active.
func teach(t *testing.T, l *Learner, notes ...string) time.Time {
	t.Helper()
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
	return at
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

// Two values that differ only in the character that the limit cuts are two
// behaviours: the bytes before the cut already differ.
func TestCutCharacterStaysDistinct(t *testing.T) {
	known := strings.Repeat("x", event.MaxArgLen-1)
	l, at := activeWith(t, known+"é")
	expect(t, l, at, known+"é", false)
	expect(t, l, at, known+"语", true)
}

// Values with the same first 64 bytes are one behaviour, also if redaction
// changes only the later one because of text beyond the limit.
func TestEqualRawValuesUnchangedFirst(t *testing.T) {
	mail := pad + strings.Repeat("x", event.MaxArgLen-len(pad)-3) + "@ab"
	l, at := activeWith(t, mail+" one")
	expect(t, l, at, mail+".sg two", false)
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
	learned := []string{"anyone", "ask " + mailA, pad + token, pad + "  " + mailA, mailA + " " + long, long}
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

// A version 1 file has lost the bytes of a character that the limit cut, so
// the value cannot be told from others that differ only there: it alerts once
// more, and so does every other one.
func TestLoadVersion1CutCharacter(t *testing.T) {
	known := strings.Repeat("x", event.MaxArgLen-1)
	path := writeV1(t, []string{known + "é"}, []string{"y" + known[1:] + "é"})
	l := New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	if a := l.Agents()[0]; len(a.Features) != 2 || len(a.Pending) != 1 {
		t.Fatalf("lost behaviours:\n%s", argKeys(a))
	}
	at := t0.Add(time.Hour)
	values := []string{known + "语", known + "é", "y" + known[1:] + "é"}
	for _, v := range values {
		expect(t, l, at, v, true)
	}
	l = reload(t, l, path)
	for _, v := range values {
		expect(t, l, at, v, false)
	}
}

// randomNote returns a note from a small set, so that values repeat. Most are
// near the limit and differ in cut characters, in what redaction changes
// before, across or beyond the limit, or in a fingerprint copied from a.
func randomNote(r *rand.Rand, a Agent) string {
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	if r.IntN(8) == 0 {
		var copies []string
		for _, k := range strings.Split(argKeys(a), "\n") {
			if _, v, ok := strings.Cut(k, "note="); ok && len(v) <= event.MaxArgLen && anyPrint.MatchString(v) {
				copies = append(copies, v)
			}
		}
		if len(copies) > 0 {
			sort.Strings(copies) // map order must not change the run
			return pick(copies...) + pick("", " one", " "+mailA)
		}
	}
	head := pick("", "语", mailA+" ", mailB+" ", "\uFFFD")
	fill := event.MaxArgLen - len(head) - r.IntN(5)
	body := pick("", strings.Repeat("x", fill), strings.Repeat("x", fill-4)+" a@b", strings.Repeat("x", 42)+" ")
	return "n" + head + body + pick("", "é", "è", "语", "诮", "😀", "😁", "\uFFFD", "@ab", "@ab.sg", ".sg one", " "+mailA, " "+mailB)
}

// The rule for arguments: a value alerts exactly when no value with the same
// first 64 raw bytes was seen before, in any order and across restarts.
func TestArgumentsMatchRawValues(t *testing.T) {
	cut := func(v string) string { return v[:min(len(v), event.MaxArgLen)] }
	for seed := range uint64(20) {
		for _, version1 := range []bool{false, true} {
			t.Run(fmt.Sprintf("seed %d version1 %v", seed, version1), func(t *testing.T) {
				r := rand.New(rand.NewPCG(seed, 1))
				seen := map[string]bool{"first": true}
				var learned, pending []string
				for i := range 15 {
					v := randomNote(r, Agent{})
					if version1 && i%3 == 0 && !seen[cut(v)] {
						pending = append(pending, v)
					} else {
						learned = append(learned, v)
					}
					// Version 1 files lose the bytes of a cut character.
					seen[cut(v)] = !version1 || utf8.ValidString(cut(v))
				}
				path := filepath.Join(t.TempDir(), "baseline.json")
				if version1 {
					path = writeV1(t, append(learned, "first"), pending)
				}
				// A fixed key, so that copied fingerprints are the same in every run.
				if err := os.WriteFile(keyPath(path), []byte("hmac-sha256:"+strings.Repeat("0f", 32)), 0o600); err != nil {
					t.Fatal(err)
				}
				l, at := New(nil), t0.Add(2*time.Hour)
				if err := l.Load(path); err != nil {
					t.Fatal(err)
				}
				if !version1 {
					at = teach(t, l, learned...)
				}
				for i := range 300 {
					if i%50 == 49 {
						if i%100 == 99 {
							l.Approve("t", "a1")
						}
						l = reload(t, l, path)
					}
					v := randomNote(r, l.Agents()[0])
					expect(t, l, at, v, !seen[cut(v)])
					seen[cut(v)] = true
				}
				if !anyPrint.MatchString(argKeys(l.Agents()[0])) {
					t.Error("no value had a fingerprint")
				}
			})
		}
	}
}

func TestApproveRedactedArgument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	l, at := activeWith(t)
	expect(t, l, at, "ask "+mailA, true)
	expect(t, l, at, "ask "+mailB, true)
	l = reload(t, l, path)
	for k := range l.Agents()[0].Pending {
		if n := len(l.Approve("t", "a1", k)); n != 1 {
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

var anyPrint = regexp.MustCompile(`#h[0-9a-f]{12}`)

// printOf returns "#h<fingerprint>" of a note, as an alert for agent a1 shows
// it. It uses a separate learner, so l and the saved file do not learn it.
func printOf(t *testing.T, path, note string) string {
	t.Helper()
	m := New(nil)
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	fs := expect(t, m, t0.Add(3*time.Hour), note, true)
	if len(fs) != 1 || !anyPrint.MatchString(fs[0].Summary) {
		t.Fatalf("no fingerprint in %v", fs)
	}
	return anyPrint.FindString(fs[0].Summary)
}

// An agent that sends the text of a known key sends a new value.
func TestValueThatCopiesAKeyIsNew(t *testing.T) {
	// The redacted form of edge is 50 bytes, so a fingerprint ends at the limit.
	edge := strings.Repeat("x", 42) + " " + mailA
	long := pad + "  " + mailB // [TRUNCATED] after conversion
	path := writeV1(t, []string{"ask " + mailA, edge, long}, nil)
	l := New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	copies := map[string]string{}
	for k := range l.Agents()[0].Features {
		if _, v, ok := strings.Cut(k, "note="); ok {
			switch {
			case strings.HasPrefix(v, "ask"):
				copies["short"] = v
			case strings.HasPrefix(v, cutValue):
				copies[v] = v
			}
		}
	}
	at := t0.Add(time.Hour)
	expect(t, l, at, edge, false)
	for k := range l.Agents()[0].Features {
		if _, v, _ := strings.Cut(k, "note="); strings.HasPrefix(v, "xxx") && strings.Contains(v, "[EMAIL]#h") {
			if len(v) != event.MaxArgLen {
				t.Fatalf("%q does not end at the limit", v)
			}
			copies["only after the cut"] = v + " and more"
		}
	}
	if len(copies) < 3 {
		t.Fatalf("setup: %v", copies)
	}
	for name, v := range copies {
		t.Run(name, func(t *testing.T) {
			expect(t, l, at, v, true)
			expect(t, l, at, v, false) // pending: reported once
		})
	}
	l = reload(t, l, path)
	for _, v := range copies {
		expect(t, l, at, v, false)
	}
	for _, v := range []string{"ask " + mailA, edge, long} {
		expect(t, l, at, v, false)
	}
}

// A stored value that ends in the fingerprint of another value must not
// stand for that value after a reload.
func TestCopiedFingerprintDoesNotHideAValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	l, at := activeWith(t)
	l = reload(t, l, path)
	secret := "send " + mailB
	fake := "weekly report" + printOf(t, path, secret)
	expect(t, l, at, fake, true)
	l.Approve("t", "a1")
	l = reload(t, l, path)
	expect(t, l, at, fake, false)
	fs := expect(t, l, at, secret, true)
	if len(fs) == 1 && !strings.Contains(fs[0].Summary, "note=send [EMAIL]#h") {
		t.Errorf("summary %q", fs[0].Summary)
	}
}

func TestLoadConvertsVersion1FingerprintLikeValue(t *testing.T) {
	secret := "send " + mailB
	first := writeV1(t, nil, nil)
	copied := printOf(t, first, secret) // creates the key file
	learned, pending := "weekly report"+copied, "monthly report"+copied
	path := writeV1(t, []string{learned}, []string{pending})
	key, err := os.ReadFile(keyPath(first))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath(path), key, 0o600); err != nil {
		t.Fatal(err)
	}
	l := New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"converted", "saved and loaded"} {
		keys := argKeys(l.Agents()[0])
		for _, v := range []string{learned, pending} {
			if !regexp.MustCompile(`note=` + v + `#h[0-9a-f]{12}(\n|$)`).MatchString(keys) {
				t.Errorf("%s: %q has no fingerprint of its own:\n%s", step, v, keys)
			}
		}
		l = reload(t, l, path)
	}
	at := t0.Add(time.Hour)
	expect(t, l, at, learned, false)
	expect(t, l, at, pending, false)
	expect(t, l, at, secret, true)
}

func TestFingerprintsDifferByTenantAndAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	// The first and the last differ only in where the tenant ends.
	ids := [][2]string{{"t", "a1"}, {"t", "a2"}, {"u", "a1"}, {"ta", "1"}}
	l := New(nil)
	observe := func() {
		for _, id := range ids {
			e := noteEvent(t0, "ask "+mailA)
			e.TenantID, e.AgentID = id[0], id[1]
			l.Observe(e, nil)
		}
	}
	observe()
	l = reload(t, l, path)
	observe() // the same agent gets the same fingerprint after a reload
	seen := map[string]string{}
	for _, a := range l.Agents() {
		keys := argKeys(a)
		if got := anyPrint.FindAllString(keys, -1); len(got) != 1 {
			t.Fatalf("%s/%s: keys\n%s", a.TenantID, a.AgentID, keys)
		}
		p, id := anyPrint.FindString(keys), a.TenantID+"/"+a.AgentID
		if other, ok := seen[p]; ok {
			t.Errorf("%s and %s share fingerprint %s", other, id, p)
		}
		seen[p] = id
	}
	if len(seen) != len(ids) {
		t.Errorf("%d fingerprints for %d agents", len(seen), len(ids))
	}
}

// A file without a version could hold raw values, so it is not guessed at.
func TestLoadRejectsFileWithoutVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte(`{"agents": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(nil).Load(path); err == nil {
		t.Fatal("a baseline file without a version was accepted")
	}
}
