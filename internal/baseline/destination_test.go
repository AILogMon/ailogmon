// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/mapping"
	"github.com/AILogMon/ailogmon/internal/redact"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

// sendEvent maps a real span, so the URI fields are what production sets.
func sendEvent(at time.Time, uri string) *event.Event {
	sp := td.ToolSpan(1, "http.post", td.S("ailogmon.resource.action", "send"), td.S("ailogmon.resource.uri", uri))
	sp.EndTimeUnixNano = uint64(at.UnixNano())
	e := mapping.Spans("t", []*tracepb.ResourceSpans(td.Batch(sp)), at)[0]
	noteSessions++
	e.AgentID, e.SessionID = "a1", fmt.Sprintf("n%d", noteSessions)
	return &e
}

func activeSending(t *testing.T, l *Learner, uris ...string) time.Time {
	t.Helper()
	l.MinLearn, l.MinSessions = time.Hour, 0
	for _, u := range append(uris, "https://first.sg/") {
		l.Observe(sendEvent(t0, u), nil)
	}
	at := t0.Add(2 * time.Hour)
	l.Observe(sendEvent(at, "https://first.sg/"), nil)
	if !l.Agents()[0].Active() {
		t.Fatal("not active")
	}
	return at
}

func expectSend(t *testing.T, l *Learner, at time.Time, uri string, alerts bool) []detect.Finding {
	t.Helper()
	fs := l.Observe(sendEvent(at, uri), nil)
	if got := fmt.Sprint(rules(fs)); (got == "[baseline_new_destination]") != alerts || (!alerts && len(fs) != 0) {
		t.Errorf("%q: findings %s, want alert %v", uri, got, alerts)
	}
	return fs
}

// destKeys returns every learned and pending destination key.
func destKeys(a Agent) []string {
	var out []string
	add := func(k string) {
		if kind, key := SplitKey(k); kind == KindEgress {
			out = append(out, key)
		}
	}
	for k := range a.Features {
		add(k)
	}
	for k := range a.Pending {
		add(k)
	}
	sort.Strings(out)
	return out
}

// rawDestination is how versions before redaction computed the stored key.
func rawDestination(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme == "" {
		return uri
	}
	if u.Scheme == "mailto" {
		if i := strings.LastIndex(u.Opaque, "@"); i >= 0 {
			return "mailto:" + strings.ToLower(u.Opaque[i+1:])
		}
		return "mailto:" + u.Opaque
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	return strings.ToLower(u.Scheme+"://"+u.Host) + "/" + strings.Join(segs[:min(len(segs), 2)], "/")
}

// writeRaw writes a file of an older version, with raw destinations.
func writeRaw(t *testing.T, version int, learned, pending []string) string {
	t.Helper()
	a := Agent{TenantID: "t", AgentID: "a1", FirstSeen: t0, LastSeen: t0, ActiveFrom: t0, Sessions: 60,
		Features: map[string]int{Key(KindTool, "http.post"): 9, Key(KindAction, "http.post send"): 9}, Pending: map[string]time.Time{}}
	for _, u := range learned {
		a.Features[Key(KindEgress, rawDestination(u))] = 3
	}
	for _, u := range pending {
		a.Pending[Key(KindEgress, rawDestination(u))] = t0
	}
	b, err := json.Marshal(map[string]any{"version": version, "agents": []Agent{a}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// A fixed key, so that fingerprints are the same in every run.
	if err := os.WriteFile(keyPath(path), []byte("hmac-sha256:"+strings.Repeat("0f", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, path string) *Learner {
	t.Helper()
	l := New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	return l
}

func expectNoRaw(t *testing.T, path string, raws ...string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		if bytes.Contains(bytes.ToLower(b), []byte(strings.ToLower(raw))) {
			t.Errorf("baseline file holds %q:\n%s", raw, b)
		}
	}
}

func TestRedactedDestinationsStayDistinct(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	known, other := "https://crm.sg/"+mailA+"/x?token=abc", "https://crm.sg/"+mailB+"/x"
	badA, badB := "http://u:p/w1@crm.sg/", "http://u:p/w2@crm.sg/" // do not parse, so they are used whole
	l := New(nil)
	at := activeSending(t, l, known, badA)
	for _, step := range []string{"in memory", "after save and load"} {
		t.Run(step, func(t *testing.T) {
			expectSend(t, l, at, known, false)
			expectSend(t, l, at, badA, false)
			fs := expectSend(t, l, at, other, step == "in memory")
			fs = append(fs, expectSend(t, l, at, badB, step == "in memory")...)
			for _, f := range fs {
				if strings.Contains(f.Summary, "siti") || strings.Contains(f.Summary, "w2") || !anyPrint.MatchString(f.Summary) {
					t.Errorf("summary %q", f.Summary)
				}
			}
		})
		l = reload(t, l, path)
	}
	expectSend(t, l, at, "https://crm.sg/x"+mailB, true)
	expectNoRaw(t, path, "wei.lim", "siti.tan", "p/w", "abc")
}

func TestUnchangedDestinationKeys(t *testing.T) {
	l := New(nil)
	// Only the message ID and the query are redacted, or the user of a mail
	// address, so the destinations have no fingerprint.
	at := activeSending(t, l, "https://Slack.com/archives/C1/p12345678?token=abc", "mailto:"+mailA)
	fs := expectSend(t, l, at, "https://slack.com/archives/C2", true)
	if len(fs) == 1 && !strings.HasPrefix(fs[0].Summary, "new destination: https://slack.com/archives/C2 not seen") {
		t.Errorf("summary %q", fs[0].Summary)
	}
	want := "[https://first.sg/ https://slack.com/archives/C1 https://slack.com/archives/C2 mailto:example.com]"
	l = reload(t, l, filepath.Join(t.TempDir(), "baseline.json"))
	if got := fmt.Sprint(destKeys(l.Agents()[0])); got != want {
		t.Errorf("keys %s, want %s", got, want)
	}
}

// Host names are compared in lower case, where a key is not recognised.
func TestSecretInHostName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	id := "AKIA" + strings.Repeat("Q7", 8)
	l := New(nil)
	at := activeSending(t, l, "https://"+id+".evil.com/")
	expectSend(t, l, at, "HTTPS://"+id+".Evil.com/", false)
	l = reload(t, l, path)
	expectSend(t, l, at, "https://"+id+".evil.com/", false)
	expectNoRaw(t, path, id)
}

// What shows that a segment holds a password can come after the two segments
// that make up a destination.
func TestSecretWithContextAfterTheCut(t *testing.T) {
	for _, tail := range []string{"/w@b.sg", "/x/y/w@b.sg", "?to=w@b.sg"} {
		path := filepath.Join(t.TempDir(), "baseline.json")
		known := "https://a.sg/r/http:%252F%252Fwei:s3cret"
		l := New(nil)
		at := activeSending(t, l, known+tail)
		expectSend(t, l, at, known+tail, false)
		for _, f := range expectSend(t, l, at, known+"2"+tail, true) {
			if strings.Contains(f.Summary, "s3cret") {
				t.Errorf("summary %q", f.Summary)
			}
		}
		l = reload(t, l, path)
		expectNoRaw(t, path, "s3cret")
		expectSend(t, l, at, known+tail, false)
		expectSend(t, l, at, known, false) // the same destination, whatever follows
	}
}

func TestSecretInMailDomain(t *testing.T) {
	id := "AKIA" + strings.Repeat("Q7", 8)
	l := New(nil)
	at := activeSending(t, l, "mailto:a@"+id+".evil.com")
	expectSend(t, l, at, "mailto:b@"+strings.ToLower(id)+".evil.com", false)
	path := filepath.Join(t.TempDir(), "baseline.json")
	reload(t, l, path)
	expectNoRaw(t, path, id)
}

// Destinations are compared whole, but the work on a huge one is small, and
// little of it is kept.
func TestHugeDestination(t *testing.T) {
	for name, unit := range map[string]string{"encoded": "%2525", "segments": "/", "host": "a"} {
		t.Run(name, func(t *testing.T) {
			uri := "https://a.sg/x" + strings.Repeat(unit, 4<<20/len(unit))
			if name == "host" {
				uri = strings.Replace(uri, "/x", "", 1)
			}
			e := sendEvent(t0, uri)
			l := New(nil)
			at := activeSending(t, l)
			e.End = at
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			fs := l.Observe(e, nil)
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			mem := after.TotalAlloc - before.TotalAlloc
			t.Logf("%v, %d MB", took, mem>>20)
			if len(fs) != 1 || len(fs[0].Summary) > 2*redact.MaxURI || took > 5*time.Second || mem > 128<<20 {
				t.Errorf("%d findings, %v, %d bytes allocated", len(fs), took, mem)
			}
			for _, k := range destKeys(l.Agents()[0]) {
				if len(k) > redact.MaxURI+20 {
					t.Errorf("stored key has %d bytes", len(k))
				}
			}
			expectSend(t, l, at, uri, false)
			if name != "segments" { // one that differs only beyond the limit
				expectSend(t, l, at, uri+"b", true)
			}
		})
	}
}

func TestLoadConvertsDestinations(t *testing.T) {
	learned := []string{"https://crm.sg/" + mailA, "https://a.sg/x", "http://u:p/w1@crm.sg/", "mailto:" + mailA, "mailto:x@intranet",
		"mailto:" + strings.Repeat("[USER],", redact.MaxURI/5)} // over the limit, but redaction does not change it
	pending := []string{"https://crm.sg/" + mailB, "https://b.sg/y"}
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint("version ", version), func(t *testing.T) {
			path := writeRaw(t, version, learned, pending)
			l := reload(t, load(t, path), path)
			expectNoRaw(t, path, "wei.lim", "siti.tan", "p/w1")
			saved, _ := os.ReadFile(path)
			l = reload(t, l, path)
			if again, _ := os.ReadFile(path); !bytes.Equal(saved, again) || !bytes.Contains(saved, []byte(`"version": 3`)) {
				t.Errorf("loading a converted file changed it:\n%s\n%s", saved, again)
			}
			a := l.Agents()[0]
			if len(a.Features) != 2+len(learned) || len(a.Pending) != len(pending) || a.Features[Key(KindEgress, "https://a.sg/x")] != 3 ||
				a.Features[Key(KindEgress, "mailto:example.com")] != 3 {
				t.Fatalf("lost behaviours: %v", destKeys(a))
			}
			at := t0.Add(time.Hour)
			for _, u := range append(learned, pending...) {
				expectSend(t, l, at, u, false)
			}
			expectSend(t, l, at, "https://crm.sg/x"+mailA, true)
		})
	}
}

// Version 2 files already have redacted arguments, which stay as they are.
func TestLoadVersion2KeepsArguments(t *testing.T) {
	path := writeRaw(t, 2, nil, nil)
	b, _ := os.ReadFile(path)
	// Computed outside this package from the key that writeRaw sets.
	key := Key(KindArg, "crm.note note=[EMAIL]#h"+argPrint)
	k, _ := json.Marshal(key)
	b = bytes.Replace(b, []byte(`"features":{`), []byte(`"features":{"tool\u001fcrm.note":1,`+string(k)+`:4,`), 1)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	l := load(t, path)
	expect(t, l, t0.Add(time.Hour), mailA, false)
	if n := l.Agents()[0].Features[key]; n != 5 {
		t.Errorf("seen %d times, want 5: %v", n, l.Agents()[0].Features)
	}
}

const argPrint = "70b2b19a5ec3"

func TestDestinationThatCopiesAFingerprintIsNew(t *testing.T) {
	secret := "https://crm.sg/" + mailB
	first := writeRaw(t, 2, []string{secret}, nil)
	stored := destKeys(load(t, first).Agents()[0])[0]
	mark := anyPrint.FindString(stored)
	if mark == "" {
		t.Fatalf("no fingerprint in %q", stored)
	}
	escaped := strings.Replace("https://crm.sg/x"+mark, "#", "%23", 1) // "#h..." in the path
	bad := "not a uri " + mark
	at := t0.Add(time.Hour)

	t.Run("sent to a learner that knows the original", func(t *testing.T) {
		l := reload(t, load(t, first), first)
		for _, u := range []string{stored, strings.Replace(stored, "#", "%23", 1), escaped, bad} {
			expectSend(t, l, at, u, true)
			expectSend(t, l, at, u, false) // pending: reported once
		}
		expectSend(t, l, at, secret, false)
	})
	// A raw destination in an old file must not stand for the original.
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint("in a file of version ", version), func(t *testing.T) {
			path := writeRaw(t, version, []string{escaped}, []string{bad})
			l := reload(t, load(t, path), path)
			for _, k := range destKeys(l.Agents()[0]) {
				if len(anyPrint.FindAllString(k, -1)) != 2 {
					t.Errorf("%q has no fingerprint of its own", k)
				}
			}
			expectSend(t, l, at, escaped, false)
			expectSend(t, l, at, bad, false)
			expectSend(t, l, at, secret, true)
		})
	}
}

func TestArgumentAndDestinationFingerprintsDiffer(t *testing.T) {
	l := New(nil)
	text := "http.post to=" + mailA
	arg := fingerprint(l.key, "t", "a1", KindArg, text)
	if dest := fingerprint(l.key, "t", "a1", KindEgress, text); arg == dest {
		t.Error("an argument and a destination with the same text share a fingerprint")
	}
}

// randomURI returns a URI from a small set, so that destinations repeat, or a
// copy of a key of a.
func randomURI(r *rand.Rand, a Agent) string {
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	if keys := destKeys(a); len(keys) > 0 && r.IntN(6) == 0 {
		return strings.Replace(pick(keys...), "#", pick("#", "%23"), 1)
	}
	switch r.IntN(8) {
	case 0:
		return "mailto:" + pick(mailA, mailB, "a@A.sg,"+mailA, "a%40b.sg", "c%40b.sg", "x@"+strings.Repeat("9", 8)+".sg")
	case 1:
		return pick("queue ", "http://u:p/", "%zz") + pick(mailA, mailB, "?token=a", "?token=b", "x@h")
	}
	return pick("https", "HTTPS", "s3") + "://" + pick("", "", "good.sg@", "u:p@", "u:q@") + pick("a.sg", "A.sg", "b.sg:80", "hooks.slack"+".com") + "/" +
		pick("", "services/", "x/", "/") + pick("", "a", mailA, mailB, "wei.lim%40example.com", "%2577ei.lim%40example.com", "%ff", "%fe", "%EF%BF%BD", "%3Ftoken=a", "%3Ftoken=b", "T0/B0/s1", "T0/B0/s2") +
		pick("", "/"+mailA, "?sig=a", "#token=b")
}

// The rule for destinations: one alerts exactly when its raw form was not seen
// before, in any order and across restarts, whatever the file version.
func TestDestinationsMatchRawValues(t *testing.T) {
	for seed := range uint64(4) {
		for _, version := range []int{1, 2, 3} {
			t.Run(fmt.Sprintf("seed %d version %d", seed, version), func(t *testing.T) {
				r := rand.New(rand.NewPCG(seed, 1))
				seen := map[string]bool{}
				var learned, pending []string
				for i := range 15 {
					u := randomURI(r, Agent{})
					d := rawDestination(u)
					if i%3 == 0 && !seen[d] {
						pending = append(pending, u)
					} else {
						learned = append(learned, u)
					}
					if version < 3 && !utf8.ValidString(d) {
						// The file has lost the bytes that are not valid UTF-8
						// and, as before, stands for the text that is left.
						d = jsonText(d)
					}
					seen[d] = true
				}
				path := writeRaw(t, version, learned, pending)
				l, at := New(nil), t0.Add(2*time.Hour)
				if version == 3 { // learned from events, not from a file
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if err := l.Load(path); err != nil {
					t.Fatal(err)
				}
				if version == 3 {
					at = activeSending(t, l, append(learned, pending...)...)
					seen["https://first.sg/"] = true
				}
				for i := range 120 {
					if i%30 == 29 {
						if i%60 == 59 {
							l.Approve("t", "a1")
						}
						l = reload(t, l, path)
					}
					u := randomURI(r, l.Agents()[0])
					d := rawDestination(u)
					expectSend(t, l, at, u, !seen[d])
					seen[d] = true
				}
				for _, k := range destKeys(l.Agents()[0]) {
					if text := printSuffix.ReplaceAllString(k, ""); redact.URI(text) != text {
						t.Errorf("stored key %q is not redacted", k)
					}
				}
				expectNoRaw(t, path, "wei.lim", "siti.tan", "u:p@", "u:q@")
			})
		}
	}
}

func TestLoadRejectsUnknownVersions(t *testing.T) {
	for _, version := range []int{-1, 0, 4} {
		path := writeRaw(t, version, nil, nil)
		if err := New(nil).Load(path); err == nil || !strings.Contains(err.Error(), "unsupported") {
			t.Errorf("version %d: %v", version, err)
		}
	}
}
