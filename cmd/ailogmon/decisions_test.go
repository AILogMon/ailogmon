// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/AILogMon/ailogmon/internal/baseline"
	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/profile"
)

// pendingBaseline writes a baseline file with two pending behaviours.
func pendingBaseline(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte(`{"version":3,"agents":[{"tenant_id":"acme","agent_id":"A","active_from":"2026-12-01T00:00:00Z",`+
		`"features":{"tool\u001fdb.query":3},"pending":{"action\u001fdb.query delete":"2026-12-02T00:00:00Z","tool\u001fevil\u001b[2J":"2026-12-02T00:00:00Z"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func approve(path string, args ...string) error {
	return baselineCmd(append([]string{"approve", "-baseline-file", path, "-tenant", "acme", "-agent", "A"}, args...))
}

func pending(t *testing.T, path string) int {
	t.Helper()
	l := baseline.New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	return len(l.Agents()[0].Pending)
}

func history(args ...string) (string, error) {
	var out bytes.Buffer
	err := decisionsCmd(args, &out)
	return out.String(), err
}

func TestApproveIsRecorded(t *testing.T) {
	path, key := pendingBaseline(t), makeKey(t)
	log := path + decisionSuffix
	mail := "wei.lim@" + "example.com"
	if err := approve(path, "-by", mail, "-reason", "asked by jo@"+"example.com", "-signing-key", key, "action=db.query delete"); err != nil {
		t.Fatal(err)
	}
	if n := pending(t, path); n != 1 {
		t.Fatalf("%d pending", n)
	}
	if err := approve(path, "-by", "Wei", "-reason", "all", "-signing-key", key, "-all"); err != nil {
		t.Fatal(err)
	}
	// Nothing is left to approve, so nothing is recorded.
	if err := approve(path, "-by", "Wei", "-reason", "again", "-all"); err != nil {
		t.Fatal(err)
	}
	out, err := history("-decision-log", log, "-public-key", key+".pub")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"1  20", `tenant "acme" agent "A"`, "action=db.query delete\n", mail, "asked by [EMAIL]\n", osAccount(), "2 of 2 decisions", "Signatures: valid", `"tool=evil\x1b[2J"`} {
		if !strings.Contains(out, w) {
			t.Errorf("does not say %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Index(out, "asked") > strings.Index(out, "all") {
		t.Errorf("escape code or wrong order:\n%q", out)
	}
	out, err = history("-decision-log", log, "-json", "-agent", "A", "-tenant", "acme")
	var ds []evidence.Decision
	if err != nil || json.Unmarshal([]byte(out), &ds) != nil || len(ds) != 2 || ds[0].Items[0] != "action=db.query delete" {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := history("-decision-log", log, "-json", "-agent", "B"); err != nil || out != "[]\n" {
		t.Fatalf("%v %q", err, out)
	}
	if code, out, _ := runVerify("-public-key", key+".pub", log); code != 0 || !strings.Contains(out, "2 decisions, 2 have a signature, checked") || !strings.Contains(out, "decisions 1 to 2, head") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if out, err := history("-decision-log", log, "-public-key", makeKey(t)+".pub"); err == nil || out != "" {
		t.Fatalf("other key: %v\n%s", err, out)
	}

	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, bytes.Replace(b, []byte("asked"), []byte("Asked"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := history("-decision-log", log); err == nil || out != "" || !strings.Contains(err.Error(), "TAMPERED: line 1") {
		t.Fatalf("tampered: %v\n%s", err, out)
	}
	if code, _, _ := runVerify(log); code != 1 {
		t.Fatalf("tampered: exit %d", code)
	}
}

func TestApproveRefused(t *testing.T) {
	path := pendingBaseline(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no by": {"-reason", "r"}, "no reason": {"-by", "b"}, "blank": {"-by", " ", "-reason", "r"},
		"long by": {"-by", strings.Repeat("x", maxBy+1), "-reason", "r"}, "long reason": {"-by", "b", "-reason", strings.Repeat("x", maxReason+1)},
		"line break": {"-by", "b", "-reason", "a\nb"}, "escape": {"-by", "\x1b[2J", "-reason", "r"}, "C1": {"-by", "b\u009b", "-reason", "r"},
		"bidi": {"-by", "b\u202e", "-reason", "r"}, "not UTF-8": {"-by", "b", "-reason", "\xff"},
		"no key": {"-by", "b", "-reason", "r", "-signing-key", path + ".none"},
		"no dir": {"-by", "b", "-reason", "r", "-decision-log", filepath.Join(path+".none", "d")},
	} {
		if err := approve(path, append(args, "-all")...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A log that fails its check stops the approval.
	if err := os.WriteFile(path+decisionSuffix, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := approve(path, "-by", "b", "-reason", "r", "-all"); err == nil {
		t.Error("bad log: accepted")
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(before, now) {
		t.Fatalf("the baseline changed (%v)", err)
	}
}

// A bad argument stops the approval before anything is written.
func TestApproveArguments(t *testing.T) {
	path, key := pendingBaseline(t), makeKey(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const good = "action=db.query delete"
	for name, tc := range map[string]struct {
		args []string
		why  string
	}{
		"late key":        {[]string{"-by", "b", "-reason", "r", good, "-signing-key=" + key}, `"-signing-key=`},
		"late by":         {[]string{"-reason", "r", good, "-by", "b"}, `"-by"`},
		"after --":        {[]string{"-by", "b", "-reason", "r", "--", "-x=y"}, `"-x=y"`},
		"one not pending": {[]string{"-by", "b", "-reason", "r", good, "tool=nosuch"}, `agent "A": "tool=nosuch"`},
		"already normal":  {[]string{"-by", "b", "-reason", "r", "tool=db.query"}, `"tool=db.query"`},
		"other agent":     {[]string{"-by", "b", "-reason", "r", "-agent", "B", good}, `agent "B"`},
	} {
		if err := approve(path, tc.args...); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(before, now) {
		t.Errorf("the baseline changed (%v)", err)
	}
	if _, err := os.Stat(path + decisionSuffix); !os.IsNotExist(err) {
		t.Errorf("a decision was recorded (%v)", err)
	}
}

func TestDecisionsEmptyLog(t *testing.T) {
	log := filepath.Join(t.TempDir(), "d")
	for _, content := range []string{"", "\n"} {
		if err := os.WriteFile(log, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"-decision-log", log}, {"-decision-log", log, "-json"}} {
			if out, err := history(args...); err == nil || out != "" || !strings.Contains(err.Error(), "INCOMPLETE") {
				t.Errorf("%q: %v %q", content, err, out)
			}
		}
		if code, _, _ := runVerify(log); code != 3 {
			t.Errorf("%q: verify exit %d", content, code)
		}
	}
}

// One profile that cannot be recorded does not stop the others.
func TestRecordProfilesGoesOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d")
	profiles := make([]*profile.Profile, 3)
	for i, agent := range []string{"A", "B", "C"} {
		profiles[i] = &profile.Profile{ProfileID: agent, Content: []byte(agent)}
		profiles[i].Agent.ID = agent
	}
	for _, p := range profiles[:2] {
		p.ProposedBy = strings.Repeat("x", evidence.DefaultMaxLine) // too long to record
	}
	err := recordProfiles(path, nil, "acme", profiles)
	if err == nil || !strings.Contains(err.Error(), `agent "A"`) || !strings.Contains(err.Error(), `agent "B"`) {
		t.Errorf("error: %v", err)
	}
	if ds, err := evidence.ReadDecisions(path, nil); err != nil || len(ds) != 1 || ds[0].AgentID != "C" {
		t.Fatalf("%d records, %v", len(ds), err)
	}
}

// If the baseline cannot be saved, the record is there and a retry works.
func TestApproveSaveFails(t *testing.T) {
	path := pendingBaseline(t)
	if err := os.Mkdir(path+".tmp", 0o700); err != nil { // where Save writes first
		t.Fatal(err)
	}
	args := []string{"-by", "b", "-reason", "r", "action=db.query delete", "tool=evil\x1b[2J"}
	if err := approve(path, args...); err == nil || !strings.Contains(err.Error(), "run the command again") {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := approve(path, args...); err != nil || pending(t, path) != 0 {
		t.Fatal(err)
	}
	if ds, err := evidence.ReadDecisions(path+decisionSuffix, nil); err != nil || len(ds) != 2 {
		t.Fatalf("%d records, %v", len(ds), err)
	}
}

func TestApproveAtTheSameTime(t *testing.T) {
	path := pendingBaseline(t)
	var wg sync.WaitGroup
	// Different logs: the baseline itself must be locked too.
	for i, item := range []string{"action=db.query delete", "tool=evil\x1b[2J"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				err := approve(path, "-by", "b", "-reason", "r", "-decision-log", path+string(rune('a'+i)), item)
				if errors.Is(err, evidence.ErrStateInUse) {
					continue
				}
				if err != nil {
					t.Error(err)
				}
				return
			}
		}()
	}
	wg.Wait()
	if n := pending(t, path); n != 0 {
		t.Fatalf("%d approvals lost", n)
	}
}

func TestProfileInUse(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	example, err := os.ReadFile("../../examples/profiles/claims-triage-1.4.0.json")
	if err != nil {
		t.Fatal(err)
	}
	file, log := filepath.Join(dir, "p.json"), filepath.Join(state, "new", "baseline.json"+decisionSuffix)
	start := func(content []byte, digest string, records int) {
		t.Helper()
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
		ef := engineFlags{tenant: "acme", profiles: dir, format: "native", digest: digest, out: filepath.Join(state, "out"), baselineFile: strings.TrimSuffix(log, decisionSuffix)}
		eng, err := ef.build()
		if err != nil {
			t.Fatal(err)
		}
		eng.close()
		if ds, err := evidence.ReadDecisions(log, nil); records >= 0 && (err != nil || len(ds) != records) {
			t.Fatalf("%d records, want %d, %v", len(ds), records, err)
		}
	}
	t.Cleanup(func() { _ = cryptosuite.SetDigest(cryptosuite.DefaultDigest) })
	changed := bytes.Replace(example, []byte(`"risk": "low"`), []byte(`"risk": "high"`), 1)
	start(example, "sha256", 1)
	start(example, "sha256", 1)
	start(example, "sha384", 1) // another digest is no change
	start(changed, "sha256", 2)
	start(changed, "sha256", 2)
	start(example, "sha256", 3) // back again
	out, err := history("-decision-log", log)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"profile_in_use", "example.owner", "example.security", "2026-12-11T01:00:00Z", "1.4.0", cryptosuite.Sum(changed)} {
		if !strings.Contains(out, w) {
			t.Errorf("does not say %q:\n%s", w, out)
		}
	}
	// A log that cannot be written does not stop the start.
	if err := os.WriteFile(log, []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start(changed, "sha256", -1)
	if b, err := os.ReadFile(log); err != nil || string(b) != "damaged\n" {
		t.Fatalf("the damaged log changed: %q %v", b, err)
	}
}

// A file name can come from outside, so no error may print it as it is.
func TestDecisionLogNameIsPrintable(t *testing.T) {
	path := pendingBaseline(t)
	log := filepath.Join(filepath.Dir(path), "none\x1b[2J", "d")
	_, readErr := history("-decision-log", log)
	for name, err := range map[string]error{
		"decisions": readErr,
		"approve":   approve(path, "-by", "b", "-reason", "r", "-decision-log", log, "-all"),
	} {
		if err == nil || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%s: %q", name, err)
		}
	}
}
