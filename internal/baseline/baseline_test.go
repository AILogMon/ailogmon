// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/profile"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

type gen struct{ n int }

func (g *gen) ev(at time.Time, sess, tool, action, class, uri string) *event.Event {
	g.n++
	return &event.Event{
		EventID: fmt.Sprintf("e%d", g.n), TenantID: "t", AgentID: "a1", AgentVersion: "1",
		SessionID: sess, Operation: event.OpExecuteTool, ToolName: tool, ResourceAction: action,
		DataClass: class, ResourceURI: uri, End: at,
	}
}

func rules(fs []detect.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return out
}

// learn feeds days*perDay sessions of read -> post, one per hour.
func learn(l *Learner, g *gen, days, perDay int) time.Time {
	var at time.Time
	for d := 0; d < days; d++ {
		for k := 0; k < perDay; k++ {
			at = t0.AddDate(0, 0, d).Add(time.Duration(k) * time.Hour)
			sess := fmt.Sprintf("s%d-%d", d, k)
			for _, f := range l.Observe(g.ev(at, sess, "db.read", "read", "internal", ""), nil) {
				if f.Rule != RuleLearned && f.Rule != RuleUnusedTool {
					panic(f.Summary)
				}
			}
			l.Observe(g.ev(at.Add(time.Second), sess, "chat.post", "send", "internal", "https://chat.example/c/team/msg123"), nil)
		}
	}
	l.CloseIdle(0, at.Add(time.Hour))
	return at
}

func newLearner() *Learner {
	l := New(nil)
	l.MinSessions = 20
	return l
}

func TestColdStart(t *testing.T) {
	l := newLearner()
	g := &gen{}
	// 6 days of 5 sessions: enough sessions, not enough days.
	at := learn(l, g, 6, 5)
	if l.Agents()[0].Active() {
		t.Fatal("active before 7 days")
	}
	// Day 8: active now; the first event reports activation, nothing else.
	fs := l.Observe(g.ev(at.Add(48*time.Hour), "x", "db.read", "read", "internal", ""), nil)
	if len(fs) != 1 || fs[0].Rule != RuleLearned {
		t.Fatalf("activation: %v", rules(fs))
	}
}

func TestQuietAgentLearnsLonger(t *testing.T) {
	l := newLearner()
	g := &gen{}
	learn(l, g, 10, 1) // 10 sessions over 10 days: below MinSessions
	if l.Agents()[0].Active() {
		t.Fatal("quiet agent active after 10 days with 10 sessions")
	}
	fs := l.Observe(g.ev(t0.AddDate(0, 0, 31), "late", "db.read", "read", "internal", ""), nil)
	if len(fs) == 0 || fs[0].Rule != RuleLearned {
		t.Fatalf("MaxLearn did not activate: %v", rules(fs))
	}
}

func active(t *testing.T) (*Learner, *gen, time.Time) {
	t.Helper()
	l := newLearner()
	g := &gen{}
	at := learn(l, g, 8, 5).Add(24 * time.Hour)
	l.Observe(g.ev(at, "warm", "db.read", "read", "internal", ""), nil)
	if !l.Agents()[0].Active() {
		t.Fatal("not active")
	}
	return l, g, at
}

func TestNewBehaviours(t *testing.T) {
	l, g, at := active(t)
	cases := []struct {
		e    *event.Event
		want []string
	}{
		// known: same channel, different message ID
		{g.ev(at, "n1", "chat.post", "send", "internal", "https://chat.example/c/team/msg999"), nil},
		{g.ev(at, "n2", "chat.post", "send", "internal", "https://chat.example/c/external-guests/m1"), []string{"baseline_new_destination"}},
		{g.ev(at, "n3", "db.read", "delete", "internal", ""), []string{"baseline_new_action", "baseline_new_data_class"}},
		{g.ev(at, "n4", "db.export", "read", "internal", ""), []string{"baseline_new_tool", "baseline_new_action", "baseline_new_data_class"}},
		// reported once: pending until approved
		{g.ev(at, "n5", "db.export", "read", "internal", ""), nil},
	}
	for i, c := range cases {
		got := rules(l.Observe(c.e, nil))
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
	// Transition between known tools in a new order.
	l.Observe(g.ev(at, "n6", "chat.post", "send", "internal", "https://chat.example/c/team/x"), nil)
	if got := rules(l.Observe(g.ev(at, "n6", "db.read", "read", "internal", ""), nil)); fmt.Sprint(got) != "[baseline_new_transition]" {
		t.Errorf("transition: %v", got)
	}
	if n := len(l.Approve("t", "a1")); n != 7 {
		t.Errorf("approved %d", n)
	}
	l.Approve("t", "a1")
	if got := rules(l.Observe(g.ev(at, "n7", "db.read", "delete", "internal", ""), nil)); len(got) != 0 {
		t.Errorf("after approval: %v", got)
	}
}

func TestArgsAndSeverity(t *testing.T) {
	l, g, at := active(t)
	e := g.ev(at, "a", "chat.post", "send", "internal", "https://chat.example/c/team/1")
	e.Args = map[string]string{"scope": "org"}
	fs := l.Observe(e, nil)
	if fmt.Sprint(rules(fs)) != "[baseline_new_argument]" || fs[0].Severity != detect.SevMedium {
		t.Fatalf("arg: %v", fs)
	}
	e = g.ev(at, "b", "chat.post", "send", "confidential-pii", "https://chat.example/c/team/1")
	fs = l.Observe(e, nil)
	if len(fs) != 1 || fs[0].Severity != detect.SevHigh {
		t.Fatalf("sensitive class: %+v", fs)
	}
}

func TestViolationsAreNotLearned(t *testing.T) {
	l := newLearner()
	g := &gen{}
	viol := []detect.Finding{{Kind: "violation", Rule: "undeclared_tool"}}
	l.Observe(g.ev(t0, "v", "shell.exec", "execute", "internal", ""), viol)
	_, g2, at := func() (*Learner, *gen, time.Time) {
		at := learn(l, g, 8, 5).Add(24 * time.Hour)
		l.Observe(g.ev(at, "warm", "db.read", "read", "internal", ""), nil)
		return l, g, at
	}()
	got := rules(l.Observe(g2.ev(at, "later", "shell.exec", "execute", "internal", ""), nil))
	if len(got) == 0 || got[0] != "baseline_new_tool" {
		t.Fatalf("violating behaviour was learned: %v", got)
	}
}

func TestRateSpike(t *testing.T) {
	l, g, at := active(t)
	var spikes int
	for i := 0; i < 10; i++ {
		for _, f := range l.Observe(g.ev(at.Add(time.Duration(i)*time.Second), "busy", "db.read", "read", "internal", ""), nil) {
			if f.Rule == RuleRate {
				spikes++
			}
		}
	}
	// learned sessions have 2 calls: limit is max(2*2, 2+0) = 4, reported once
	if spikes != 1 {
		t.Fatalf("spikes %d", spikes)
	}
}

func TestAutoAbsorb(t *testing.T) {
	l, g, at := active(t)
	l.AutoAbsorb = true
	l.Observe(g.ev(at, "x", "db.export", "read", "internal", ""), nil)
	if got := rules(l.Observe(g.ev(at, "y", "db.export", "read", "internal", ""), nil)); len(got) != 0 {
		t.Fatalf("not absorbed: %v", got)
	}
}

func TestUnusedDeclaredTools(t *testing.T) {
	st := profile.NewStore()
	p := &profile.Profile{ProfileID: "a1@1", Platform: "sdk", Agent: profile.Agent{ID: "a1", Version: "1"}, ProposedBy: "o", ApprovedBy: "s",
		Tools: []profile.Tool{{Name: "db.read"}, {Name: "chat.post"}, {Name: "db.drop"}}}
	if err := st.Add("t", p); err != nil {
		t.Fatal(err)
	}
	l := New(st)
	l.MinSessions = 20
	g := &gen{}
	at := learn(l, g, 7, 5).Add(24 * time.Hour)
	fs := l.Observe(g.ev(at, "w", "db.read", "read", "internal", ""), nil)
	if fmt.Sprint(rules(fs)) != "[baseline_active baseline_unused_declared_tool]" {
		t.Fatalf("got %v", rules(fs))
	}
}

func TestDestination(t *testing.T) {
	for in, want := range map[string]string{
		"https://Slack.com/archives/C1/p123": "https://slack.com/archives/C1",
		"mailto:Bob@Acme.SG":                 "mailto:acme.sg",
		"s3://bucket/a/b/c":                  "s3://bucket/a/b",
		"queue-name":                         "queue-name",
	} {
		if got, shown := destination(&event.Event{ResourceAction: "send", ResourceURI: in}); got != want || shown != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	if raw, shown := destination(&event.Event{ResourceAction: "read", ResourceURI: "https://x"}); raw != "" || shown != "" {
		t.Error("reads have no destination")
	}
}

func TestSaveLoad(t *testing.T) {
	l, g, at := active(t)
	l.Observe(g.ev(at, "p", "db.export", "read", "internal", ""), nil)
	path := filepath.Join(t.TempDir(), "b", "baseline.json")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	m := New(nil)
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	a := m.Agents()[0]
	if !a.Active() || a.Sessions != l.Agents()[0].Sessions || len(a.Pending) != 3 {
		t.Fatalf("loaded %+v", a)
	}
	if got := rules(m.Observe(g.ev(at, "q", "db.export", "read", "internal", ""), nil)); len(got) != 0 {
		t.Fatalf("pending lost: %v", got)
	}
}

func TestAgentsAreIndependentCopies(t *testing.T) {
	l, g, at := active(t)
	l.Observe(g.ev(at, "p", "db.export", "read", "internal", ""), nil)
	known, pending := Key(KindTool, "db.read"), Key(KindTool, "db.export")

	before := l.Agents()[0]
	count := before.Features[known]
	l.Observe(g.ev(at, "q", "db.read", "read", "internal", ""), nil)
	l.Approve("t", "a1")
	if _, ok := before.Pending[pending]; !ok || before.Features[known] != count || before.Features[pending] != 0 {
		t.Errorf("the learner changed a returned copy: %+v", before)
	}

	after := l.Agents()[0]
	clear(after.Features)
	after.Pending[known] = at
	if a := l.Agents()[0]; a.Features[known] != count+1 || len(a.Pending) != 0 {
		t.Errorf("a returned copy changed the learner: %+v", a)
	}
}

// Run with -race: the readers must not share maps with a learner in use.
func TestReadWhileLearning(t *testing.T) {
	for name, read := range map[string]func(l *Learner, path string) error{
		"Save": (*Learner).Save,
		"Agents": func(l *Learner, _ string) error {
			agents := l.Agents()
			// Learning that starts after the copy is never ordered before the
			// reads below, so shared maps are reported however it is scheduled.
			learned := make(chan struct{})
			go func() {
				defer close(learned)
				l.Observe((&gen{}).ev(t0, "r", "db.read", "read", "internal", ""), nil)
			}()
			defer func() { <-learned }()
			for _, a := range agents {
				for k := range a.Features {
					_ = a.Features[k]
				}
				for k := range a.Pending {
					_ = a.Pending[k]
				}
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, g, at := active(t)
			path := filepath.Join(t.TempDir(), "baseline.json")
			if err := l.Save(path); err != nil {
				t.Fatal(err)
			}
			stop := make(chan struct{})
			var started, done sync.WaitGroup
			for _, write := range []func(i int){
				func(i int) {
					l.Observe(g.ev(at, fmt.Sprint("s", i), fmt.Sprint("tool", i%50), "read", "internal", ""), nil)
				},
				func(int) {
					l.Approve("t", "a1")
					l.CloseIdle(0, at)
					if err := l.Load(path); err != nil {
						t.Error(err)
					}
				},
			} {
				started.Add(1)
				done.Add(1)
				go func() {
					defer done.Done()
					write(0)
					started.Done()
					for i := 1; ; i++ {
						select {
						case <-stop:
							return
						default:
							write(i)
						}
					}
				}()
			}
			started.Wait()
			for range 100 {
				if err := read(l, path); err != nil {
					t.Error(err)
					break
				}
			}
			close(stop)
			done.Wait()
		})
	}
}

func TestSavedFormat(t *testing.T) {
	l := New(nil)
	l.agents["t|a1"] = &Agent{TenantID: "t", AgentID: "a1", FirstSeen: t0, LastSeen: t0, ActiveFrom: t0, Sessions: 2,
		Features: map[string]int{Key(KindTool, "db.read"): 3, Key(KindAction, "db.read read"): 3},
		Pending:  map[string]time.Time{Key(KindTool, "db.export"): t0},
		CallsN:   1, CallsMean: 2, CallsM2: 0.5, CallsMax: 2}
	// Only violations seen: nothing learned and nothing pending.
	l.agents["t|a2"] = &Agent{TenantID: "t", AgentID: "a2", FirstSeen: t0, LastSeen: t0, Features: map[string]int{}}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `{
 "version": 3,
 "agents": [
  {
   "tenant_id": "t",
   "agent_id": "a1",
   "first_seen": "2026-12-01T09:00:00Z",
   "last_seen": "2026-12-01T09:00:00Z",
   "active_from": "2026-12-01T09:00:00Z",
   "features": {
    "action\u001fdb.read read": 3,
    "tool\u001fdb.read": 3
   },
   "pending": {
    "tool\u001fdb.export": "2026-12-01T09:00:00Z"
   },
   "sessions": 2,
   "calls_n": 1,
   "calls_mean": 2,
   "calls_m2": 0.5,
   "calls_max": 2
  },
  {
   "tenant_id": "t",
   "agent_id": "a2",
   "first_seen": "2026-12-01T09:00:00Z",
   "last_seen": "2026-12-01T09:00:00Z",
   "active_from": "0001-01-01T00:00:00Z",
   "features": {},
   "sessions": 0,
   "calls_n": 0,
   "calls_mean": 0,
   "calls_m2": 0,
   "calls_max": 0
  }
 ]
}`
	if string(got) != want {
		t.Errorf("saved file:\n%s\nwant:\n%s", got, want)
	}
}
