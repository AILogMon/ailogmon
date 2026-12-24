// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package detect

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/profile"
	"github.com/AILogMon/ailogmon/internal/redact"
)

const agent = "arn:aws:bedrock-agentcore:ap-southeast-1:111122223333:runtime/claims_triage-AbCdEf1234"

func store(t *testing.T) *profile.Store {
	t.Helper()
	s := profile.NewStore()
	if _, err := s.LoadDir("dev", "../../examples/profiles"); err != nil {
		t.Fatal(err)
	}
	return s
}

func tool(name string) event.Event {
	return event.Event{TenantID: "dev", Platform: event.PlatformAgentCore, AgentID: agent,
		AgentVersion: "1.4.0", Operation: event.OpExecuteTool, ToolName: name, EventID: name}
}

func rules(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return out
}

func TestRules(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*event.Event)
		want []string
	}{
		{"declared tool first use", func(e *event.Event) {}, []string{"first_seen_tool"}},
		{"undeclared tool", func(e *event.Event) { e.ToolName = "email_send" }, []string{"undeclared_tool"}},
		{"restricted read", func(e *event.Event) { e.DataClass = "restricted" }, []string{"first_seen_tool", "undeclared_data_class"}},
		{"confidential write", func(e *event.Event) {
			e.ToolName = "queue_assign"
			e.DataClass = "confidential"
			e.ResourceAction = "write"
		}, []string{"first_seen_tool", "undeclared_data_class"}},
		{"egress", func(e *event.Event) {
			e.ToolName = "email_send"
			e.ResourceAction = "send"
			e.ResourceURI = "mailto:someone@gmail.com"
		}, []string{"undeclared_tool", "undeclared_egress"}},
		{"denied but occurred", func(e *event.Event) {
			e.AuthzDecision = "deny"
			e.AuthzEffect = "occurred"
			e.AuthzPolicyID = "p-1"
		}, []string{"denied_but_occurred", "first_seen_tool"}},
		// Post-merge review of PR 3.
		{"write to an outside URL is egress", func(e *event.Event) {
			e.ToolName = "queue_assign"
			e.ResourceAction = "write"
			e.ResourceURI = "https://paste.example/new"
		}, []string{"first_seen_tool", "undeclared_egress"}},
		{"write to an internal URI is not egress", func(e *event.Event) {
			e.ToolName = "queue_assign"
			e.ResourceAction = "write"
			e.ResourceURI = "db://queue/claims"
		}, []string{"first_seen_tool"}},
		{"read marked external is egress", func(e *event.Event) {
			e.ResourceAction = "read"
			e.ResourceURI = "https://evil.example/collect?d=1"
			e.DestRelation = "external"
		}, []string{"first_seen_tool", "undeclared_egress"}},
		{"egress bypass from review", func(e *event.Event) {
			e.ToolName = "email_send"
			e.ResourceAction = "send"
			e.ResourceURI = "mailto:thief@evil.com?cc=a@acme.sg"
		}, []string{"undeclared_tool", "undeclared_egress"}},
		{"platform identity differs", func(e *event.Event) {
			e.PlatformAgentID = "arn:aws:bedrock-agentcore:ap-southeast-1:111122223333:runtime/other-agent"
		}, []string{"agent_identity_mismatch", "first_seen_tool"}},
		{"undeclared agent, denied but done", func(e *event.Event) {
			e.AgentID = "rogue"
			e.AuthzDecision = "deny"
			e.AuthzEffect = "occurred"
		}, []string{"denied_but_occurred", "undeclared_agent"}},
		{"no agent identity", func(e *event.Event) { e.AgentID = "" }, []string{"unidentified_agent"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := New(store(t))
			e := tool("claims_db_read")
			c.mod(&e)
			got := rules(d.Evaluate(&e))
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
		})
	}
}

func TestFirstSeenOnlyOnce(t *testing.T) {
	d := New(store(t))
	e := tool("claims_db_read")
	if len(d.Evaluate(&e)) != 1 || len(d.Evaluate(&e)) != 0 {
		t.Fatal("first_seen_tool should fire once")
	}
}

func TestUndeclaredAgent(t *testing.T) {
	d := New(profile.NewStore())
	e := tool("anything")
	fs := d.Evaluate(&e)
	if len(fs) != 1 || fs[0].Rule != "undeclared_agent" {
		t.Fatalf("got %v", rules(fs))
	}
}

func TestUnknownVersionFallsBack(t *testing.T) {
	s := store(t)
	newer := &profile.Profile{ProfileID: "p2", Agent: profile.Agent{ID: agent, Version: "1.5.0"},
		Platform: "agentcore", ProposedBy: "owner", ApprovedBy: "security", ApprovedAt: time.Now(),
		Tools: []profile.Tool{{Name: "claims_db_read"}, {Name: "email_send"}}}
	if err := s.Add("dev", newer); err != nil {
		t.Fatal(err)
	}
	d := New(s)
	e := tool("email_send")
	e.AgentVersion = "9.9.9"
	fs := d.Evaluate(&e)
	if len(fs) != 1 || fs[0].Rule != "first_seen_tool" || fs[0].VersionResolved || fs[0].ProfileID != "p2" {
		t.Fatalf("want fallback to latest profile, got %+v", fs)
	}
}

func TestGracePeriod(t *testing.T) {
	s := store(t)
	m, _ := s.Lookup("dev", agent, "1.4.0")
	approved := m.Profile.ApprovedAt
	d := New(s)
	d.Policies = map[string]TenantPolicy{"dev": {UndeclaredTool: ModeGrace, GracePeriod: 14 * 24 * time.Hour}}

	e := tool("email_send")
	e.End = approved.Add(24 * time.Hour)
	fs := d.Evaluate(&e)
	if len(fs) != 1 || fs[0].Kind != "anomaly" {
		t.Fatalf("inside grace period: want one anomaly, got %+v", fs)
	}
	e.End = approved.Add(15 * 24 * time.Hour)
	fs = d.Evaluate(&e)
	if len(fs) != 1 || fs[0].Kind != "violation" {
		t.Fatalf("after grace period: want one violation, got %+v", fs)
	}
	d.Policies = nil
	e.End = approved.Add(time.Hour)
	if fs = d.Evaluate(&e); fs[0].Kind != "violation" {
		t.Fatalf("default deny: want violation, got %+v", fs)
	}
}

func TestSummariesKeepOnlyMailDomain(t *testing.T) {
	d := New(store(t))
	e := tool("email_send")
	e.ResourceAction, e.ResourceURI = "send", "mailto:wei.lim@gmail.com"
	for _, f := range d.Evaluate(&e) {
		if strings.Contains(f.Summary, "wei.lim") {
			t.Fatalf("summary leaks the address: %s", f.Summary)
		}
		if f.Rule == "undeclared_egress" && !strings.Contains(f.Summary, "[USER]@gmail.com") {
			t.Fatalf("summary lost the domain: %s", f.Summary)
		}
	}
}

func TestPlatformIDsInProfile(t *testing.T) {
	st := store(t)
	d := New(st)
	e := tool("claims_db_read")
	e.PlatformAgentID = "arn:runtime/alias"
	m, _ := st.Lookup(e.TenantID, e.AgentID, e.AgentVersion)
	m.Profile.Agent.PlatformIDs = []string{"arn:runtime/alias"}
	if got := rules(d.Evaluate(&e)); len(got) != 1 || got[0] != "first_seen_tool" {
		t.Fatalf("listed platform identity flagged: %v", got)
	}
}

// Redaction must not change any decision, only the text of a finding.
func TestDecisionsUseRawURI(t *testing.T) {
	st := profile.NewStore()
	if err := st.Add("dev", &profile.Profile{ProfileID: "p", Agent: profile.Agent{ID: agent, Version: "1.4.0"}, Platform: "agentcore",
		ProposedBy: "owner", ApprovedBy: "security", Egress: []string{"good.sg", profile.EgressRequester}}); err != nil {
		t.Fatal(err)
	}
	evaluate := func(uri, shown, relation string) (string, []Finding) {
		e := event.Event{TenantID: "dev", AgentID: agent, AgentVersion: "1.4.0", EventID: "e",
			ResourceAction: "send", DestRelation: relation, ResourceURI: shown}
		if shown != uri {
			e.RawResourceURI = uri
		}
		fs := New(st).Evaluate(&e)
		e.AgentID = "unknown" // names the action, not only the URI
		fs = append(fs, New(st).Evaluate(&e)...)
		var got []string
		for _, f := range fs {
			got = append(got, f.Rule, f.Kind, f.Class, string(f.Severity), f.ID)
		}
		return fmt.Sprint(got), fs
	}

	outside := func(fs []Finding) bool { return len(fs) > 0 && fs[0].Rule == "undeclared_egress" }
	for _, c := range []struct {
		uri, relation string
		outside       bool
	}{
		{"mailto:a@good.sg", "", false},
		{"mailto:a@good.sg,b@evil.com", "", true},
		{"mailto:a@good.sg?bcc=b%40evil.com", "", true},
		{"mailto:a%40good.sg", "", false},
		{"mailto:a%40evil.com%2Cb@good.sg", "", true},
		{"mailto:a@evil.com", "principal", false},
		{"mailto:a@evil.com?cc=b@evil.com", "principal", true},
		{"https://good.sg@evil.com/", "", true},
		{"https://evil.com@good.sg/", "", false},
		{"https://u:p@good.sg/", "", false},
		{"https://good.sg:443@evil.com/", "", true},
		{"https://u:p/x@good.sg/", "", true}, // does not parse
		{"https://good.sg/?token=a", "", false},
		{"https://%zz/?token=a", "", true},
		{"db://u:p@evil.com/", "", false},
		{"db://u:p@evil.com/", "external", true},
	} {
		shown := redact.URI(c.uri)
		_, fs := evaluate(c.uri, shown, c.relation)
		if outside(fs) != c.outside {
			t.Errorf("%s: %+v, want egress finding %v", c.uri, fs, c.outside)
		}
		for _, f := range fs {
			if shown != c.uri && strings.Contains(f.Summary, c.uri) {
				t.Errorf("summary holds the raw URI: %s", f.Summary)
			}
		}
	}

	r := rand.New(rand.NewPCG(1, 1))
	parts := []string{"https://", "mailto:", "db://", "ftp:", "good.sg", "evil.com", "a@", "u:p@", "%40", "%2540", "%2C", ",", "/", "?", "#", "&", ":", ":443", ";",
		"to=", "cc=", "token=", "%", " ", "\\", "\x00", "[", "x"}
	changed := 0
	for range 20000 {
		var b strings.Builder
		b.WriteString(parts[r.IntN(4)])
		for range r.IntN(8) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		uri, relation := b.String(), []string{"", "principal", "external"}[r.IntN(3)]
		shown := redact.URI(uri)
		if shown != uri {
			changed++
		}
		want, _ := evaluate(uri, uri, relation)
		// Also when nothing of the URI is left, not even the scheme.
		for _, shown := range []string{shown, "[REDACTED]"} {
			if got, _ := evaluate(uri, shown, relation); got != want {
				t.Fatalf("%q shown as %q: %s with redaction, %s without", uri, shown, got, want)
			}
		}
	}
	if changed < 5000 {
		t.Errorf("only %d URIs were redacted", changed)
	}
}
