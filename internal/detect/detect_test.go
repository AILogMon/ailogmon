// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package detect

import (
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/profile"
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
		}, []string{"first_seen_tool", "denied_but_occurred"}},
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
