// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package mapping

import (
	"strings"
	"testing"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/event"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

func TestAgentCoreToolSpan(t *testing.T) {
	ev := Spans("t1", td.Batch(td.ToolSpan(1, "claims_db_read", td.S("ailogmon.data.class", "confidential"))), time.Unix(0, 0))
	if len(ev) != 1 {
		t.Fatalf("got %d events", len(ev))
	}
	e := ev[0]
	checks := map[string][2]string{
		"platform":  {string(e.Platform), string(event.PlatformAgentCore)},
		"agent_id":  {e.AgentID, td.AgentARN},
		"name":      {e.AgentName, "claims_triage"},
		"version":   {e.AgentVersion, "1.4.0"},
		"session":   {e.SessionID, td.Session},
		"operation": {e.Operation, event.OpExecuteTool},
		"tool":      {e.ToolName, "claims_db_read"},
		"region":    {e.Region, "ap-southeast-1"},
		"class":     {e.DataClass, "confidential"},
		"outcome":   {e.Outcome, "ok"},
		"event_id":  {e.EventID, "0102030405060708090a0b0c0d0e0f10/0000000000000001"},
	}
	for k, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %q, want %q", k, c[0], c[1])
		}
	}
	if len(e.SchemaIssues) != 0 {
		t.Errorf("unexpected schema issues: %v", e.SchemaIssues)
	}
}

func TestExplicitGenAIAttributesWin(t *testing.T) {
	sp := td.ToolSpan(1, "x", td.S("gen_ai.agent.id", "spiffe://acme/agent/a"), td.S("gen_ai.agent.version", "2.0.0"))
	e := Spans("t1", td.Batch(sp), time.Now())[0]
	if e.AgentID != "spiffe://acme/agent/a" || e.AgentVersion != "2.0.0" {
		t.Fatalf("explicit attributes overridden: %q %q", e.AgentID, e.AgentVersion)
	}
}

func TestOperationFromSpanNameAndSchemaIssues(t *testing.T) {
	sp := &tracepb.Span{Name: "execute_tool", TraceId: make([]byte, 16), SpanId: make([]byte, 8)}
	rs := []*tracepb.ResourceSpans{{ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{sp}}}}}
	e := Spans("t1", rs, time.Now())[0]
	if e.Operation != event.OpExecuteTool {
		t.Fatalf("operation = %q", e.Operation)
	}
	if e.Platform != event.PlatformSDK {
		t.Fatalf("platform = %q", e.Platform)
	}
	if len(e.SchemaIssues) != 2 {
		t.Fatalf("want missing agent_id and tool_name, got %v", e.SchemaIssues)
	}
}

func TestObjectiveStoredRedacted(t *testing.T) {
	sp := td.ToolSpan(1, "x", td.S("ailogmon.objective.text", "refund for wei.lim@example.com, NRIC S1234567D"))
	e := Spans("t1", td.Batch(sp), time.Now())[0]
	if e.ObjectiveText != "refund for [EMAIL], NRIC [NRIC]" {
		t.Fatalf("objective text = %q", e.ObjectiveText)
	}
	if len(e.ObjectiveHash) != len("sha256:")+64 {
		t.Fatalf("objective hash = %q", e.ObjectiveHash)
	}
}

func TestArgumentFacts(t *testing.T) {
	long := strings.Repeat("x", 100)
	sp := td.ToolSpan(1, "sharepoint.share", td.S("ailogmon.args.scope", "anyone"), td.S("ailogmon.args.note", long), td.S("ailogmon.args.", "ignored"))
	e := Spans("t1", td.Batch(sp), time.Now())[0]
	if len(e.Args) != 2 || e.Args["scope"] != "anyone" || len(e.Args["note"]) != maxArgLen {
		t.Fatalf("args = %v", e.Args)
	}
}

func TestPlatformIdentityKept(t *testing.T) {
	sp := td.ToolSpan(1, "x", td.S("gen_ai.agent.id", "claims-bot"))
	e := Spans("t1", td.Batch(sp), time.Now())[0]
	if e.AgentID != "claims-bot" || e.PlatformAgentID == "" || e.PlatformAgentID == e.AgentID {
		t.Fatalf("agent %q platform %q", e.AgentID, e.PlatformAgentID)
	}
}
