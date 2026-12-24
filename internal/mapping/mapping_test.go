// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package mapping

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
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

func TestArgumentFactsRedacted(t *testing.T) {
	// Built at run time so that no token-shaped literal is in the repository.
	token := "github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "d3"
	email := "wei.lim@" + "example.com"
	pad := strings.Repeat("x", 49) + " "
	cases := map[string]struct{ in, args, raw string }{
		"email":              {"ask " + email, "ask [EMAIL]", "ask " + email},
		"token across limit": {pad + token, pad + "[SECRET]", (pad + token)[:maxArgLen]},
		"email across limit": {pad + "  " + email, pad + "  [EMAIL]", (pad + "  " + email)[:maxArgLen]},
		"placeholder cut":    {pad + "0123456 " + token, pad + "0123456 [SECRE", pad + "0123456 github"},
		"unchanged":          {"anyone", "anyone", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sp := td.ToolSpan(1, "crm.note", td.S("ailogmon.args.note", c.in))
			e := Spans("t1", td.Batch(sp), time.Now())[0]
			if e.Args["note"] != c.args || e.RawArgs["note"] != c.raw {
				t.Fatalf("args %q raw %q", e.Args["note"], e.RawArgs["note"])
			}
			if _, ok := e.RawArgs["note"]; ok != (c.raw != "") {
				t.Fatal("raw value kept although redaction changed nothing, or lost")
			}
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if c.raw != "" && strings.Contains(string(b), c.raw) || strings.Contains(string(b), "RawArgs") {
				t.Fatalf("raw value encoded: %s", b)
			}
		})
	}
}

// The hash was computed before arguments were redacted: events whose values
// redaction does not change must keep the same hash input.
func TestUnchangedArgumentsKeepEventHash(t *testing.T) {
	sp := td.ToolSpan(1, "sharepoint.share", td.S("ailogmon.args.scope", "anyone"), td.S("ailogmon.args.note", strings.Repeat("long note ", 10)))
	e := Spans("t1", td.Batch(sp), time.Unix(1_765_000_000, 0))[0]
	h, err := evidence.Hash(&e)
	if err != nil {
		t.Fatal(err)
	}
	if want := "sha256:eee5cb6b5c1c6f611e0709831fb098db2ba1c077f30700b9b3f81e0ffd0e6bad"; h != want {
		t.Fatalf("hash %s, want %s", h, want)
	}
}

func TestResourceURIIsRedacted(t *testing.T) {
	for uri, want := range map[string]string{
		"https://a.sg/x?page=2":                       "https://a.sg/x?page=2",
		"https://a.sg/x?token=abc":                    "https://a.sg/x?token=[SECRET]",
		"mailto:" + "wei.lim@" + "example.com?cc=a@b": "mailto:[USER]@example.com?cc=[USER]@b",
	} {
		e := Spans("t1", td.Batch(td.ToolSpan(1, "x", td.S("ailogmon.resource.uri", uri))), time.Unix(0, 0))[0]
		if e.ResourceURI != want || e.RawURI() != uri || (e.RawResourceURI == "") != (uri == want) {
			t.Errorf("%s: stored %q, raw %q", uri, e.ResourceURI, e.RawResourceURI)
		}
		// The encoding, which the evidence hash covers, has only the redacted URI.
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		plain := e
		plain.RawResourceURI = ""
		if p, _ := json.Marshal(plain); string(p) != string(b) {
			t.Errorf("the raw URI changes the encoding: %s", b)
		}
		full, _ := evidence.Hash(&e)
		if stored, _ := evidence.Hash(&plain); stored != full {
			t.Errorf("the raw URI changes the hash")
		}
	}
}
