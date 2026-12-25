// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"strings"
	"testing"

	"github.com/AILogMon/ailogmon/internal/event"
)

func TestCheckOneTenant(t *testing.T) {
	c := NewChain()
	c.EventsWritten = true
	var lines []string
	for i, tenant := range []string{"a", "b", "a", "b"} {
		e := event.Event{TenantID: tenant, AgentID: "agent-" + tenant, SessionID: string(rune('0' + i)), EventID: "e", ToolName: "tool-" + tenant}
		if err := c.Append(&e); err != nil {
			t.Fatal(err)
		}
		a, err := c.CloseSession(tenant, e.AgentID, e.SessionID, e.End)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, jsonLine(t, map[string]any{"type": "event", "event": e}),
			`{"type":"finding","finding":{"tenant_id":"`+tenant+`","event_hash":"`+e.Hash+`"}}`,
			`{"class_uid":2004,"metadata":{"tenant_uid":"`+tenant+`"},"unmapped":{"ailogmon.event_hash":"`+e.Hash+`"}}`,
			jsonLine(t, map[string]any{"type": "session_anchor", "anchor": a}))
	}
	check := func(tenant string, lines ...string) *Report {
		c := NewChecker()
		c.Tenant = tenant
		if err := c.Read("f", strings.NewReader(strings.Join(lines, "\n")+"\n")); err != nil {
			t.Fatal(err)
		}
		return c.Report()
	}
	rep := check("a", lines...)
	if rep.Result != Verified || rep.Events != 2 || rep.Anchors != 2 || rep.Findings != 4 || len(rep.Agents) != 1 || rep.Agents[0].TenantID != "a" || len(rep.Logs) != 1 {
		t.Errorf("%+v", rep)
	}
	if rep := check("c", lines...); rep.Events+rep.Anchors+rep.Findings+len(rep.Agents)+len(rep.Logs) != 0 || rep.Result != Incomplete {
		t.Errorf("a tenant without records: %+v", rep)
	}
	// A change in another tenant's record is not this tenant's matter.
	changed := []string{strings.Replace(strings.Join(lines, "\n"), "tool-b", "TOOL-b", 1)}
	if a, b := check("a", changed...), check("b", changed...); a.Result != Verified || b.Result != Tampered {
		t.Errorf("a: %s, b: %s", a.Result, b.Result)
	}
	// The newest records of a are gone, and only the next anchor in the log,
	// of b, shows it. Both must hear of it, without a name.
	gap := append(append([]string{}, lines[:8]...), lines[12:]...)
	for _, tenant := range []string{"a", "b"} {
		rep := check(tenant, gap...)
		if rep.Result != Tampered || len(rep.Issues) != 1 || rep.Issues[0].TenantID != "" {
			t.Errorf("%s: %s %+v", tenant, rep.Result, rep.Issues)
		}
	}
}
