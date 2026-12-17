// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"testing"

	"github.com/AILogMon/ailogmon/internal/event"
)

func TestChainAndVerify(t *testing.T) {
	c := NewChain()
	evs := []event.Event{
		{TenantID: "t", AgentID: "a", SessionID: "s", EventID: "1", ToolName: "x"},
		{TenantID: "t", AgentID: "a", SessionID: "s", EventID: "2", ToolName: "y"},
		{TenantID: "t", AgentID: "a", SessionID: "s", EventID: "3", ToolName: "z"},
	}
	for i := range evs {
		if err := c.Append(&evs[i]); err != nil {
			t.Fatal(err)
		}
	}
	if evs[0].PrevHash != Genesis || evs[1].PrevHash != evs[0].Hash {
		t.Fatal("chain not linked")
	}
	if i := Verify(evs); i != -1 {
		t.Fatalf("valid chain failed at %d", i)
	}
	evs[1].ToolName = "tampered"
	if i := Verify(evs); i != 1 {
		t.Fatalf("tamper not detected at 1, got %d", i)
	}
}

func TestSessionsHaveSeparateChains(t *testing.T) {
	c := NewChain()
	a := event.Event{TenantID: "t", AgentID: "a", SessionID: "s1"}
	b := event.Event{TenantID: "t", AgentID: "a", SessionID: "s2"}
	_ = c.Append(&a)
	_ = c.Append(&b)
	if b.PrevHash != Genesis {
		t.Fatal("second session should start a new chain")
	}
}
