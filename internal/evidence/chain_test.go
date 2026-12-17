// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"testing"
	"time"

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

func TestSessionAnchorsFormAgentChain(t *testing.T) {
	c := NewChain()
	now := time.Unix(1_765_000_000, 0)
	var anchors []Anchor
	for _, sess := range []string{"s1", "s2"} {
		e := event.Event{TenantID: "t", AgentID: "a", SessionID: sess, ReceivedAt: now}
		if err := c.Append(&e); err != nil {
			t.Fatal(err)
		}
		a, err := c.CloseSession("t", "a", sess, now)
		if err != nil {
			t.Fatal(err)
		}
		if a.SessionFinalHash != e.Hash || a.SessionEvents != 1 {
			t.Fatalf("anchor does not match session: %+v", a)
		}
		anchors = append(anchors, a)
	}
	if anchors[1].PrevHash != anchors[0].Hash {
		t.Fatal("agent chain not linked")
	}
	if i := VerifyAgent(anchors); i != -1 {
		t.Fatalf("valid agent chain failed at %d", i)
	}
	anchors[0].SessionFinalHash = "sha256:forged"
	if i := VerifyAgent(anchors); i != 0 {
		t.Fatalf("forged anchor not detected, got %d", i)
	}
	late := event.Event{TenantID: "t", AgentID: "a", SessionID: "s1"}
	if err := c.Append(&late); err == nil {
		t.Fatal("appending to a closed session should fail")
	}
}

func TestCloseIdle(t *testing.T) {
	c := NewChain()
	t0 := time.Unix(1_765_000_000, 0)
	old := event.Event{TenantID: "t", AgentID: "a|b", SessionID: "old", ReceivedAt: t0}
	fresh := event.Event{TenantID: "t", AgentID: "a|b", SessionID: "fresh", ReceivedAt: t0.Add(20 * time.Minute)}
	_ = c.Append(&old)
	_ = c.Append(&fresh)
	got, err := c.CloseIdle(15*time.Minute, t0.Add(25*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].SessionID != "old" || got[0].AgentID != "a|b" {
		t.Fatalf("want only the idle session closed, got %+v", got)
	}
}
