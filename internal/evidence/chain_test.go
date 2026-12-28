// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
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
}

// Post-merge review of PR 3: a late event continues its closed session in a
// new segment instead of failing, and the whole session still verifies.
func TestLateEventReopensSession(t *testing.T) {
	c := NewChain()
	now := time.Unix(1_765_000_000, 0)
	var evs []event.Event
	var anchors []Anchor
	add := func(id string) {
		e := event.Event{TenantID: "t", AgentID: "a", SessionID: "s", EventID: id, ReceivedAt: now}
		if err := c.Append(&e); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	add("1")
	add("2")
	a, _ := c.CloseSession("t", "a", "s", now)
	anchors = append(anchors, a)
	add("3") // late
	if evs[2].PrevHash != evs[1].Hash {
		t.Fatal("late event does not continue the chain")
	}
	b, _ := c.CloseSession("t", "a", "s", now)
	anchors = append(anchors, b)
	if b.Segment != 1 || b.SessionEvents != 1 || b.PrevHash != a.Hash {
		t.Fatalf("second segment anchor %+v", b)
	}
	if err := VerifySession(evs, anchors); err != nil {
		t.Fatal(err)
	}
	if VerifyAgent(anchors) != -1 {
		t.Fatal("agent chain")
	}
	// Dropping the last event of a segment is detected.
	if err := VerifySession(evs[:2], anchors); err == nil {
		t.Fatal("truncated session verified")
	}
	if err := VerifySession(evs[:1], anchors[:1]); err == nil {
		t.Fatal("truncated first segment verified")
	}
	if err := VerifySession(evs, anchors[:1]); err == nil {
		t.Fatal("unanchored tail verified")
	}
}

func TestDuplicatesAreSkipped(t *testing.T) {
	c := NewChain()
	now := time.Unix(1_765_000_000, 0)
	e := event.Event{TenantID: "t", AgentID: "a", SessionID: "s", EventID: "x", ReceivedAt: now}
	if err := c.Append(&e); err != nil {
		t.Fatal(err)
	}
	again := event.Event{TenantID: "t", AgentID: "a", SessionID: "s", EventID: "x", ReceivedAt: now}
	if err := c.Append(&again); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("open session: %v", err)
	}
	c.CloseSession("t", "a", "s", now)
	if err := c.Append(&again); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("closed session: %v", err)
	}
	// After the retention period the session is forgotten.
	c.CloseIdle(time.Hour, now.Add(25*time.Hour))
	if err := c.Append(&again); err != nil || !cryptosuite.IsZero(again.PrevHash) {
		t.Fatalf("after retention: %v %s", err, again.PrevHash)
	}
}

func TestNoSessionIDUsesTrace(t *testing.T) {
	c := NewChain()
	a := event.Event{TenantID: "t", AgentID: "a", TraceID: "t1", EventID: "1"}
	b := event.Event{TenantID: "t", AgentID: "a", TraceID: "t2", EventID: "2"}
	c.Append(&a)
	c.Append(&b)
	if !cryptosuite.IsZero(b.PrevHash) {
		t.Fatal("events of different traces share a chain")
	}
	got, _ := c.CloseIdle(0, time.Now())
	if len(got) != 2 {
		t.Fatalf("anchors %+v", got)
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

// A chain that spans a digest change verifies; relabelling a record to an
// unapproved algorithm breaks it.
func TestMixedAlgorithmChain(t *testing.T) {
	defer cryptosuite.SetDigest(cryptosuite.DefaultDigest)
	c := NewChain()
	var evs []event.Event
	for i, alg := range []string{cryptosuite.SHA256, cryptosuite.SHA256, cryptosuite.SHA512, cryptosuite.SHA3_256} {
		if err := cryptosuite.SetDigest(alg); err != nil {
			t.Fatal(err)
		}
		e := event.Event{EventID: fmt.Sprint(i), TenantID: "t", AgentID: "a", SessionID: "s"}
		if err := c.Append(&e); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	if !strings.HasPrefix(evs[2].Hash, "sha512:") || !strings.HasPrefix(evs[3].Hash, "sha3-256:") {
		t.Fatalf("labels: %s %s", evs[2].Hash, evs[3].Hash)
	}
	if i := Verify(evs); i != -1 {
		t.Fatalf("mixed chain broken at %d", i)
	}
	bad := append([]event.Event(nil), evs...)
	bad[1].Hash = "md5:" + strings.SplitN(bad[1].Hash, ":", 2)[1]
	if Verify(bad) == -1 {
		t.Fatal("relabelled record verified")
	}
	// The agent chain starts at the zero digest of the algorithm in use.
	a, err := c.CloseSession("t", "a", "s", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.PrevHash, "sha3-256:000") || VerifyAgent([]Anchor{a}) != -1 {
		t.Fatalf("anchor %+v", a)
	}
}
