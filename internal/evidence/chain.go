// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package evidence links events into hash chains (taxonomy field 14).
//
// Two levels, as decided for schema v0.1:
//   - A session chain: each event's hash covers its JSON encoding with
//     prev_hash set to the previous event's hash in the same tenant, agent
//     and session.
//   - An agent chain: when a session closes, its final hash is anchored in a
//     per-agent chain of Anchor records, so a whole session cannot be
//     dropped or swapped without breaking the agent chain.
//
// This in-memory version is the first step toward ADR-006; segment Merkle
// roots, signing and write-once storage come later.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/event"
)

const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Anchor closes one session in its agent's chain.
type Anchor struct {
	TenantID         string    `json:"tenant_id"`
	AgentID          string    `json:"agent_id"`
	SessionID        string    `json:"session_id"`
	SessionEvents    int       `json:"session_events"`
	SessionFinalHash string    `json:"session_final_hash"`
	ClosedAt         time.Time `json:"closed_at"`
	PrevHash         string    `json:"prev_hash"`
	Hash             string    `json:"hash"`
}

type session struct {
	tenant, agent, id string
	head              string
	count             int
	lastSeen          time.Time
}

type Chain struct {
	mu       sync.Mutex
	sessions map[string]*session // tenant|agent|session
	agents   map[string]string   // tenant|agent -> last anchor hash
	closed   map[string]bool     // tenant|agent|session
}

func NewChain() *Chain {
	return &Chain{sessions: map[string]*session{}, agents: map[string]string{}, closed: map[string]bool{}}
}

func sessionKey(tenant, agent, sess string) string { return tenant + "|" + agent + "|" + sess }
func agentKey(tenant, agent string) string         { return tenant + "|" + agent }

// Append sets e.PrevHash and e.Hash and advances the session chain.
// Appending to a session that was already closed is an error.
func (c *Chain) Append(e *event.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := sessionKey(e.TenantID, e.AgentID, e.SessionID)
	if c.closed[k] {
		return fmt.Errorf("session %q of agent %q is already closed", e.SessionID, e.AgentID)
	}
	s := c.sessions[k]
	if s == nil {
		s = &session{tenant: e.TenantID, agent: e.AgentID, id: e.SessionID, head: Genesis}
		c.sessions[k] = s
	}
	e.PrevHash = s.head
	h, err := Hash(e)
	if err != nil {
		return err
	}
	e.Hash = h
	s.head = h
	s.count++
	s.lastSeen = e.ReceivedAt
	return nil
}

// CloseSession anchors a session's final hash in the agent chain.
func (c *Chain) CloseSession(tenant, agent, sess string, at time.Time) (Anchor, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeLocked(tenant, agent, sess, at)
}

func (c *Chain) closeLocked(tenant, agent, sess string, at time.Time) (Anchor, error) {
	k := sessionKey(tenant, agent, sess)
	s := c.sessions[k]
	if s == nil {
		return Anchor{}, fmt.Errorf("no open session %q for agent %q", sess, agent)
	}
	prev, ok := c.agents[agentKey(tenant, agent)]
	if !ok {
		prev = Genesis
	}
	a := Anchor{TenantID: tenant, AgentID: agent, SessionID: sess, SessionEvents: s.count,
		SessionFinalHash: s.head, ClosedAt: at.UTC(), PrevHash: prev}
	h, err := hashJSON(a)
	if err != nil {
		return Anchor{}, err
	}
	a.Hash = h
	c.agents[agentKey(tenant, agent)] = h
	delete(c.sessions, k)
	c.closed[k] = true
	return a, nil
}

// CloseIdle closes every session with no event since now-idle and returns
// their anchors.
func (c *Chain) CloseIdle(idle time.Duration, now time.Time) ([]Anchor, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var due []*session
	for _, s := range c.sessions {
		if now.Sub(s.lastSeen) >= idle {
			due = append(due, s)
		}
	}
	var out []Anchor
	for _, s := range due {
		a, err := c.closeLocked(s.tenant, s.agent, s.id, now)
		if err != nil {
			return out, err
		}
		out = append(out, a)
	}
	return out, nil
}

// Hash computes the hash of an event over all fields except Hash itself.
// encoding/json emits struct fields in a fixed order, which makes the
// encoding deterministic for this struct. Full RFC 8785 canonicalization
// is needed once records cross language boundaries.
func Hash(e *event.Event) (string, error) {
	cp := *e
	cp.Hash = ""
	return hashJSON(cp)
}

func hashJSON(v any) (string, error) {
	if a, ok := v.(Anchor); ok {
		a.Hash = ""
		v = a
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Verify checks that events (in order, one session) form an unbroken chain.
// It returns the index of the first bad event, or -1.
func Verify(events []event.Event) int {
	prev := Genesis
	for i := range events {
		e := &events[i]
		if e.PrevHash != prev {
			return i
		}
		h, err := Hash(e)
		if err != nil || h != e.Hash {
			return i
		}
		prev = e.Hash
	}
	return -1
}

// VerifyAgent checks that anchors (in order, one agent) form an unbroken
// chain. It returns the index of the first bad anchor, or -1.
func VerifyAgent(anchors []Anchor) int {
	prev := Genesis
	for i, a := range anchors {
		if a.PrevHash != prev {
			return i
		}
		h, err := hashJSON(a)
		if err != nil || h != a.Hash {
			return i
		}
		prev = a.Hash
	}
	return -1
}
