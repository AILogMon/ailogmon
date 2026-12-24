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
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
)

// Genesis is the start of a chain made with SHA-256. Chains start with the
// zero digest of the algorithm configured in cryptosuite; any approved
// algorithm's zero digest is accepted as a start when verifying.
const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

func genesis() string {
	z, _ := cryptosuite.Zero(cryptosuite.Digest())
	return z
}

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
		s = &session{tenant: e.TenantID, agent: e.AgentID, id: e.SessionID, head: genesis()}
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
		prev = genesis()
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
	return hashJSON(*e)
}

func hashJSON(v any) (string, error) {
	b, err := encode(v)
	if err != nil {
		return "", err
	}
	return cryptosuite.Sum(b), nil
}

// encode is the byte form a record's hash covers: its JSON without Hash.
func encode(v any) ([]byte, error) {
	switch x := v.(type) {
	case Anchor:
		x.Hash = ""
		v = x
	case event.Event:
		x.Hash = ""
		v = x
	}
	return json.Marshal(v)
}

// check verifies one record: prev links to the expected hash (or, for the
// first record, to the zero digest of an approved algorithm), and its hash
// matches its content under the algorithm its label names, which must be
// approved.
func check(first bool, prev, gotPrev, hash string, v any) bool {
	if first {
		if !cryptosuite.IsZero(gotPrev) {
			return false
		}
	} else if gotPrev != prev {
		return false
	}
	b, err := encode(v)
	return err == nil && cryptosuite.Verify(hash, b) == nil
}

// Verify checks that events (in order, one session) form an unbroken chain.
// It returns the index of the first bad event, or -1.
//
// Each record is checked with the digest algorithm its own label names, so
// a chain that spans an algorithm change still verifies; records labelled
// with an algorithm that is not approved fail.
func Verify(events []event.Event) int {
	prev := ""
	for i := range events {
		e := events[i]
		if !check(i == 0, prev, e.PrevHash, e.Hash, e) {
			return i
		}
		prev = e.Hash
	}
	return -1
}

// VerifyAgent checks that anchors (in order, one agent) form an unbroken
// chain. It returns the index of the first bad anchor, or -1.
func VerifyAgent(anchors []Anchor) int {
	prev := ""
	for i, a := range anchors {
		if !check(i == 0, prev, a.PrevHash, a.Hash, a) {
			return i
		}
		prev = a.Hash
	}
	return -1
}
