// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package evidence links events into hash chains (taxonomy field 14).
//
// Two levels, as decided for schema v0.1:
//   - A session chain: each event's hash covers its JSON encoding with
//     prev_hash set to the previous event's hash in the same tenant, agent
//     and session.
//   - An agent chain: when a session closes, its final hash is anchored in a
//     per-agent chain of Anchor records, so a session cannot be dropped or
//     swapped without breaking the agent chain, unless it is the newest.
//
// Anchors also form one log across all agents: each has a sequence number
// and the hash of the anchor before it, whichever agent that belongs to. A
// state file (OpenState) keeps the log going between runs, and a Signer signs
// each anchor. A DecisionLog is a log of its own, for approvals. Segment Merkle roots and write-once storage (ADR-006) come later.
package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	TenantID  string `json:"tenant_id"`
	AgentID   string `json:"agent_id"`
	SessionID string `json:"session_id"`
	// Segment counts how often the session was reopened by late events;
	// each segment is anchored on its own.
	Segment          int       `json:"segment,omitempty"`
	SessionEvents    int       `json:"session_events"`
	SessionFinalHash string    `json:"session_final_hash"`
	ClosedAt         time.Time `json:"closed_at"`
	// EventsWritten says that the run wrote its events to the output.
	EventsWritten bool `json:"events_written,omitempty"`
	// The place in the log. Anchors of older versions have none.
	LogID       string `json:"log_id,omitempty"`
	LogSeq      uint64 `json:"log_seq,omitempty"` // from 1
	LogPrevHash string `json:"log_prev_hash,omitempty"`
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"hash"`
	// Signature signs Hash, which does not cover it.
	Signature *cryptosuite.Signature `json:"signature,omitempty"`
}

type session struct {
	tenant, agent, id string
	head              string
	count             int
	segment           int
	lastSeen          time.Time
	seen              map[string]bool // event IDs in this session
}

// closedSession remembers a closed session for ClosedRetention, so a late
// event continues its chain and a resent event is recognised.
type closedSession struct {
	head    string
	segment int
	seen    map[string]bool
	at      time.Time
}

// DefaultClosedRetention is how long a closed session is remembered.
const DefaultClosedRetention = 24 * time.Hour

// ErrDuplicate is returned for an event already in its session's chain,
// for example one an exporter resent after a timeout. The caller should
// skip it.
var ErrDuplicate = errors.New("duplicate event")

type Chain struct {
	// ClosedRetention is how long closed sessions are remembered for late
	// and duplicate events. After that, a late event starts a new chain.
	ClosedRetention time.Duration
	// Signer, if set, signs each anchor.
	Signer cryptosuite.Signer
	// EventsWritten is copied to each anchor.
	EventsWritten bool

	statePath string // empty without a state file
	stateLock *os.File

	mu       sync.Mutex
	log      logState
	sessions map[string]*session       // tenant|agent|session
	closed   map[string]*closedSession // tenant|agent|session
}

func NewChain() *Chain {
	return &Chain{ClosedRetention: DefaultClosedRetention, sessions: map[string]*session{}, log: newLogState(), closed: map[string]*closedSession{}}
}

// Agents choose these IDs, so they are quoted: a "|" inside one must not put
// two agents or sessions in one chain.
func sessionKey(tenant, agent, sess string) string {
	return fmt.Sprintf("%q|%q|%q", tenant, agent, sess)
}
func agentKey(tenant, agent string) string { return fmt.Sprintf("%q|%q", tenant, agent) }

// SessionOf names the chain an event belongs to: its session ID, or its
// trace when it has none, so events without a session ID do not all share
// one chain per agent.
func SessionOf(e *event.Event) string {
	if e.SessionID != "" {
		return e.SessionID
	}
	return "trace:" + e.TraceID
}

// Append sets e.PrevHash and e.Hash and advances the session chain.
//
// An event for a session that was closed (idle) less than ClosedRetention
// ago continues that session's chain in a new segment, which is anchored
// again when it closes. An event whose ID is already in the session
// returns ErrDuplicate and changes nothing.
func (c *Chain) Append(e *event.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := SessionOf(e)
	k := sessionKey(e.TenantID, e.AgentID, id)
	s := c.sessions[k]
	if s == nil {
		s = &session{tenant: e.TenantID, agent: e.AgentID, id: id, head: genesis(), seen: map[string]bool{}}
		if cs := c.closed[k]; cs != nil {
			if e.EventID != "" && cs.seen[e.EventID] {
				return ErrDuplicate
			}
			s.head, s.segment, s.seen = cs.head, cs.segment+1, cs.seen
		}
	} else if e.EventID != "" && s.seen[e.EventID] {
		return ErrDuplicate
	}
	e.PrevHash = s.head
	h, err := Hash(e)
	if err != nil {
		return err
	}
	e.Hash = h
	if c.sessions[k] == nil {
		c.sessions[k] = s
		delete(c.closed, k)
	}
	s.head = h
	s.count++
	if e.EventID != "" {
		s.seen[e.EventID] = true
	}
	s.lastSeen = e.ReceivedAt
	return nil
}

// CloseSession anchors a session's final hash in the agent chain and the log.
// Flush writes the anchor.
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
	prev, ok := c.log.Agents[agentKey(tenant, agent)]
	if !ok {
		prev = genesis()
	}
	logPrev := c.log.Head
	if c.log.Seq == 0 {
		logPrev = genesis()
	}
	a := Anchor{TenantID: tenant, AgentID: agent, SessionID: sess, Segment: s.segment, SessionEvents: s.count,
		SessionFinalHash: s.head, ClosedAt: at.UTC(), EventsWritten: c.EventsWritten,
		LogID: c.log.LogID, LogSeq: c.log.Seq + 1, LogPrevHash: logPrev, PrevHash: prev}
	h, err := hashJSON(a)
	if err != nil {
		return Anchor{}, err
	}
	a.Hash = h
	if c.Signer != nil {
		sig, err := c.Signer.Sign(context.Background(), cryptosuite.ForAnchor, h)
		if err != nil {
			return Anchor{}, fmt.Errorf("sign anchor: %w", err)
		}
		a.Signature = &sig
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return Anchor{}, err
	}
	c.log.Agents[agentKey(tenant, agent)] = h
	c.log.Seq, c.log.Head = a.LogSeq, h
	c.log.Pending = append(c.log.Pending, raw)
	delete(c.sessions, k)
	c.closed[k] = &closedSession{head: s.head, segment: s.segment, seen: s.seen, at: at}
	return a, nil
}

// CloseIdle closes every session with no event since now-idle and returns
// their anchors. Flush writes them.
func (c *Chain) CloseIdle(idle time.Duration, now time.Time) ([]Anchor, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, cs := range c.closed {
		if c.ClosedRetention >= 0 && now.Sub(cs.at) >= c.ClosedRetention {
			delete(c.closed, k)
		}
	}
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

// encode is the byte form a record's hash covers: its JSON without Hash and
// Signature.
func encode(v any) ([]byte, error) {
	switch x := v.(type) {
	case Anchor:
		x.Hash, x.Signature = "", nil
		v = x
	case Decision:
		x.Hash, x.Signature = "", nil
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

// VerifySession checks one session's events (in order, every segment)
// against its anchors (in order). Besides the chain links it checks that the
// anchors account for every event and that each anchor's final hash is the
// hash of the last event of its segment, so events dropped from the end of
// a session are detected. It returns nil if all is well.
func VerifySession(events []event.Event, anchors []Anchor) error {
	if i := Verify(events); i >= 0 {
		return fmt.Errorf("chain broken at event %d", i)
	}
	n := 0
	for i, a := range anchors {
		n += a.SessionEvents
		if a.SessionEvents <= 0 || n > len(events) {
			return fmt.Errorf("anchor %d counts %d events, but only %d remain", i, a.SessionEvents, len(events)-(n-a.SessionEvents))
		}
		if got := events[n-1].Hash; got != a.SessionFinalHash {
			return fmt.Errorf("anchor %d: last event hash %s, anchored %s", i, got, a.SessionFinalHash)
		}
	}
	if n != len(events) {
		return fmt.Errorf("%d events are not covered by an anchor", len(events)-n)
	}
	return nil
}
