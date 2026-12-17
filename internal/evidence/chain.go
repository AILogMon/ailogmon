// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package evidence links events into a hash chain (taxonomy field 14).
// Each event's hash covers its JSON encoding with prev_hash set to the hash
// of the previous event in the same tenant and agent session.
//
// This in-memory chain is the first step toward ADR-006; segment Merkle
// roots, signing and write-once storage come later.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"

	"github.com/AILogMon/ailogmon/internal/event"
)

const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

type Chain struct {
	mu   sync.Mutex
	head map[string]string // tenant|agent|session -> last hash
}

func NewChain() *Chain { return &Chain{head: map[string]string{}} }

func chainKey(e *event.Event) string {
	return e.TenantID + "|" + e.AgentID + "|" + e.SessionID
}

// Append sets e.PrevHash and e.Hash and advances the chain.
func (c *Chain) Append(e *event.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := chainKey(e)
	prev, ok := c.head[k]
	if !ok {
		prev = Genesis
	}
	e.PrevHash = prev
	h, err := Hash(e)
	if err != nil {
		return err
	}
	e.Hash = h
	c.head[k] = h
	return nil
}

// Hash computes the hash of an event over all fields except Hash itself.
// encoding/json emits struct fields in a fixed order, which makes the
// encoding deterministic for this struct. Full RFC 8785 canonicalization
// is needed once records cross language boundaries.
func Hash(e *event.Event) (string, error) {
	cp := *e
	cp.Hash = ""
	b, err := json.Marshal(cp)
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
