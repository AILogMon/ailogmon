// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

// SECURITY CONTEXT
// Entry Points  : Checker.Select, Selection.Copy (evidence files, possibly altered)
// Trust Boundary: every byte read is untrusted
// Data Sinks    : the caller gets the selected lines, unchanged
// Auth Required : No - an offline selection from files the caller can read
// Sensitive Data: Yes - keeps the records of other agents out, except their anchors
// Known Risks   : a finding is not hashed, so it is of the agent that it names
// Created       : 2026-12-25

import (
	"io"
	"time"
)

// Scope selects sessions by tenant, agent and the time their anchor was
// written. An empty field selects all.
type Scope struct {
	TenantID string    `json:"tenant_id,omitempty"`
	AgentID  string    `json:"agent_id,omitempty"`
	From     time.Time `json:"from,omitzero"` // inclusive
	To       time.Time `json:"to,omitzero"`   // exclusive
}

// Names reports whether the scope has this agent.
func (s *Scope) Names(tenant, agent string) bool {
	return (s.TenantID == "" || s.TenantID == tenant) && (s.AgentID == "" || s.AgentID == agent)
}

// InPeriod reports whether the scope has this time.
func (s *Scope) InPeriod(t time.Time) bool {
	return !t.Before(s.From) && (s.To.IsZero() || t.Before(s.To))
}

// covers is true for all anchors if there is no scope.
func (s *Scope) covers(a *record) bool {
	return s == nil || s.Names(a.session.id.tenant, a.session.id.agent) && s.InPeriod(a.closedAt)
}

// Selection is what belongs to a scope.
type Selection struct {
	lines map[position]bool

	Sessions int // with an anchor in the scope
	Anchors  int // in the scope
	NoEvents int // of these anchors, without events in the files
	// Records of the agent that are left out: received in the period, but no
	// anchor covers them, so nobody can say when the session closed.
	OpenSessions, OpenEvents, OpenFindings int
	// LooseFindings are selected by their own time, as their event is not in
	// the files.
	LooseFindings int
	// LeftFindings name the agent but are left out: their event is of another
	// agent, or the line of the event or of the finding holds more than its
	// record. Those with an event of another agent count for any period.
	LeftFindings int
	Issues       []Issue // that name the agent
}

// Select returns the lines of the files that a Checker with this scope needs:
// every anchor, and the events and findings of the sessions in the scope.
// Call it after Report.
func (c *Checker) Select(sc *Scope) *Selection {
	s := &Selection{lines: map[position]bool{}}
	take := func(at position) bool {
		s.lines[at] = !c.padded[at]
		return s.lines[at]
	}
	sessions, open := map[*sessionState]bool{}, map[*sessionState]bool{}
	for _, a := range c.anchors.list {
		take(a.position)
		if sc.covers(a) {
			s.Anchors++
			sessions[a.session] = true
			if a.eventsMissing {
				s.NoEvents++
			}
		}
	}
	isOpen := func(e *record) bool {
		return e.covered == nil && sc.Names(e.session.id.tenant, e.session.id.agent) && sc.InPeriod(e.receivedAt)
	}
	for _, e := range c.events.list {
		if e.covered != nil && sc.covers(e.covered) {
			take(e.position)
		} else if isOpen(e) {
			s.OpenEvents++
			open[e.session] = true
		}
	}
	s.Sessions, s.OpenSessions = len(sessions), len(open)
	for _, f := range c.findings {
		// [SECURE]: a finding must name the agent itself. That its event is of
		// the agent is not enough.
		if !sc.Names(f.agent.tenant, f.agent.agent) {
			continue
		}
		switch e := c.events.byHash[f.hash]; {
		case e == nil:
			if !sc.InPeriod(f.time) {
				continue
			}
			if take(f.position) {
				s.LooseFindings++
			} else {
				s.LeftFindings++
			}
		case !sc.Names(e.session.id.tenant, e.session.id.agent):
			s.LeftFindings++
		case isOpen(e):
			s.OpenFindings++
		case e.covered != nil && sc.covers(e.covered):
			if !s.lines[e.position] || !take(f.position) {
				s.LeftFindings++
			}
		}
	}
	for _, is := range c.issues {
		if is.AgentID != "" && is.TenantID == clip(sc.TenantID) && is.AgentID == clip(sc.AgentID) {
			s.Issues = append(s.Issues, is)
		}
	}
	return s
}

// Copy calls fn with each selected line of a file, unchanged. file counts the
// calls of Read from 0, and r must have the same content again.
func (s *Selection) Copy(file int, r io.Reader, maxLine int, fn func(line []byte) error) error {
	return eachLine(r, maxLine, func(n int, line []byte, _, ended bool) error {
		if !s.lines[position{file, n}] {
			return nil
		}
		if !ended {
			line = append(line, '\n')
		}
		return fn(line)
	})
}
