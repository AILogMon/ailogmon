// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package readapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"path/filepath"
	"time"

	"github.com/AILogMon/ailogmon/internal/evidence"
)

// notChecked is the result when the check could not be made.
const notChecked evidence.Status = "NOT_CHECKED"

var errTooLarge = errors.New("the files are larger than the limit for this check")

// Evidence is the result of a check, for one tenant. It holds no text from
// the files.
type Evidence struct {
	CheckedAt         time.Time               `json:"checked_at"`
	Result            evidence.Status         `json:"result"`
	Reason            string                  `json:"reason,omitempty"` // with NOT_CHECKED
	Events            int                     `json:"events"`
	Anchors           int                     `json:"anchors"`
	SignedAnchors     int                     `json:"signed_anchors"`
	Findings          int                     `json:"findings"`
	UnmatchedFindings int                     `json:"unmatched_findings"`
	Decisions         int                     `json:"decisions"`
	SignedDecisions   int                     `json:"signed_decisions"`
	SignaturesChecked bool                    `json:"signatures_checked"`
	IssueCounts       map[evidence.Status]int `json:"issue_counts"`
	Limits            []string                `json:"limits"`
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Check checks the evidence and reads the decision log, now and then again
// in each interval, until ctx ends.
func (s *Server) Check(ctx context.Context) {
	every(ctx, s.cfg.CheckEvery, func() { s.check(ctx) })
}

func (s *Server) check(ctx context.Context) {
	now := time.Now().UTC()
	rep, err := s.checkEvidence(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		log.Printf("the evidence is not checked: %v", err)
		rep = &Evidence{Result: notChecked, Reason: "a file could not be read", IssueCounts: map[evidence.Status]int{}, Limits: []string{}}
		if errors.Is(err, errTooLarge) {
			rep.Reason = errTooLarge.Error() + ": use ailogmon verify"
		}
	}
	rep.CheckedAt = now
	decisions, logID, err := s.readDecisions()
	if err != nil {
		log.Printf("the decisions cannot be shown: %v", err)
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	s.store.report = rep
	s.store.decisions, s.store.decisionsLog, s.store.decisionsAt = decisions, logID, now
}

func (s *Server) checkEvidence(ctx context.Context) (*Evidence, error) {
	c := evidence.NewChecker()
	c.Verifier, c.Tenant = s.cfg.Verifier, s.cfg.Tenant
	paths := s.cfg.Evidence
	if s.cfg.DecisionLog != "" {
		paths = append(paths[:len(paths):len(paths)], s.cfg.DecisionLog)
	}
	left := s.cfg.MaxCheckBytes
	for _, path := range paths {
		f, fi, err := openRegular(path)
		if err != nil {
			return nil, err
		}
		// [SECURE]: a check keeps something of every record, so its input is limited.
		if left -= fi.Size(); left < 0 {
			return nil, errors.Join(errTooLarge, f.Close())
		}
		err = c.Read(filepath.Base(path), ctxReader{ctx, io.LimitReader(f, fi.Size())})
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
	}
	r := c.Report()
	return &Evidence{Result: r.Result, Events: r.Events, Anchors: r.Anchors, SignedAnchors: r.SignedAnchors, Findings: r.Findings,
		UnmatchedFindings: r.UnmatchedFindings, Decisions: r.Decisions, SignedDecisions: r.SignedDecisions,
		SignaturesChecked: r.SignaturesChecked, IssueCounts: r.IssueCounts, Limits: r.Limits}, nil
}

// decision leaves out the fields that show how many decisions other tenants
// have in the same log.
type decision struct {
	evidence.Decision
	Seq      *struct{} `json:"log_seq,omitempty"`
	PrevHash *struct{} `json:"prev_hash,omitempty"`
}

// readDecisions returns the tenant's decisions and the ID of their log. Like
// "ailogmon decisions", it returns none if the log does not pass its check.
func (s *Server) readDecisions() (*list, string, error) {
	path := s.cfg.DecisionLog
	if path == "" {
		return nil, "", nil
	}
	f, fi, err := openRegular(path)
	if err != nil {
		return nil, "", err
	}
	if err := f.Close(); err != nil {
		return nil, "", err
	}
	if fi.Size() > s.cfg.MaxCheckBytes {
		return nil, "", errTooLarge
	}
	all, err := evidence.ReadDecisions(path, s.cfg.Verifier)
	if err != nil {
		return nil, "", err
	}
	out, logID := &list{}, ""
	for _, d := range all {
		if d.TenantID != s.cfg.Tenant {
			continue
		}
		b, err := json.Marshal(decision{Decision: d})
		if err != nil {
			return nil, "", err
		}
		logID = d.LogID
		out.recs = append(out.recs, record{seq: uint64(len(out.recs)) + 1, agent: d.AgentID, time: d.Time, body: b})
	}
	return out, logID, nil
}
