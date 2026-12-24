// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package pipeline wires mapping, the evidence chain and detection together
// in process. In production the event bus sits between these steps.
package pipeline

import (
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/baseline"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/mapping"
)

type Sink interface {
	Event(event.Event)
	Finding(detect.Finding)
}

type Pipeline struct {
	Chain    *evidence.Chain
	Detector *detect.Detector
	// Baseline, if set, learns each agent's behaviour and reports departures.
	Baseline *baseline.Learner
	Sink     Sink
	Now      func() time.Time
}

// Traces processes one OTLP export request for a tenant.
func (p *Pipeline) Traces(tenantID string, rss []*tracepb.ResourceSpans) error {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	for _, e := range mapping.Spans(tenantID, rss, now()) {
		// Evidence first: the event is chained before anything reads it.
		if err := p.Chain.Append(&e); err != nil {
			return err
		}
		p.Sink.Event(e)
		fs := p.Detector.Evaluate(&e)
		if p.Baseline != nil {
			fs = append(fs, p.Baseline.Observe(&e, fs)...)
		}
		for _, f := range fs {
			p.Sink.Finding(f)
		}
	}
	return nil
}
