// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package pipeline wires mapping, the evidence chain and detection together
// in process. In production the event bus sits between these steps.
package pipeline

import (
	"errors"
	"fmt"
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

// Traces processes one OTLP export request for a tenant. Every event is
// processed even if one fails, so one bad event cannot hide the rest of its
// batch. Events already chained (an exporter retry) are skipped without
// new findings. The error, if any, joins the per-event failures.
func (p *Pipeline) Traces(tenantID string, rss []*tracepb.ResourceSpans) error {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	var errs []error
	for _, e := range mapping.Spans(tenantID, rss, now()) {
		// Evidence first: the event is chained before anything reads it.
		if err := p.Chain.Append(&e); err != nil {
			if !errors.Is(err, evidence.ErrDuplicate) {
				errs = append(errs, fmt.Errorf("event %s: %w", e.EventID, err))
			}
			continue
		}
		stored := e
		stored.RawArgs, stored.RawResourceURI = nil, "" // only detection may see raw values
		p.Sink.Event(stored)
		fs := p.Detector.Evaluate(&e)
		if p.Baseline != nil {
			fs = append(fs, p.Baseline.Observe(&e, fs)...)
		}
		for _, f := range fs {
			p.Sink.Finding(f)
		}
	}
	return errors.Join(errs...)
}
