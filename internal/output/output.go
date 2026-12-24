// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package output writes findings, session anchors and (optionally) events
// as JSON lines, to stdout or an append-only file.
package output

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/ocsf"
)

type Writer struct {
	mu     sync.Mutex
	enc    *json.Encoder
	OCSF   bool // findings as OCSF Detection Finding; else native JSON
	Events bool // also write every normalized event
	Info   bool // also write info-level findings (first-seen notes)
}

func New(w io.Writer) *Writer { return &Writer{enc: json.NewEncoder(w), OCSF: true, Info: true} }

func (w *Writer) write(v any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.enc.Encode(v)
}

func (w *Writer) Event(e event.Event) {
	if w.Events {
		w.write(map[string]any{"type": "event", "event": e})
	}
}

func (w *Writer) Finding(f detect.Finding) {
	if !w.Info && f.Severity == detect.SevInfo {
		return
	}
	if w.OCSF {
		w.write(ocsf.FromFinding(f))
		return
	}
	w.write(map[string]any{"type": "finding", "finding": f})
}

func (w *Writer) Anchor(a evidence.Anchor) {
	w.write(map[string]any{"type": "session_anchor", "anchor": a})
}
