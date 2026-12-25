// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package output writes findings, session anchors and (optionally) events
// as JSON lines, to stdout or an append-only file.
package output

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/ocsf"
)

// logEvery is the shortest time between two messages about lost records.
const logEvery = time.Minute

type Writer struct {
	mu   sync.Mutex
	w    io.Writer
	sync func() error // nil if the output cannot be synced
	lost int
	last time.Time // of the last message about lost records

	OCSF   bool // findings as OCSF Detection Finding; else native JSON
	Events bool // also write every normalized event
	Info   bool // also write info-level findings (first-seen notes)
	// CutShort says that the last line of the output has no end, so the next
	// record must start a new one.
	CutShort bool
}

func New(w io.Writer) *Writer {
	o := &Writer{w: w, OCSF: true, Info: true}
	if s, ok := w.(interface{ Sync() error }); ok {
		o.sync = s.Sync
	}
	if f, ok := w.(*os.File); ok {
		if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
			o.sync = nil // a pipe or terminal
		}
	}
	return o
}

func (w *Writer) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.CutShort {
		b = append([]byte{'\n'}, b...)
	}
	n, err := w.w.Write(b)
	if n > 0 {
		w.CutShort = b[n-1] != '\n'
	}
	return err
}

// record writes an event or finding. If that fails the record is lost, which
// is logged at once and then at most every logEvery.
func (w *Writer) record(v any) {
	err := w.write(v)
	if err == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lost++
	if now := time.Now(); now.Sub(w.last) >= logEvery {
		w.last = now
		log.Printf("cannot write output, %d events and findings lost since the start: %v", w.lost, err)
	}
}

func (w *Writer) Event(e event.Event) {
	if w.Events {
		w.record(map[string]any{"type": "event", "event": e})
	}
}

func (w *Writer) Finding(f detect.Finding) {
	if !w.Info && f.Severity == detect.SevInfo {
		return
	}
	if w.OCSF {
		w.record(ocsf.FromFinding(f))
		return
	}
	w.record(map[string]any{"type": "finding", "finding": f})
}

// Anchor writes one session anchor, given as JSON.
func (w *Writer) Anchor(a json.RawMessage) error {
	return w.write(map[string]any{"type": "session_anchor", "anchor": a})
}

// Sync returns when everything written so far is on disk. It does nothing
// for an output that is not a file.
func (w *Writer) Sync() error {
	if w.sync == nil {
		return nil
	}
	return w.sync()
}
