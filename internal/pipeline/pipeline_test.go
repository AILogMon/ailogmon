// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package pipeline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/baseline"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/output"
	"github.com/AILogMon/ailogmon/internal/profile"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

type sink struct {
	*output.Writer
	events   []event.Event
	findings []detect.Finding
}

func (s *sink) Event(e event.Event)      { s.events = append(s.events, e); s.Writer.Event(e) }
func (s *sink) Finding(f detect.Finding) { s.findings = append(s.findings, f); s.Writer.Finding(f) }

func TestRawArgumentsStayInMemory(t *testing.T) {
	// Built at run time so that no realistic literal is in the repository.
	mail := "wei.lim@" + "example.com"
	token := "github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "d3"
	crossing := strings.Repeat("x", 49) + " " + token

	var out bytes.Buffer
	w := output.New(&out)
	w.Events, w.OCSF = true, false
	s := &sink{Writer: w}
	store := profile.NewStore()
	bl := baseline.New(store)
	bl.MinLearn, bl.MinSessions = 0, 0 // active from the first event
	now := time.Unix(1_765_000_000, 0)
	p := &Pipeline{Chain: evidence.NewChain(), Detector: detect.New(store), Baseline: bl, Sink: s, Now: func() time.Time { return now }}
	for i, note := range []string{mail, crossing, "si" + mail} {
		if err := p.Traces("t", td.Batch(td.ToolSpan(byte(i+1), "crm.note", td.S("ailogmon.args.note", note)))); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := bl.Save(path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	n := 0
	for _, f := range s.findings {
		if f.Rule == "baseline_new_argument" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d new-argument findings, want 3: the baseline must see raw values", n)
	}
	for _, e := range s.events {
		if e.RawArgs != nil {
			t.Error("sink was given raw values")
		}
	}
	if i := evidence.Verify(s.events); i >= 0 || len(s.events) != 3 {
		t.Errorf("chain broken at %d of %d", i, len(s.events))
	}
	for name, b := range map[string][]byte{"output": out.Bytes(), "baseline file": saved} {
		if !bytes.Contains(b, []byte("[EMAIL]")) || !bytes.Contains(b, []byte("[SECRET]")) {
			t.Errorf("%s has no redacted values", name)
		}
		for _, raw := range []string{"wei.lim", "github_pat_"} {
			if bytes.Contains(b, []byte(raw)) {
				t.Errorf("%s holds %q", name, raw)
			}
		}
	}
}
