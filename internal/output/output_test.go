// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package output

import (
	"bytes"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
)

var errCrash = errors.New("crash")

// crashFile stops at a given byte or sync, and stays stopped.
type crashFile struct {
	bytes.Buffer
	room    int // bytes until the crash; -1 for no limit
	syncs   int // syncs until the crash; -1 for no limit
	crashed bool
	onSync  func()
}

func (f *crashFile) Write(b []byte) (int, error) {
	if f.crashed {
		return 0, errCrash
	}
	if f.room >= 0 && len(b) > f.room {
		b, f.crashed = b[:f.room], true
	}
	n, _ := f.Buffer.Write(b)
	if f.room >= 0 {
		f.room -= n
	}
	if f.crashed {
		return n, errCrash
	}
	return n, nil
}

func (f *crashFile) Sync() error {
	if f.syncs == 0 {
		f.crashed = true
	}
	if f.crashed {
		return errCrash
	}
	f.syncs--
	if f.onSync != nil {
		f.onSync()
	}
	return nil
}

// run is one process: it writes what an earlier one left, then one session of
// each of two agents. It stops where the file crashes.
func run(t *testing.T, state string, f *crashFile, id string) {
	t.Helper()
	c := evidence.NewChain()
	c.EventsWritten = true
	if err := c.OpenState(state); err != nil {
		t.Fatal(err)
	}
	defer c.CloseState() // the lock also ends with a real process
	w := New(f)
	w.Events = true
	b := f.Bytes()
	w.CutShort = len(b) > 0 && b[len(b)-1] != '\n'
	if err := c.Flush(w); err != nil && !f.crashed {
		t.Fatal(err)
	}
	for _, agent := range []string{"a", "b"} {
		for _, n := range []string{"1", "2"} {
			if f.crashed {
				return
			}
			e := event.Event{TenantID: "t", AgentID: agent, SessionID: "s", EventID: id + n, ReceivedAt: time.Unix(1, 0)}
			if err := c.Append(&e); err != nil {
				t.Fatal(err)
			}
			w.Event(e)
		}
	}
	if f.crashed {
		return
	}
	if _, err := c.CloseIdle(0, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(w); err != nil && !f.crashed {
		t.Fatal(err)
	}
}

func check(t *testing.T, b []byte) *evidence.Report {
	t.Helper()
	c := evidence.NewChecker()
	if err := c.Read("f", bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	return c.Report()
}

func quiet(t *testing.T) *bytes.Buffer {
	var b bytes.Buffer
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &b
}

// A crash inside any line of the output, at any line end or at a sync, never looks like tampering:
// not right after it, and not after the next run.
func TestCrashIsNotTampering(t *testing.T) {
	quiet(t)
	full := &crashFile{room: -1, syncs: -1}
	run(t, filepath.Join(t.TempDir(), "chain.json"), full, "x")
	if rep := check(t, full.Bytes()); rep.Result != evidence.Verified {
		t.Fatalf("no crash: %+v", rep.Issues)
	}
	crash := func(room, syncs int) {
		t.Helper()
		state := filepath.Join(t.TempDir(), "chain.json")
		f := &crashFile{room: -1, syncs: -1}
		run(t, state, f, "x")
		f.room, f.syncs = room, syncs
		run(t, state, f, "y")
		if !f.crashed {
			t.Fatalf("no crash at byte %d, sync %d", room, syncs)
		}
		if rep := check(t, f.Bytes()); rep.Result == evidence.Tampered {
			t.Fatalf("crash at byte %d, sync %d: %+v", room, syncs, rep.Issues)
		}
		f.room, f.syncs, f.crashed = -1, -1, false
		run(t, state, f, "z")
		rep := check(t, f.Bytes())
		if rep.Result == evidence.Tampered || len(rep.Logs) != 1 || rep.Logs[0].FirstSeq != 1 {
			t.Fatalf("restart after byte %d, sync %d: %+v %+v", room, syncs, rep.Logs, rep.Issues)
		}
	}
	for room, b := range full.Bytes()[:full.Len()-10] {
		if room%23 == 0 || b == '\n' { // at a line end the record is whole, but not ended
			crash(room, -1)
			crash(room+1, -1)
		}
	}
	crash(-1, 0) // before the state is saved
	crash(-1, 1) // after the anchors are written
}

// The process ends after the anchors are on disk, but before the state says so.
func TestCrashBeforeStateIsConfirmed(t *testing.T) {
	state := filepath.Join(t.TempDir(), "chain.json")
	var unconfirmed []byte
	f := &crashFile{room: -1, syncs: -1}
	f.onSync = func() {
		var err error
		if unconfirmed, err = os.ReadFile(state); err != nil {
			t.Error(err)
		}
	}
	run(t, state, f, "x")
	if err := os.WriteFile(state, unconfirmed, 0o600); err != nil {
		t.Fatal(err)
	}
	f.onSync = nil
	run(t, state, f, "y")
	rep := check(t, f.Bytes())
	if rep.Result != evidence.Verified || rep.Anchors != 6 || rep.Logs[0].LastSeq != 4 {
		t.Fatalf("%d anchors, %+v %+v", rep.Anchors, rep.Logs, rep.Issues)
	}
}

func TestWriteErrors(t *testing.T) {
	logged := quiet(t)
	f := &crashFile{room: 10, syncs: -1}
	w := New(f)
	w.Events = true
	for range 3 {
		w.Event(event.Event{EventID: "lost"})
	}
	if n := strings.Count(logged.String(), "cannot write output, 1 events"); n != 1 || strings.Count(logged.String(), "\n") != 1 {
		t.Fatalf("log: %q", logged)
	}
	w.last = w.last.Add(-logEvery)
	w.Event(event.Event{})
	if !strings.Contains(logged.String(), "4 events and findings lost") {
		t.Fatalf("log: %q", logged)
	}
	if err := w.Anchor([]byte(`{}`)); !errors.Is(err, errCrash) {
		t.Fatalf("anchor: %v", err)
	}
	// Once there is room again, the next record starts on a new line.
	f.room, f.crashed = -1, false
	if err := w.Anchor([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(f.String(), "\n"); len(lines) != 3 || lines[1] != `{"anchor":{},"type":"session_anchor"}` {
		t.Fatalf("%q", f.String())
	}
}

// A pipe cannot be synced, which is no error.
func TestSyncPipe(t *testing.T) {
	r, p, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer p.Close()
	if err := New(p).Sync(); err != nil {
		t.Fatal(err)
	}
}
