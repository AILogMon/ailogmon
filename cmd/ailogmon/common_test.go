// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
)

type fullDisk struct{}

func (fullDisk) Anchor(json.RawMessage) error { return errors.New("disk full") }
func (fullDisk) Sync() error                  { return nil }

// A start must not fail because the output cannot be written: that would
// stop detection. The anchors stay pending.
func TestBuildStartsWhileOutputCannotBeWritten(t *testing.T) {
	const full = "/dev/full"
	if _, err := os.Stat(full); err != nil {
		t.Skip("needs", full)
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	c := evidence.NewChain()
	if err := c.OpenState(state); err != nil {
		t.Fatal(err)
	}
	e := event.Event{EventID: "t/1", TraceID: "t", TenantID: "acme", AgentID: "a", SessionID: "s", ReceivedAt: time.Now()}
	if err := c.Append(&e); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CloseIdle(0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(fullDisk{}); err == nil {
		t.Fatal("a failed write gave no error")
	}
	if err := c.CloseState(); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "out.jsonl")
	ef := engineFlags{tenant: "acme", profiles: t.TempDir(), format: "native", digest: "sha256", noBaseline: true, chainState: state}
	for _, step := range []struct {
		out  string
		want int64
	}{{full, 0}, {out, 1}} {
		ef.out = step.out
		eng, err := ef.build()
		if err != nil {
			t.Fatalf("start with output %s: %v", step.out, err)
		}
		eng.close()
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Fatalf("the pending anchor was not written later: %v", err)
	}
}

func TestStateDirectoryMustExist(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "typo")
	if err := evidence.NewChain().OpenState(filepath.Join(dir, "state.json")); err == nil {
		t.Fatal("a missing directory was accepted")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory was created: %v", err)
	}
}
