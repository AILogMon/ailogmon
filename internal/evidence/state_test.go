// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/event"
)

// memSink keeps what was written, and fails when told to.
type memSink struct {
	anchors []json.RawMessage
	fail    func(call string) error
}

func (m *memSink) try(call string) error {
	if m.fail == nil {
		return nil
	}
	return m.fail(call)
}

func (m *memSink) Sync() error { return m.try("sync") }
func (m *memSink) Anchor(b json.RawMessage) error {
	if err := m.try("anchor"); err != nil {
		return err
	}
	m.anchors = append(m.anchors, b)
	return nil
}

func addSession(t *testing.T, c *Chain, agent, sess string) {
	t.Helper()
	e := event.Event{TenantID: "t", AgentID: agent, SessionID: sess, ReceivedAt: time.Unix(1, 0)}
	if err := c.Append(&e); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CloseSession("t", agent, sess, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestStateContinuesLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.json")
	out := &memSink{}
	for _, agent := range []string{"a", "b", "a"} {
		c := NewChain()
		if err := c.OpenState(path); err != nil {
			t.Fatal(err)
		}
		addSession(t, c, agent, "s")
		if err := c.Flush(out); err != nil {
			t.Fatal(err)
		}
		if len(c.log.Pending) != 0 {
			t.Fatal("written anchors are still pending")
		}
		if err := c.CloseState(); err != nil {
			t.Fatal(err)
		}
	}
	var got []Anchor
	for _, raw := range out.anchors {
		var a Anchor
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		got = append(got, a)
	}
	for i, a := range got {
		if a.LogID != got[0].LogID || a.LogSeq != uint64(i+1) || i > 0 && a.LogPrevHash != got[i-1].Hash {
			t.Fatalf("anchor %d: %+v", i, a)
		}
	}
	if got[2].PrevHash != got[0].Hash || got[1].PrevHash != Genesis {
		t.Fatal("agent chains are not continued")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.PathSeparator == '/' && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if left, _ := filepath.Glob(path + ".*.tmp"); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

func TestStateInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.json")
	c := NewChain()
	if err := c.OpenState(path); err != nil {
		t.Fatal(err)
	}
	if err := NewChain().OpenState(path); !errors.Is(err, ErrStateInUse) {
		t.Fatalf("second process: %v", err)
	}
	if err := c.CloseState(); err != nil {
		t.Fatal(err)
	}
	again := NewChain()
	if err := again.OpenState(path); err != nil {
		t.Fatal(err)
	}
	if again.log.LogID != c.log.LogID {
		t.Fatal("a new log was started")
	}
	if err := again.CloseState(); err != nil {
		t.Fatal(err)
	}
}

func TestStateDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.json")
	c := NewChain()
	if err := c.OpenState(path); err != nil {
		t.Fatal(err)
	}
	addSession(t, c, "a", "s")
	if err := c.Flush(&memSink{}); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseState(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty": {}, "cut": good[:len(good)/2], "not a state": []byte("{}"),
		"changed": bytes.Replace(good, []byte(`"log_seq":1`), []byte(`"log_seq":2`), 1),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := NewChain().OpenState(path); err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s: %v", name, err)
		}
		if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, b) {
			t.Errorf("%s: the file was replaced (%v)", name, err)
		}
	}
	newer := newLogState()
	newer.Version++
	if err := writeState(path, newer); err != nil {
		t.Fatal(err)
	}
	if err := NewChain().OpenState(path); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("newer version: %v", err)
	}
	link := filepath.Join(filepath.Dir(path), "link.json")
	if err := os.Symlink("chain.json", link); err == nil {
		if err := NewChain().OpenState(link); err == nil || !strings.Contains(err.Error(), "regular") {
			t.Errorf("link: %v", err)
		}
	}
}

// An anchor counts as written only when it was written and synced.
func TestFlushKeepsUnwritten(t *testing.T) {
	disk := errors.New("disk")
	for _, tc := range []struct {
		name          string
		failAt        int // call number
		kept, written int
	}{
		{"sync before", 1, 2, 0}, {"first anchor", 2, 2, 0}, {"second anchor", 3, 1, 1}, {"sync after", 4, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewChain()
			addSession(t, c, "a", "s")
			addSession(t, c, "b", "s")
			n := 0
			out := &memSink{fail: func(string) error {
				if n++; n == tc.failAt {
					return disk
				}
				return nil
			}}
			if err := c.Flush(out); !errors.Is(err, disk) {
				t.Fatalf("error %v", err)
			}
			if len(c.log.Pending) != tc.kept || len(out.anchors) != tc.written {
				t.Fatalf("%d pending, %d written", len(c.log.Pending), len(out.anchors))
			}
			if err := c.Flush(out); err != nil || len(c.log.Pending) != 0 {
				t.Fatalf("retry: %v", err)
			}
		})
	}
}

// If the state cannot be saved, no anchor may reach the output.
func TestFlushNeedsState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := NewChain()
	if err := c.OpenState(filepath.Join(dir, "chain.json")); err != nil {
		t.Fatal(err)
	}
	defer c.CloseState()
	addSession(t, c, "a", "s")
	if err := os.Rename(dir, dir+"2"); err != nil {
		t.Skip("cannot move the directory:", err)
	}
	out := &memSink{}
	if err := c.Flush(out); err == nil || len(out.anchors) != 0 || len(c.log.Pending) != 1 {
		t.Fatalf("%v, %d written, %d pending", err, len(out.anchors), len(c.log.Pending))
	}
}
