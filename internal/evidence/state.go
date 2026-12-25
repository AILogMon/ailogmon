// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

// SECURITY CONTEXT
// Entry Points  : OpenState (the state file)
// Trust Boundary: the state directory, writable only by the service user
// Data Sinks    : the state file and its lock file; anchors go to a Sink
// Auth Required : No - file permissions (0600)
// Sensitive Data: Yes - tenant, agent and session IDs; no keys and no events
// Known Risks   : an older copy of the state makes a fork, which a check reports as tampering
// Created       : 2026-12-25

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

// ErrStateInUse is returned when another process uses the state file.
var ErrStateInUse = errors.New("in use by another process")

const stateVersion = 1

// logState is where a log stands. The next anchor continues from here.
type logState struct {
	Version int               `json:"version"`
	LogID   string            `json:"log_id"`
	Seq     uint64            `json:"log_seq"`
	Head    string            `json:"log_head"`
	Agents  map[string]string `json:"agents"` // agentKey -> last anchor hash
	// Pending holds anchors that may not be in the output yet, as the bytes
	// to write: decoding and encoding again could change them.
	Pending []json.RawMessage `json:"pending"`
}

func newLogState() logState {
	return logState{Version: stateVersion, LogID: cryptosuite.RandomID(), Agents: map[string]string{}}
}

// stateFile is the form on disk. The digest finds damage, not tampering.
type stateFile struct {
	Digest string          `json:"digest"`
	State  json.RawMessage `json:"state"`
}

// OpenState continues the log in the state file at path, or starts one if
// there is no file, and keeps the file up to date from then on. Call it
// before the chain is used, and CloseState at the end. Any other problem
// than a missing file is an error, also a missing directory: a silent new log
// would hide it.
func (c *Chain) OpenState(path string) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("chain state %s: %w", path, err)
		}
	}()
	lock, err := lockFile(path + ".lock")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = lock.Close()
		}
	}()
	log, err := readState(path)
	if errors.Is(err, os.ErrNotExist) {
		log = newLogState()
		err = writeState(path, log) // fail now, not at the first anchor
	}
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log, c.statePath, c.stateLock = log, path, lock
	return nil
}

// CloseState lets another process use the state file.
func (c *Chain) CloseState() error {
	if c.stateLock == nil {
		return nil
	}
	return c.stateLock.Close()
}

// openRegular opens a file for reading that is not a link.
func openRegular(path string) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	// [SECURE]: saving replaces the name, and the lock is on the name, so a
	// link would split the state in two.
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return root.Open(filepath.Base(path))
}

func readState(path string) (logState, error) {
	var s logState
	f, err := openRegular(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return s, err
	}
	var file stateFile
	if json.Unmarshal(b, &file) != nil || cryptosuite.Verify(file.Digest, file.State) != nil || json.Unmarshal(file.State, &s) != nil {
		return s, errors.New("the file is damaged")
	}
	if s.Version != stateVersion {
		return s, fmt.Errorf("version %d is not supported", s.Version)
	}
	if s.LogID == "" || s.Agents == nil {
		return s, errors.New("the file is damaged")
	}
	return s, nil
}

// writeState replaces the file in one step, and returns when it is on disk.
func writeState(path string, s logState) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if b, err = json.Marshal(stateFile{Digest: cryptosuite.Sum(b), State: b}); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, as it should
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err == nil {
		err = syncDir(dir)
	}
	return err
}

func (c *Chain) saveState() error {
	if c.statePath == "" {
		return nil
	}
	c.mu.Lock()
	s := c.log
	s.Agents = maps.Clone(s.Agents)
	s.Pending = slices.Clone(s.Pending)
	c.mu.Unlock()
	if err := writeState(c.statePath, s); err != nil {
		return fmt.Errorf("save chain state: %w", err)
	}
	return nil
}

// Sink takes anchors for the output.
type Sink interface {
	// Anchor writes one anchor, given as JSON.
	Anchor(json.RawMessage) error
	// Sync returns when everything written so far is on disk.
	Sync() error
}

// Flush writes the anchors that are not in the output yet. An anchor that
// could not be written stays pending for the next call. Call Flush from one
// goroutine, the one that closes sessions.
//
// The order makes a crash at any point harmless: the events are on disk
// before the state that anchors them, and an anchor stays in the state until
// it is on disk too. After a crash it is written again, so an anchor can be
// in the output more than once, with the same bytes.
func (c *Chain) Flush(out Sink) error {
	c.mu.Lock()
	pending := slices.Clone(c.log.Pending)
	c.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	if err := out.Sync(); err != nil {
		return fmt.Errorf("write events to disk: %w", err)
	}
	// [SECURE]: never write an anchor that the state does not know. A restart
	// would give its place in the log to another one.
	if err := c.saveState(); err != nil {
		return err
	}
	var err error
	written := 0
	for written < len(pending) && err == nil {
		if err = out.Anchor(pending[written]); err == nil {
			written++
		}
	}
	if serr := out.Sync(); serr != nil {
		written, err = 0, errors.Join(err, serr)
	}
	if err != nil {
		err = fmt.Errorf("%d anchors are not written yet: %w", len(pending)-written, err)
	}
	c.mu.Lock()
	c.log.Pending = c.log.Pending[written:]
	c.mu.Unlock()
	return errors.Join(err, c.saveState())
}
