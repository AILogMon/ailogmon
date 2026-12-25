// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

// SECURITY CONTEXT
// Entry Points  : OpenDecisionLog, ReadDecisions (a decision log, possibly altered)
// Trust Boundary: the file content is untrusted until the check passes
// Data Sinks    : the decision log and its lock file
// Auth Required : No - file permissions (0600)
// Sensitive Data: Yes - names of people on purpose; callers redact the reason
// Known Risks   : the newest records can be removed; without a key all can be rewritten
// Created       : 2026-12-25

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

// Actions of a Decision.
const (
	ActionBaselineApprove = "baseline_approve"
	ActionProfileInUse    = "profile_in_use"
)

// Decision records what changed the rules for an agent, and who did it.
type Decision struct {
	LogID     string    `json:"log_id"`
	Seq       uint64    `json:"log_seq"` // from 1
	Time      time.Time `json:"time"`
	TenantID  string    `json:"tenant_id"`
	AgentID   string    `json:"agent_id"`
	Action    string    `json:"action"`
	Items     []string  `json:"items,omitempty"` // approved behaviours, as kind=key
	By        string    `json:"by,omitempty"`    // as typed, not authenticated
	OSAccount string    `json:"os_account"`      // that ran the command
	Reason    string    `json:"reason,omitempty"`
	// For ActionProfileInUse, as the profile says.
	ProfileID     string    `json:"profile_id,omitempty"`
	AgentVersion  string    `json:"agent_version,omitempty"`
	ProposedBy    string    `json:"proposed_by,omitempty"`
	ApprovedBy    string    `json:"approved_by,omitempty"`
	ApprovedAt    time.Time `json:"approved_at,omitzero"`
	ProfileDigest string    `json:"profile_digest,omitempty"` // of the file

	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	// Signature signs Hash, which does not cover it.
	Signature *cryptosuite.Signature `json:"signature,omitempty"`
}

// printableError is an error whose text is safe on a terminal.
type printableError struct {
	text string
	err  error
}

func (e *printableError) Error() string { return e.text }
func (e *printableError) Unwrap() error { return e.err }

// logError names the decision log in err. Its path can come from outside, and
// the errors of package os repeat it, so the whole text is escaped.
func logError(path string, err error) error {
	var b strings.Builder
	for _, r := range fmt.Sprintf("decision log %s: %v", path, err) {
		if r == '\n' || unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
		}
	}
	return &printableError{b.String(), err}
}

// Lock keeps other processes that call it away from the file at path until it
// is closed. If one has the lock, the error is ErrStateInUse.
func Lock(path string) (io.Closer, error) { return lockFile(path + ".lock") }

// DecisionLog adds decisions to a file. It holds the file's lock until Close.
type DecisionLog struct {
	path    string
	lock    io.Closer
	signer  cryptosuite.Signer // may be nil
	records []Decision
	broken  error // a failed write is still in the file
}

// errNotUndone says that part of a failed write may be in the file.
var errNotUndone = errors.New("the failed write could not be undone")

// OpenDecisionLog checks the log at path and locks it. If there is no file,
// the first Append creates it.
func OpenDecisionLog(path string, signer cryptosuite.Signer) (*DecisionLog, error) {
	lock, err := Lock(path)
	if err != nil {
		return nil, logError(path, err)
	}
	records, err := ReadDecisions(path, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(err, lock.Close())
	}
	return &DecisionLog{path: path, lock: lock, signer: signer, records: records}, nil
}

// Close lets another process use the log.
func (l *DecisionLog) Close() error { return l.lock.Close() }

// Records returns the decisions, oldest first.
func (l *DecisionLog) Records() []Decision { return l.records }

// Append completes d with its place in the log, hash and signature, and
// returns when it is on disk.
func (l *DecisionLog) Append(d Decision) (err error) {
	defer func() {
		if err != nil {
			err = logError(l.path, err)
		}
	}()
	if l.broken != nil {
		return l.broken
	}
	d.LogID, d.Seq, d.PrevHash = cryptosuite.RandomID(), 1, genesis()
	if n := len(l.records); n > 0 {
		last := l.records[n-1]
		if last.Signature != nil && l.signer == nil {
			return errors.New("the log is signed: give -signing-key")
		}
		d.LogID, d.Seq, d.PrevHash = last.LogID, last.Seq+1, last.Hash
	}
	if d.Hash, err = hashJSON(d); err != nil {
		return err
	}
	if l.signer != nil {
		sig, err := l.signer.Sign(context.Background(), cryptosuite.ForDecision, d.Hash)
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		d.Signature = &sig
	}
	line, err := json.Marshal(struct {
		Type     string   `json:"type"`
		Decision Decision `json:"decision"`
	}{"decision", d})
	if err != nil {
		return err
	}
	if len(line) >= DefaultMaxLine {
		return errors.New("the record is too long: approve fewer behaviours at once")
	}
	if err := appendLine(l.path, line); err != nil {
		if errors.Is(err, errNotUndone) {
			l.broken = err // another record after it would damage the log
		}
		return err
	}
	l.records = append(l.records, d)
	return nil
}

// appendLine adds a line to a file, and returns when it is on disk. If that
// fails it takes the line away again.
func appendLine(path string, line []byte) (err error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // after a good sync, a failed close loses nothing
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if size > 0 {
		// A crash can cut off only the line break of a whole record.
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, size-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	_, err = f.Write(append(line, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		if terr := f.Truncate(size); terr != nil {
			return errors.Join(err, errNotUndone, terr)
		}
		return err
	}
	return nil
}

// ReadDecisions returns the decisions in the log at path, oldest first. Any
// problem that a Checker finds is an error, and then it returns no decisions.
// v may be nil: then signatures are not checked.
func ReadDecisions(path string, v cryptosuite.Verifier) (_ []Decision, err error) {
	defer func() {
		if err != nil {
			err = logError(path, err)
		}
	}()
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := NewChecker()
	c.Verifier = v
	if err := c.Read(filepath.Base(path), f); err != nil {
		return nil, err
	}
	if c.files[0].Lines == 0 {
		return nil, nil // the first write failed
	}
	rep := c.Report()
	if rep.Result != Verified {
		if cut := slices.IndexFunc(rep.Issues, func(is Issue) bool { return is.Message == cutLine }); cut >= 0 && rep.Result == Incomplete {
			return nil, fmt.Errorf("line %d: %s. If nothing is writing to the file, keep a copy, remove this line and try again", rep.Issues[cut].Line, cutLine)
		}
		is := rep.Issues[0]
		return nil, fmt.Errorf("the check failed, %s: line %d: %s", is.Status, is.Line, is.Message)
	}
	if rep.Events+rep.Anchors+rep.Findings > 0 {
		return nil, errors.New("the file holds other records than decisions")
	}
	return c.Decisions(), nil
}

// DecisionIn reports whether a decision about the agent was made in the period.
func (c *Checker) DecisionIn(s *Scope) bool {
	return slices.ContainsFunc(c.decisions.list, func(r *record) bool {
		return c.mine(r.decision.TenantID) && s.Names(r.decision.TenantID, r.decision.AgentID) && s.InPeriod(r.decision.Time)
	})
}

// Decisions returns the decisions that were read, sorted by sequence number.
// They are only as good as the Report says.
func (c *Checker) Decisions() []Decision {
	out := make([]Decision, 0, len(c.decisions.list))
	for _, r := range c.decisions.list {
		out = append(out, *r.decision)
	}
	slices.SortStableFunc(out, func(a, b Decision) int { return cmp.Compare(a.Seq, b.Seq) })
	return out
}
