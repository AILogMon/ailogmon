// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package evidence

// SECURITY CONTEXT
// Entry Points  : Checker.Read (evidence files, possibly altered by an attacker)
// Trust Boundary: every byte read is untrusted, including hashes and links
// Data Sinks    : Report, whose strings may hold file content; quote them for a terminal
// Auth Required : No - an offline check of files the caller can read
// Sensitive Data: Yes - events; the report holds only identities, hashes and positions
// Known Risks   : some removed, added or rewritten records cannot be shown (limits)
// Created       : 2026-12-25

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
)

// Status is the outcome of a check, and the weight of one issue in it.
type Status string

// The report's result is the first of these that applies.
const (
	Tampered   Status = "TAMPERED"   // the records contradict each other
	Unreadable Status = "UNREADABLE" // a line could not be read, so it was not checked
	Incomplete Status = "INCOMPLETE" // no contradiction, but not everything can be checked
	Verified   Status = "VERIFIED"
)

var rank = map[Status]int{Tampered: 0, Unreadable: 1, Incomplete: 2, Verified: 3}

const (
	// DefaultMaxLine is the longest line a Checker reads, in bytes.
	DefaultMaxLine = 16 << 20
	// MaxIssues is how many issues of each status a report lists. The rest
	// are only counted.
	MaxIssues = 1000
	// maxText bounds each identity copied from a file into a report, in bytes.
	maxText = 256

	cutLine = "the last line is cut short: a crash, or a file that is still being written"
)

// limits says what this check cannot show. It depends on what the files hold
// and what was checked.
func (c *Checker) limits(rep *Report) []string {
	var out []string
	if c.Scope != nil {
		out = append(out, "Only the events in the scope were asked for. If events of an anchor outside it are missing, this is not reported as a problem.")
	}
	if c.Scope != nil && c.inScope == 0 && c.DecisionIn(c.Scope) {
		out = append(out, "No session in the files closed in the scope. The scope has only decisions, such as approvals.")
	}
	if c.Tenant != "" {
		if rep.Events+rep.Anchors+rep.Decisions == 0 {
			out = append(out, "The files have no events, anchors or decisions of this tenant, so nothing was checked for it.")
		}
		out = append(out, "Only records that name this tenant are counted. If a record was changed to name another tenant and got a new correct hash, it counts as removed.")
	}
	if rep.Decisions > 0 {
		out = append(out,
			"The newest decisions, or a whole decision log, can be removed. To find that, compare the last sequence number and head with values noted elsewhere.",
			"In a decision, \"by\" is what the operator typed. Only the account and the signing key say more about who it was.")
		if rep.Events+rep.Anchors+rep.Findings == 0 {
			if rep.SignaturesChecked {
				return append(out, "Whoever holds the signing key can sign anything. Keep it apart from the files.")
			}
			return append(out, "No signatures were checked. Someone who can write to a decision log can add decisions, or change any and recompute every hash.")
		}
	}
	if c.unlogged == 0 && len(rep.Logs) == 0 {
		of := ""
		if c.Tenant != "" {
			of = " of this tenant"
		}
		out = append(out, "The files have no anchors"+of+". If whole sessions, agents or runs were removed, this check cannot show it.")
	}
	if c.unlogged > 0 {
		out = append(out,
			"Anchors without a log ID, from an older version: each start of AILogMon began a new chain for each agent. If a whole run was removed, this check cannot show it.",
			"In the same way, agents are not linked to each other there. If all records of one agent were removed, this check cannot show it.",
			"There, an agent's newest sessions in each run can be removed together with their anchors, also from the middle of the file. This check cannot show it.")
	}
	if len(rep.Logs) > 0 {
		out = append(out,
			"The newest anchors of each log can be removed together with their events. To find that, compare the last sequence number and head of the log with values noted elsewhere.",
			"If all records of a log were removed, this check cannot show it. Without -chain-state each start of AILogMon is a log of its own, so this can be a whole run.")
	}
	out = append(out, "Events that have no anchor yet can be removed, from the newest back. This check cannot show it.")
	if rep.SignaturesChecked {
		out = append(out,
			"Whoever holds the signing key can sign anything. Keep it apart from the files.",
			"Records of another log that is signed with the same key can be added. Use one key for each installation.",
			"Events that no anchor covers are not signed. Someone who can write to the file can change or add them.")
	} else {
		out = append(out,
			"No signatures were checked. Someone who can append to the file can add a whole run, a session after the newest anchor, or more events to a session that is already anchored, with correct hashes.",
			"Someone who can rewrite the whole file can change anything and recompute every hash.")
	}
	return append(out, "Findings are not chained or signed. This check does not show if a finding was changed, added or removed.")
}

// Issue is one problem. Line is 0 when the issue is about a whole file.
type Issue struct {
	Status    Status `json:"status"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	TenantID  string `json:"tenant_id,omitempty"`
	AgentID   string `json:"agent_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Message   string `json:"message"`
	file      int
}

// FileSummary counts the records in one file.
type FileSummary struct {
	Name     string `json:"name"`
	Lines    int    `json:"lines"`
	Events   int    `json:"events"`
	Anchors  int    `json:"anchors"`
	Findings int    `json:"findings"`
	// Decisions are of the decision log, which is a file of its own.
	Decisions int `json:"decisions"`
	// LongLines is how many lines were longer than MaxLine and not read.
	LongLines int `json:"long_lines"`
}

// AgentSummary counts one agent's records and chains.
type AgentSummary struct {
	TenantID string `json:"tenant_id"`
	AgentID  string `json:"agent_id"`
	// Starts is how many agent chains begin at the zero digest: one for each
	// log with an anchor of this agent. Without a state file, each run of
	// AILogMon is a log.
	Starts        int `json:"starts"`
	Anchors       int `json:"anchors"`
	Sessions      int `json:"sessions"`
	SessionStarts int `json:"session_starts"`
	Events        int `json:"events"`
	// AnchoredEvents is how many events an anchor covers.
	AnchoredEvents int `json:"anchored_events"`
}

// LogSummary shows where one log begins and ends in the files.
type LogSummary struct {
	LogID    string `json:"log_id"`
	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`
	// Head is the hash of the last record.
	Head string `json:"head"`
}

// Report is the result of a check. File names and identities come from
// outside, so quote them before printing them to a terminal.
type Report struct {
	Result Status `json:"result"`
	// Scope is the scope of the check, if there was one, and OutOfScope how
	// many anchors outside it have no events in the files.
	Scope             *Scope        `json:"scope,omitempty"`
	OutOfScope        int           `json:"out_of_scope,omitempty"`
	Files             []FileSummary `json:"files"`
	Events            int           `json:"events"`
	Anchors           int           `json:"anchors"`
	Findings          int           `json:"findings"`
	UnmatchedFindings int           `json:"unmatched_findings"`
	// LongLines is how many lines were too long to read. The records around
	// them can look as if one was removed.
	LongLines int             `json:"long_lines"`
	Agents    []*AgentSummary `json:"agents"`
	Logs      []LogSummary    `json:"logs"`
	// SignedAnchors is how many anchors have a signature, valid or not.
	SignedAnchors     int  `json:"signed_anchors"`
	SignaturesChecked bool `json:"signatures_checked"`
	// Decisions, and their logs, are apart from the anchors.
	Decisions       int          `json:"decisions"`
	SignedDecisions int          `json:"signed_decisions"`
	DecisionLogs    []LogSummary `json:"decision_logs"`
	// IssueCounts counts every issue; Issues lists up to MaxIssues of each status.
	IssueCounts map[Status]int `json:"issue_counts"`
	Issues      []Issue        `json:"issues"`
	Limits      []string       `json:"limits"`
}

type agentID struct{ tenant, agent string }

type agentState struct {
	id agentID
	AgentSummary
}

type sessionID struct{ tenant, agent, session string }

type sessionState struct {
	id      sessionID
	agent   *agentState
	open    int     // events that no anchor covers
	firstAt *record // the first of them in the files
	oldest  time.Time
}

type position struct{ file, line int }

// record is one event or anchor. It does not keep the line itself.
type record struct {
	position
	session    *sessionState
	hash, prev string
	bad        bool // its hash does not match its content

	parent   *record
	root     *record // where following prev ends; the same for a whole run of anchors
	children int
	start    bool // prev is a zero digest
	missing  bool // prev names no record in the files
	walk     int

	// Events.
	receivedAt time.Time
	covered    *record // the anchor that covers it
	anchor     *record // the anchor that names this event as its last

	// Anchors.
	final         string
	count         int
	segment       int
	closedAt      time.Time
	written       bool // the anchor says that its events were written
	logID         string
	logSeq        uint64
	logPrev       string
	signature     string // as in the file, with its key
	runHasEvents  bool   // on a root: the run also wrote its events
	eventsMissing bool

	decision *Decision
}

// chainSet holds all records of one kind, by the hash they claim.
type chainSet struct {
	kind   string
	list   []*record
	byHash map[string]*record
}

type findingRef struct {
	position
	hash  string
	agent agentID
	time  time.Time
}

// Checker checks evidence files as one set: call Read for each file, then
// Report once. It follows hash links, so the order of lines and files does
// not matter. A Checker is for one goroutine.
type Checker struct {
	// MaxLine is the longest line to read, in bytes. A longer line is
	// skipped and reported.
	MaxLine int
	// Verifier, if set, must accept the signature of every anchor and decision.
	Verifier cryptosuite.Verifier
	// Scope, if set, says which anchors need their events in the files. All
	// other checks stay the same for all records.
	Scope *Scope
	// Tenant, if set, limits the report to this tenant: records of others are
	// read, because logs span tenants, but not counted. A contradiction is
	// reported for any record, without the identity if that is of another
	// tenant, because whoever changed a record can also have changed its
	// tenant. What is only incomplete in others is left out. File line counts
	// and log positions still cover all tenants.
	Tenant string

	files    []FileSummary
	agents   map[agentID]*agentState
	sessions map[sessionID]*sessionState
	events   chainSet
	anchors  chainSet
	findings []findingRef
	// decisions are not linked by hash like the others: checkLogs is enough.
	decisions chainSet
	signed    map[string]int // by kind of record
	unlogged  int            // anchors without a place in a log
	counts    map[Status]int
	issues    []Issue
	// padded has the lines that hold more than their record, so nobody can say
	// whose data that is.
	padded     map[position]bool
	hasRecords map[int]bool       // files with an event, anchor or decision of any tenant
	outside    map[string]*record // anchors outside the scope, by their last event
	inScope    int                // anchors
	noEvents   int                // anchors outside the scope whose events are not in the files
}

// NewChecker returns an empty Checker.
func NewChecker() *Checker {
	return &Checker{
		MaxLine: DefaultMaxLine,
		agents:  map[agentID]*agentState{}, sessions: map[sessionID]*sessionState{},
		events:    chainSet{kind: "event", byHash: map[string]*record{}},
		anchors:   chainSet{kind: "anchor", byHash: map[string]*record{}},
		decisions: chainSet{kind: "decision", byHash: map[string]*record{}},
		signed:    map[string]int{},
		counts:    map[Status]int{},
		padded:    map[position]bool{}, hasRecords: map[int]bool{},
		outside: map[string]*record{},
	}
}

func clip(s string) string {
	if len(s) > maxText {
		return strings.ToValidUTF8(s[:maxText], "") + "..."
	}
	return s
}

func (c *Checker) mine(tenant string) bool { return c.Tenant == "" || c.Tenant == tenant }

func (c *Checker) issue(st Status, at position, s *sessionState, format string, args ...any) {
	if s != nil && !c.mine(s.id.tenant) {
		// [SECURE]: a record that contradicts others cannot be trusted to say
		// whose it is. It can be one of this tenant with another name on it.
		if st != Tampered {
			return
		}
		s = nil
	}
	c.counts[st]++
	if c.counts[st] > MaxIssues {
		return
	}
	is := Issue{Status: st, File: c.files[at.file].Name, Line: at.line, Message: fmt.Sprintf(format, args...), file: at.file}
	if s != nil {
		is.TenantID, is.AgentID, is.SessionID = clip(s.id.tenant), clip(s.id.agent), clip(s.id.session)
	}
	c.issues = append(c.issues, is)
}

// Add adds an issue that the caller found itself.
func (c *Checker) Add(is Issue) {
	is.file = -1
	if c.counts[is.Status]++; c.counts[is.Status] <= MaxIssues {
		c.issues = append(c.issues, is)
	}
}

func (c *Checker) where(r *record) string {
	return fmt.Sprintf("line %d of %q", r.line, clip(c.files[r.file].Name))
}

// Read reads one file. name is only used in the report. Problems with the
// content are kept for the report; the error is a failure to read.
func (c *Checker) Read(name string, r io.Reader) error {
	c.files = append(c.files, FileSummary{Name: name})
	at := position{file: len(c.files) - 1}
	return eachLine(r, c.MaxLine, func(n int, line []byte, tooLong, ended bool) error {
		at.line = n
		c.files[at.file].Lines++
		text := bytes.TrimSpace(line)
		switch {
		case tooLong:
			c.files[at.file].LongLines++
			c.issue(Unreadable, at, nil, "line is longer than %d bytes", c.MaxLine)
		case len(text) == 0:
		case json.Valid(text):
			c.line(at, text)
		case !ended:
			c.issue(Incomplete, at, nil, cutLine)
		default:
			c.issue(Unreadable, at, nil, "line is not valid JSON")
		}
		return nil
	})
}

// eachLine calls fn for each line of r, with its line break. The line is only
// valid during the call. Of a line longer than limit fn gets only a part.
func eachLine(r io.Reader, limit int, fn func(n int, line []byte, tooLong, ended bool) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var line []byte
	for n := 1; ; n++ {
		line = line[:0]
		tooLong, ended := false, false
		var err error
		for !ended && err == nil {
			var part []byte
			part, err = br.ReadSlice('\n')
			ended = err == nil
			if errors.Is(err, bufio.ErrBufferFull) {
				err = nil
			}
			// [SECURE]: a line is never held beyond the limit, so a file
			// without line breaks cannot exhaust memory.
			if tooLong = tooLong || len(line)+len(part) > limit; !tooLong {
				line = append(line, part...)
			}
		}
		if err != nil && err != io.EOF {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if ended || tooLong || len(line) > 0 {
			if err := fn(n, line, tooLong, ended); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func isKey(m map[string]json.RawMessage, k string) bool { _, ok := m[k]; return ok }

// line sorts one valid JSON line into events, anchors, decisions and findings.
func (c *Checker) line(at position, b []byte) {
	// [SECURE]: decoders keep the last of two equal keys and hide the first.
	if k, dup := duplicateKey(b); dup {
		c.padded[at] = true
		c.issue(Tampered, at, nil, "JSON key %q appears twice in one object", clip(k))
	}
	var env map[string]json.RawMessage
	if json.Unmarshal(b, &env) != nil || env == nil {
		c.issue(Incomplete, at, nil, "not a record that AILogMon writes")
		return
	}
	var typ string
	_ = json.Unmarshal(env["type"], &typ)
	body := map[string]string{"event": "event", "session_anchor": "anchor", "finding": "finding", "decision": "decision"}[typ]
	if body == "" {
		disguised := strings.EqualFold(typ, "event") || strings.EqualFold(typ, "session_anchor") || strings.EqualFold(typ, "decision")
		for k := range env {
			disguised = disguised || typ == "" && (strings.EqualFold(k, "type") || strings.EqualFold(k, "event") || strings.EqualFold(k, "anchor") || strings.EqualFold(k, "decision"))
		}
		if disguised {
			c.issue(Tampered, at, nil, "looks like an evidence record, but its \"type\" is not as AILogMon writes it")
			return
		}
		if string(env["class_uid"]) == "2004" && typ == "" { // OCSF Detection Finding
			f := findingRef{position: at}
			var u struct {
				Hash string `json:"ailogmon.event_hash"`
			}
			_ = json.Unmarshal(env["unmapped"], &u)
			var meta struct {
				TenantUID string `json:"tenant_uid"`
			}
			_ = json.Unmarshal(env["metadata"], &meta)
			var agents []struct{ UID string }
			_ = json.Unmarshal(env["resources"], &agents)
			var ms int64
			_ = json.Unmarshal(env["time"], &ms)
			f.hash, f.agent.tenant, f.time = u.Hash, meta.TenantUID, time.UnixMilli(ms)
			if len(agents) == 1 {
				f.agent.agent = agents[0].UID
			}
			c.finding(f)
			return
		}
		c.issue(Incomplete, at, nil, "not a record that this version of AILogMon knows")
		return
	}
	// The hash covers only the record inside, so nothing may sit beside it.
	if len(env) != 2 || !isKey(env, body) {
		c.padded[at] = true
		c.issue(Tampered, at, nil, "a %q line must hold the keys \"type\" and %q and no other", typ, body)
	}
	raw := env[body]
	if raw == nil {
		return
	}
	if body != "finding" {
		c.hasRecords[at.file] = true
	}
	switch body {
	case "event":
		c.files[at.file].Events++
		var e event.Event
		if json.Unmarshal(raw, &e) != nil {
			c.issue(Tampered, at, nil, "not a valid event record")
			return
		}
		if !c.mine(e.TenantID) {
			c.files[at.file].Events--
		}
		r := &record{position: at, session: c.session(e.TenantID, e.AgentID, SessionOf(&e)), hash: e.Hash, prev: e.PrevHash, receivedAt: e.ReceivedAt}
		c.content(r, raw, eventFields, "")
		c.add(&c.events, r)
	case "anchor":
		c.files[at.file].Anchors++
		var a Anchor
		if json.Unmarshal(raw, &a) != nil {
			c.issue(Tampered, at, nil, "not a valid anchor record")
			return
		}
		if !c.mine(a.TenantID) {
			c.files[at.file].Anchors--
		}
		r := &record{position: at, session: c.session(a.TenantID, a.AgentID, a.SessionID), hash: a.Hash, prev: a.PrevHash,
			final: a.SessionFinalHash, count: a.SessionEvents, segment: a.Segment, closedAt: a.ClosedAt,
			written: a.EventsWritten, logID: a.LogID, logSeq: a.LogSeq, logPrev: a.LogPrevHash}
		c.checkSignature(r, "anchor", cryptosuite.ForAnchor, a.Signature)
		c.content(r, raw, anchorFields, `,"hash":""`)
		c.add(&c.anchors, r)
	case "decision":
		c.files[at.file].Decisions++
		var d Decision
		if json.Unmarshal(raw, &d) != nil {
			c.issue(Tampered, at, nil, "not a valid decision record")
			return
		}
		if !c.mine(d.TenantID) {
			c.files[at.file].Decisions--
		}
		r := &record{position: at, session: &sessionState{id: sessionID{tenant: d.TenantID, agent: d.AgentID}}, hash: d.Hash, prev: d.PrevHash,
			logID: d.LogID, logSeq: d.Seq, logPrev: d.PrevHash, decision: &d}
		if l := c.decisions.list; len(l) > 0 && l[len(l)-1].file == at.file && l[len(l)-1].logID != d.LogID {
			c.issue(Tampered, at, r.session, "the decision is of another log than the one before it in this file")
		}
		c.checkSignature(r, "decision", cryptosuite.ForDecision, d.Signature)
		c.content(r, raw, decisionFields, `,"hash":""`)
		c.add(&c.decisions, r)
	case "finding":
		var f struct {
			Hash   string    `json:"event_hash"`
			Tenant string    `json:"tenant_id"`
			Agent  string    `json:"agent_id"`
			Time   time.Time `json:"time"`
		}
		_ = json.Unmarshal(raw, &f)
		c.finding(findingRef{at, f.Hash, agentID{f.Tenant, f.Agent}, f.Time})
	}
}

func (c *Checker) finding(f findingRef) {
	if !c.mine(f.agent.tenant) {
		return
	}
	c.files[f.file].Findings++
	c.findings = append(c.findings, f)
}

func (c *Checker) session(tenant, agent, sess string) *sessionState {
	id := sessionID{tenant, agent, sess}
	s := c.sessions[id]
	if s == nil {
		aid := agentID{tenant, agent}
		a := c.agents[aid]
		if a == nil {
			a = &agentState{id: aid, AgentSummary: AgentSummary{TenantID: clip(tenant), AgentID: clip(agent)}}
			c.agents[aid] = a
		}
		a.Sessions++
		s = &sessionState{id: id, agent: a}
		c.sessions[id] = s
	}
	return s
}

func fieldsOf(v any) map[string]bool {
	t, out := reflect.TypeOf(v), map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			out[name] = true
		}
	}
	return out
}

var eventFields, anchorFields, decisionFields = fieldsOf(event.Event{}), fieldsOf(Anchor{}), fieldsOf(Decision{})

// checkSignature checks a record's signature if there is a Verifier.
func (c *Checker) checkSignature(r *record, kind string, p cryptosuite.Purpose, sig *cryptosuite.Signature) {
	if sig != nil {
		if c.mine(r.session.id.tenant) {
			c.signed[kind]++
		}
		// A Signature is two strings and bytes, so this cannot fail.
		b, _ := json.Marshal(sig)
		r.signature = `,"signature":` + string(b)
	}
	if c.Verifier == nil {
		return
	}
	if sig == nil {
		c.issue(Tampered, r.position, r.session, "the %s is not signed", kind)
	} else if err := cryptosuite.CheckSignature(context.Background(), c.Verifier, p, r.hash, *sig); err != nil {
		c.issue(Tampered, r.position, r.session, "signature: %s", clip(err.Error()))
	}
}

// content checks a record's hash over its bytes as they are in the file,
// not over a decoded copy, so anything a decoder would drop still counts.
// emptyHash is what stands in place of the hash member in the hashed form.
func (c *Checker) content(r *record, raw []byte, known map[string]bool, emptyHash string) {
	// A quote inside a JSON string is escaped, so this text can only be the
	// members themselves. The signature must be as it would be written again,
	// so it has only one form.
	prev := `"prev_hash":"` + r.prev + `"`
	links := []byte(prev + `,"hash":"` + r.hash + `"` + r.signature)
	if r.hash == "" || r.prev == "" || bytes.Count(raw, links) != 1 {
		r.bad = true
		c.issue(Tampered, r.position, r.session, "hash, prev_hash or signature are missing or not as AILogMon writes them")
	} else {
		err := cryptosuite.Verify(r.hash, bytes.Replace(raw, links, []byte(prev+emptyHash), 1))
		r.bad = err != nil
		switch {
		case errors.Is(err, cryptosuite.ErrNotApproved):
			c.issue(Tampered, r.position, r.session, "the hash uses an algorithm that is not approved")
		case err != nil:
			c.issue(Tampered, r.position, r.session, "content does not match its hash")
		}
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(raw, &m)
	for k := range m {
		if known[k] {
			continue
		}
		// A good hash shows that a newer version wrote the field.
		c.padded[r.position] = c.padded[r.position] || r.bad
		st, why := Incomplete, "is not known to this version of AILogMon"
		for f := range known {
			if strings.EqualFold(f, k) {
				st, why = Tampered, "differs from a known field only in case"
			}
		}
		c.issue(st, r.position, r.session, "field %q %s", clip(k), why)
	}
}

// add files a record under the hash it claims. Of two records with one hash
// it keeps the one whose content matches. Only a good anchor of a log may be
// repeated with the same bytes: after a crash AILogMon writes the last ones
// again.
func (c *Checker) add(set *chainSet, r *record) {
	if old := set.byHash[r.hash]; old != nil {
		if set.kind == "anchor" && r.logID != "" && !r.bad && !old.bad && r.signature == old.signature {
			return
		}
		c.issue(Tampered, r.position, r.session, "this %s has the same hash as %s: a duplicated line", set.kind, c.where(old))
		if r.bad || !old.bad {
			return
		}
		// Take the place of the bad one, also in the list.
		*old = *r
		return
	}
	set.byHash[r.hash] = r
	set.list = append(set.list, r)
}

// link resolves prev_hash for every record and reports links to another
// chain, forks and cycles. same says whether two records may share a chain.
func (c *Checker) link(set *chainSet, same func(a, b *record) bool) {
	for _, r := range set.list {
		if r.start = cryptosuite.IsZero(r.prev); r.start {
			continue
		}
		p := set.byHash[r.prev]
		if p == nil {
			r.missing = true
			continue
		}
		if !same(r, p) {
			c.issue(Tampered, r.position, r.session, "prev_hash points to an %s of another chain, %s", set.kind, c.where(p))
			continue
		}
		r.parent = p
		if p.children++; p.children > 1 {
			c.issue(Tampered, r.position, r.session, "fork: more than one %s follows %s", set.kind, c.where(p))
		}
	}
	// Each record is walked once: a walk stops where an earlier one passed.
	var path []*record
	for i, first := range set.list {
		path = path[:0]
		r := first
		for r.walk == 0 {
			r.walk = i + 1
			path = append(path, r)
			if r.parent == nil {
				break
			}
			r = r.parent
		}
		root := r.root
		if root == nil {
			root = r // the end of the chain, or the closing point of a cycle
			if r.parent != nil {
				c.issue(Tampered, r.position, r.session, "cycle: prev_hash links lead back to this %s", set.kind)
			}
		}
		for _, p := range path {
			p.root = root
		}
	}
}

// Report links and checks everything that was read. Call it once.
func (c *Checker) Report() *Report {
	c.link(&c.events, func(a, b *record) bool { return a.session == b.session })
	c.link(&c.anchors, func(a, b *record) bool { return a.session.agent == b.session.agent })
	c.checkAnchors()
	c.checkEvents()
	c.checkMissing()

	rep := &Report{Result: Verified, Files: c.files, IssueCounts: c.counts, Logs: c.checkLogs("anchor", c.anchors.list),
		DecisionLogs: c.checkLogs("decision", c.decisions.list), SignedDecisions: c.signed["decision"],
		SignedAnchors: c.signed["anchor"], SignaturesChecked: c.Verifier != nil, Agents: []*AgentSummary{}, Issues: []Issue{}}
	for _, f := range c.findings {
		if c.events.byHash[f.hash] == nil {
			rep.UnmatchedFindings++
			c.issue(Incomplete, f.position, nil, "finding: its event is not in the files")
		}
	}
	if c.Scope != nil {
		rep.Scope, rep.OutOfScope = c.Scope, c.noEvents
		if c.inScope == 0 && !c.DecisionIn(c.Scope) {
			c.Add(Issue{Status: Incomplete, Message: "no anchor and no decision in the files is in the scope, so no events were asked for: check the tenant, agent and period"})
		}
	}
	for i, f := range c.files {
		rep.Events += f.Events
		rep.Anchors += f.Anchors
		rep.Findings += f.Findings
		rep.Decisions += f.Decisions
		rep.LongLines += f.LongLines
		if !c.hasRecords[i] {
			c.issue(Incomplete, position{file: i}, nil, "the file has no evidence records")
		}
	}
	if c.Tenant != "" && rep.Events+rep.Anchors+rep.Decisions == 0 {
		c.Add(Issue{Status: Incomplete, Message: "the files have no evidence records of this tenant"})
	}
	for _, a := range c.agents {
		if c.mine(a.id.tenant) {
			rep.Agents = append(rep.Agents, &a.AgentSummary)
		}
	}
	sort.Slice(rep.Agents, func(i, j int) bool {
		a, b := rep.Agents[i], rep.Agents[j]
		if a.TenantID != b.TenantID {
			return a.TenantID < b.TenantID
		}
		return a.AgentID < b.AgentID
	})
	sort.SliceStable(c.issues, func(i, j int) bool {
		a, b := c.issues[i], c.issues[j]
		if a.Status != b.Status {
			return rank[a.Status] < rank[b.Status]
		}
		if a.file != b.file {
			return a.file < b.file
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Message < b.Message
	})
	rep.Issues = append(rep.Issues, c.issues...)
	rep.Limits = c.limits(rep)
	if len(c.files) == 0 {
		rep.Result = Incomplete
	}
	for st := range c.counts {
		if rank[st] < rank[rep.Result] {
			rep.Result = st
		}
	}
	return rep
}

// checkAnchors checks each anchor against the events it covers: from its
// last event back to the event of the anchor before it, or to the start.
func (c *Checker) checkAnchors() {
	for _, a := range c.anchors.list {
		a.session.agent.Anchors++
		if c.Scope.covers(a) {
			if c.mine(a.session.id.tenant) {
				c.inScope++
			}
		} else {
			c.outside[a.final] = a
		}
		if a.start {
			a.session.agent.Starts++
		}
		if a.missing {
			c.issue(Tampered, a.position, a.session, "the anchor before this one is missing")
		}
		last := c.events.byHash[a.final]
		switch {
		case last == nil:
			a.eventsMissing = true
		case last.session != a.session:
			c.issue(Tampered, a.position, a.session, "the anchor names an event of another session, %s", c.where(last))
		case last.anchor != nil:
			c.issue(Tampered, a.position, a.session, "the same events are already anchored by %s", c.where(last.anchor))
		default:
			last.anchor = a
			a.root.runHasEvents = true
		}
	}
	for _, a := range c.anchors.list {
		r := c.events.byHash[a.final]
		if r == nil || r.anchor != a {
			continue
		}
		n, segment, whole := 0, 0, false
		// covered stops the walk at a fork or cycle, which link reported.
		for r.covered == nil {
			r.covered = a
			n++
			if r.parent == nil {
				whole = r.start // else a missing event, reported by checkEvents
				if before := c.outside[r.prev]; r.missing && before != nil && before.session == r.session {
					// The events before it belong to an anchor outside the scope.
					whole, segment, r.missing = true, before.segment+1, false
				}
				break
			}
			if before := r.parent.anchor; before != nil {
				whole, segment = true, before.segment+1
				break
			}
			r = r.parent
		}
		if whole && n != a.count {
			c.issue(Tampered, a.position, a.session, "the anchor counts %d events, but the chain has %d", a.count, n)
		} else if whole && segment != a.segment {
			c.issue(Tampered, a.position, a.session, "the anchor is for segment %d, but the chain is at segment %d", a.segment, segment)
		}
	}
}

// checkLogs checks that the records of each log are complete from sequence
// number 1 on, and that each one names the anchor before it.
func (c *Checker) checkLogs(kind string, list []*record) []LogSummary {
	logs := map[string][]*record{}
	for _, a := range list {
		if kind == "anchor" && a.logID == "" && a.logSeq == 0 && a.logPrev == "" && !a.written {
			if c.mine(a.session.id.tenant) {
				c.unlogged++
			}
			continue
		}
		logs[a.logID] = append(logs[a.logID], a)
	}
	out := []LogSummary{}
	for _, id := range slices.Sorted(maps.Keys(logs)) {
		list := logs[id]
		slices.SortStableFunc(list, func(a, b *record) int { return cmp.Compare(a.logSeq, b.logSeq) })
		seq, head, signed, mine := uint64(0), "", false, false
		for _, a := range list {
			mine = mine || c.mine(a.session.id.tenant)
			// [SECURE]: also without a public key, so that nobody can add to a
			// signed log just by leaving the signature out. With one,
			// checkSignature reports it.
			if kind == "decision" && signed && a.signature == "" && c.Verifier == nil {
				c.issue(Tampered, a.position, a.session, "the decision is not signed, but one before it is")
			}
			signed = signed || a.signature != ""
			s := a.session
			if c.Tenant != "" {
				s = nil // a missing record can be of any tenant, not only of the next one
			}
			switch {
			case id == "" || a.logSeq == 0 || cryptosuite.IsZero(a.logPrev) != (a.logSeq == 1):
				c.issue(Tampered, a.position, s, "the place of this %s in the log is not as AILogMon writes it", kind)
			case a.logSeq == seq:
				c.issue(Tampered, a.position, s, "fork: more than one %s has sequence number %d in log %q", kind, seq, clip(id))
			case a.logSeq != seq+1:
				c.issue(Tampered, a.position, s, "%ss %d to %d of log %q are missing", kind, seq+1, a.logSeq-1, clip(id))
			case seq > 0 && a.logPrev != head:
				c.issue(Tampered, a.position, s, "the %s does not follow %s %d of log %q", kind, kind, seq, clip(id))
			}
			seq, head = a.logSeq, a.hash
		}
		if !mine {
			continue
		}
		out = append(out, LogSummary{LogID: clip(id), FirstSeq: list[0].logSeq, LastSeq: seq, Head: clip(head)})
	}
	return out
}

// checkEvents reports missing events and events that no anchor covers.
func (c *Checker) checkEvents() {
	var open []*sessionState
	for _, e := range c.events.list {
		s := e.session
		s.agent.Events++
		if e.start {
			s.agent.SessionStarts++
		}
		if e.missing {
			// The pipeline chains and writes an event in separate steps, so a
			// crash or a live file can lack an event while any number of later
			// ones are written. An anchor closes that gap: it is written only
			// after its session was idle or the server stopped.
			if e.covered != nil {
				c.issue(Tampered, e.position, s, "the event before this one is missing")
			} else {
				c.issue(Incomplete, e.position, s, "the event before this one is missing, and no anchor follows: removed, or not written yet at a crash or in a live file")
			}
		}
		if e.covered != nil {
			s.agent.AnchoredEvents++
			continue
		}
		if s.open == 0 {
			s.firstAt, s.oldest = e, e.receivedAt
			open = append(open, s)
		}
		if e.receivedAt.Before(s.oldest) {
			s.oldest = e.receivedAt
		}
		s.open++
	}
	for _, s := range open {
		c.issue(Incomplete, s.firstAt.position, s, "no anchor covers this event (%d in this session): a crash, a live file, or the anchor was removed", s.open)
	}
}

// checkMissing decides what it means that an anchor's last event is not in
// the files. An anchor of a log says if its events were written. For an older
// one, -events holds for a whole run, so a run that wrote the events of one
// session wrote them all.
func (c *Checker) checkMissing() {
	// An event that follows an anchored one is of the same run, so that run
	// wrote its events.
	followed := map[string]bool{}
	for _, e := range c.events.list {
		if e.missing {
			followed[e.prev] = true
		}
	}
	for _, a := range c.anchors.list {
		// Events of this session from before the anchor, but not covered by
		// it, are what is left of the anchored ones.
		if a.eventsMissing && (followed[a.final] || a.session.open > 0 && !a.session.oldest.After(a.closedAt)) {
			a.root.runHasEvents = true
		}
	}
	for _, a := range c.anchors.list {
		switch {
		case !a.eventsMissing:
		case !c.Scope.covers(a):
			if c.mine(a.session.id.tenant) {
				c.noEvents++
			}
		case a.written:
			c.issue(Tampered, a.position, a.session, "the last event this anchor covers is missing, but the anchor says that its events were written")
		case a.logID != "":
			c.issue(Incomplete, a.position, a.session, "the events of this anchor are not in the files: written without -events")
		case a.root.runHasEvents:
			c.issue(Tampered, a.position, a.session, "the last event this anchor covers is missing, but other events of the same run are in the files")
		default:
			c.issue(Incomplete, a.position, a.session, "the events of this anchor are not in the files: written without -events, or all removed")
		}
	}
}

// duplicateKey returns the first key that appears twice in one object, at
// any depth. b must be valid JSON; json.Valid also limits its depth.
func duplicateKey(b []byte) (string, bool) {
	type level struct {
		keys  map[string]bool // nil in an array
		value bool            // the next token is a value, not a key
	}
	var stack []level
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	for {
		t, err := d.Token()
		if err != nil {
			return "", false
		}
		if t == json.Delim('}') || t == json.Delim(']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if n := len(stack); n > 0 && stack[n-1].keys != nil {
			top := &stack[n-1]
			if !top.value {
				k, _ := t.(string)
				if top.keys[k] {
					return k, true
				}
				top.keys[k], top.value = true, true
				continue
			}
			top.value = false
		}
		switch t {
		case json.Delim('{'):
			stack = append(stack, level{keys: map[string]bool{}})
		case json.Delim('['):
			stack = append(stack, level{})
		}
	}
}
