// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package readapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/ocsf"
)

const (
	// recordOverhead is what a record costs in memory beside its texts.
	recordOverhead = 256
	// maxPageBytes ends a page early. One record can still be larger.
	maxPageBytes = 8 << 20
	// maxVersions bounds the versions listed for one agent.
	maxVersions = 100
)

// severities, lowest first. The index is the rank.
var severities = []detect.Severity{detect.SevInfo, detect.SevMedium, detect.SevHigh, detect.SevCritical}

var errCursor = errors.New("the cursor is not valid any more: start again without one")

// record is one event, finding or decision of the tenant.
type record struct {
	seq      uint64 // order of reading, from 1
	file     int
	agent    string
	session  string
	version  string
	platform string
	rule     string
	severity int
	time     time.Time
	body     json.RawMessage // as it is returned
}

func (r *record) size() int {
	return recordOverhead + len(r.body) + len(r.agent) + len(r.session) + len(r.version) + len(r.platform) + len(r.rule)
}

// list holds records by rising seq.
type list struct {
	recs    []record
	bytes   int
	dropped bool // older records did not fit
}

// add appends r and drops the oldest records beyond limit bytes.
func (l *list) add(r record, limit int) {
	l.recs = append(l.recs, r)
	l.bytes += r.size()
	for l.bytes > limit && len(l.recs) > 1 {
		l.bytes -= l.recs[0].size()
		l.recs[0] = record{} // free it before the array is
		l.recs, l.dropped = l.recs[1:], true
	}
}

func (l *list) removeFile(file int) {
	l.recs = slices.DeleteFunc(l.recs, func(r record) bool { return r.file == file })
	l.bytes = 0
	for i := range l.recs {
		l.bytes += l.recs[i].size()
	}
}

// query is a checked request. A nil filter was not given.
type query struct {
	agent, session, rule *string
	severity             int
	since, until         time.Time
	limit                int
	cursor               string
}

func (q *query) match(r *record) bool {
	return (q.agent == nil || *q.agent == r.agent) &&
		(q.session == nil || *q.session == r.session) &&
		(q.rule == nil || *q.rule == r.rule) &&
		r.severity >= q.severity &&
		(q.since.IsZero() || !r.time.Before(q.since)) &&
		(q.until.IsZero() || r.time.Before(q.until))
}

// page returns the newest matching records before the cursor. A cursor is
// valid only within one epoch, because seq has no meaning outside it.
func (l *list) page(epoch string, q *query) (items []json.RawMessage, next string, err error) {
	items = []json.RawMessage{}
	i := len(l.recs)
	if q.cursor != "" {
		text, ok := strings.CutPrefix(q.cursor, epoch+".")
		seq, perr := strconv.ParseUint(text, 10, 64)
		if !ok || perr != nil {
			return nil, "", errCursor
		}
		i = sort.Search(len(l.recs), func(i int) bool { return l.recs[i].seq >= seq })
	}
	size, last := 0, uint64(0)
	for i--; i >= 0; i-- {
		r := &l.recs[i]
		if !q.match(r) {
			continue
		}
		if len(items) == q.limit || len(items) > 0 && size+len(r.body) > maxPageBytes {
			return items, fmt.Sprintf("%s.%d", epoch, last), nil
		}
		items, size, last = append(items, r.body), size+len(r.body), r.seq
	}
	return items, "", nil
}

// fileState says how reading one evidence file goes.
type fileState struct{ loaded, unavailable, unfinished bool }

// store holds what was read, for one tenant.
type store struct {
	tenant string
	limit  int // bytes of events, and of findings

	mu       sync.RWMutex
	epoch    string // changes when records are read again
	seq      uint64
	events   list
	findings list
	skipped  int
	resets   int
	files    []fileState

	report       *Evidence // nil before the first check
	decisions    *list     // nil if the log cannot be used
	decisionsLog string
	decisionsAt  time.Time
}

func newStore(tenant string, limit, files int) *store {
	return &store{tenant: tenant, limit: limit, epoch: cryptosuite.RandomID(), files: make([]fileState, files)}
}

// Source says how complete the records behind an answer are.
type Source struct {
	Loading          bool `json:"loading"`
	OlderNotLoaded   bool `json:"older_records_not_loaded"`
	SkippedLines     int  `json:"skipped_lines"`
	UnfinishedLines  int  `json:"unfinished_lines"`
	FileResets       int  `json:"file_resets"`
	FilesUnavailable int  `json:"files_unavailable"`
}

func (s *store) source(older bool) *Source {
	src := &Source{OlderNotLoaded: older, SkippedLines: s.skipped, FileResets: s.resets}
	for _, f := range s.files {
		src.Loading = src.Loading || !f.loaded
		if f.unfinished {
			src.UnfinishedLines++
		}
		if f.unavailable {
			src.FilesUnavailable++
		}
	}
	return src
}

func (s *store) skip() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.skipped++
}

func (s *store) setFile(file int, st fileState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[file] = st
}

// forget drops the records of a file that is read again. changed is true if
// the file was truncated or replaced.
func (s *store) forget(file int, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events.removeFile(file)
	s.findings.removeFile(file)
	s.epoch = cryptosuite.RandomID()
	if changed {
		s.resets++
	}
	s.files[file] = fileState{}
}

// plainFFFD returns b with one form of the replacement character. In place of
// a byte that is not valid UTF-8, encoding/json writes it as an escape or as
// itself, depending on the Go version. So encoding an event again can give
// other bytes.
func plainFFFD(b []byte) []byte { return bytes.ReplaceAll(b, []byte(`\ufffd`), []byte("\uFFFD")) }

// addLine reads one line of an evidence file. Lines that hold no event or
// finding are counted, unless they are known to be something else.
func (s *store) addLine(file int, line []byte) {
	if len(line) == 0 {
		return
	}
	var env struct {
		Type    string          `json:"type"`
		Class   int             `json:"class_uid"`
		Event   json.RawMessage `json:"event"`
		Finding json.RawMessage `json:"finding"`
	}
	if json.Unmarshal(line, &env) != nil {
		s.skip()
		return
	}
	var r record
	var f detect.Finding
	var err error
	switch {
	case env.Type == "session_anchor" || env.Type == "decision":
		return
	case env.Type == "event":
		var e event.Event
		if err = json.Unmarshal(env.Event, &e); err == nil {
			// [SECURE]: other tenants' records are dropped here, before anything counts them.
			if e.TenantID != s.tenant {
				return
			}
			r = record{agent: e.AgentID, session: evidence.SessionOf(&e), version: e.AgentVersion, platform: string(e.Platform), time: e.End}
			// Encoded again, so that only known fields get out.
			if r.body, err = json.Marshal(e); err == nil && bytes.Equal(plainFFFD(r.body), plainFFFD(env.Event)) {
				r.body = env.Event // the bytes that its hash covers
			}
		}
		s.add(&s.events, file, r, err)
		return
	case env.Type == "finding":
		err = json.Unmarshal(env.Finding, &f)
	case env.Type == "" && env.Class == 2004:
		var d ocsf.DetectionFinding
		err = json.Unmarshal(line, &d)
		f = ocsf.ToFinding(d)
	default:
		s.skip()
		return
	}
	if err == nil {
		if f.TenantID != s.tenant {
			return
		}
		r = record{agent: f.AgentID, session: f.SessionID, version: f.AgentVersion, platform: f.Platform, time: f.Time,
			rule: f.Rule, severity: slices.Index(severities, f.Severity)}
		if r.body, err = json.Marshal(f); r.severity < 0 {
			err = errors.New("unknown severity")
		}
	}
	s.add(&s.findings, file, r, err)
}

func (s *store) add(l *list, file int, r record, err error) {
	if err != nil {
		s.skip()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	r.seq, r.file = s.seq, file
	l.add(r, s.limit)
}

// Agent sums up the loaded records of one agent.
type Agent struct {
	AgentID   string                  `json:"agent_id"`
	FirstSeen time.Time               `json:"first_seen"`
	LastSeen  time.Time               `json:"last_seen"`
	Versions  []string                `json:"versions"`
	Platforms []string                `json:"platforms"`
	Sessions  int                     `json:"sessions"`
	Events    int                     `json:"events"`
	Findings  map[detect.Severity]int `json:"findings"`

	firstSeq uint64
}

// agents sums up all agents, in an order for list.page.
func (s *store) agents() (*list, error) {
	type session struct{ agent, session string }
	byID, sessions := map[string]*Agent{}, map[session]bool{}
	add := func(r *record) *Agent {
		a := byID[r.agent]
		if a == nil {
			a = &Agent{AgentID: r.agent, FirstSeen: r.time, LastSeen: r.time, Versions: []string{}, Platforms: []string{},
				Findings: map[detect.Severity]int{}, firstSeq: r.seq}
			for _, sev := range severities {
				a.Findings[sev] = 0
			}
			byID[r.agent] = a
		}
		a.firstSeq = min(a.firstSeq, r.seq)
		if r.time.Before(a.FirstSeen) {
			a.FirstSeen = r.time
		}
		if r.time.After(a.LastSeen) {
			a.LastSeen = r.time
		}
		if r.version != "" && len(a.Versions) < maxVersions && !slices.Contains(a.Versions, r.version) {
			a.Versions = append(a.Versions, r.version)
		}
		if r.platform != "" && len(a.Platforms) < maxVersions && !slices.Contains(a.Platforms, r.platform) {
			a.Platforms = append(a.Platforms, r.platform)
		}
		if k := (session{r.agent, r.session}); r.session != "" && !sessions[k] {
			sessions[k] = true
			a.Sessions++
		}
		return a
	}
	for i := range s.events.recs {
		add(&s.events.recs[i]).Events++
	}
	for i := range s.findings.recs {
		r := &s.findings.recs[i]
		add(r).Findings[severities[r.severity]]++
	}
	out := &list{}
	for _, a := range byID {
		b, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		// Counted down, so the agent with the oldest record comes first. When old
		// records are dropped an agent moves back in this order: a reader who
		// follows the cursor can then see it twice, but never misses it.
		out.recs = append(out.recs, record{seq: ^a.firstSeq, body: b})
	}
	slices.SortFunc(out.recs, func(a, b record) int {
		if a.seq < b.seq {
			return -1
		}
		return 1
	})
	return out, nil
}
