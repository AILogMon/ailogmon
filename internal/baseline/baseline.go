// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package baseline learns how each agent normally behaves and reports
// departures from it (detector D2 in the evaluation plan).
//
// For every agent it records, per tenant:
//
//   - tools used, tool + action, and tool + action + data class;
//   - argument facts (ailogmon.args.*) per tool, redacted (see args.go);
//   - outbound destinations of send, write, share and post actions, redacted
//     in the same way;
//   - tool-to-tool transitions within a session;
//   - tool calls per session.
//
// Cold start: an agent is learning until it has been observed for at least
// MinLearn (7 days) and for at least MinSessions sessions, so a busy agent
// leaves learning after a week and a quiet one learns longer; MaxLearn caps
// the wait. While learning it reports nothing.
//
// Protected growth: an event that broke the declared profile (any violation
// finding for it) is never learned, so the baseline can never grow past the
// approved profile. Once active, a new behaviour inside the profile raises
// one anomaly and is kept as pending; it joins the baseline only when
// approved (Approve), or straight away if AutoAbsorb is set.
//
// When an agent leaves learning, declared tools it never used are reported
// once as least-privilege recommendations.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/profile"
	"github.com/AILogMon/ailogmon/internal/redact"
)

// Defaults for the cold start.
const (
	DefaultMinLearn    = 7 * 24 * time.Hour
	DefaultMinSessions = 50
	DefaultMaxLearn    = 30 * 24 * time.Hour
)

// Feature kinds, also used in rule names (baseline_new_<kind>).
const (
	KindTool       = "tool"
	KindAction     = "action"
	KindDataClass  = "data_class"
	KindArg        = "argument"
	KindEgress     = "destination"
	KindTransition = "transition"
)

// Rule names for findings that are not about a single new feature.
const (
	RuleRate          = "baseline_rate_spike"
	RuleUnusedTool    = "baseline_unused_declared_tool"
	RuleLearned       = "baseline_active"
	rulePrefixFeature = "baseline_new_"
)

// Learner holds every agent's baseline.
type Learner struct {
	MinLearn    time.Duration
	MinSessions int
	MaxLearn    time.Duration
	// AutoAbsorb adds a new in-profile behaviour to the baseline after its
	// first anomaly. The default keeps it pending until approved.
	AutoAbsorb bool
	// Profiles, if set, is used for least-privilege recommendations.
	Profiles *profile.Store

	mu     sync.Mutex
	agents map[string]*Agent
	key    *cryptosuite.FingerprintKey // for redacted values; set by Load
}

// Agent is one agent's learned behaviour. Exported for persistence.
type Agent struct {
	TenantID   string    `json:"tenant_id"`
	AgentID    string    `json:"agent_id"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	ActiveFrom time.Time `json:"active_from,omitempty"`
	// Features maps "<kind>\x1f<key>" to the number of times seen.
	Features map[string]int `json:"features"`
	// Pending holds new behaviours seen after activation, awaiting approval.
	Pending map[string]time.Time `json:"pending,omitempty"`
	// Sessions is the number of distinct sessions learned.
	Sessions int `json:"sessions"`
	// Per-session tool call counts of closed sessions: running stats.
	CallsN    int     `json:"calls_n"`
	CallsMean float64 `json:"calls_mean"`
	CallsM2   float64 `json:"calls_m2"`
	CallsMax  int     `json:"calls_max"`

	open   map[string]*session
	prints map[string]string // fingerprint -> stored key
}

type session struct {
	lastTool string
	calls    int
	clean    bool // no violations; counts toward the baseline
	spiked   bool
	last     time.Time
}

// New returns a Learner with the default cold start.
func New(p *profile.Store) *Learner {
	return &Learner{MinLearn: DefaultMinLearn, MinSessions: DefaultMinSessions, MaxLearn: DefaultMaxLearn, Profiles: p, agents: map[string]*Agent{}, key: cryptosuite.NewFingerprintKey()}
}

// Active reports whether the agent has left learning.
func (a *Agent) Active() bool { return !a.ActiveFrom.IsZero() }

func fkey(kind, key string) string { return kind + "\x1f" + key }

// Key builds a stored feature key, as Approve takes it.
func Key(kind, key string) string { return fkey(kind, key) }

// SplitKey splits a stored feature key into kind and key.
func SplitKey(k string) (kind, key string) {
	kind, key, _ = strings.Cut(k, "\x1f")
	return
}

// feature is one behaviour an event shows. print and plain are set for
// arguments and destinations only. plain is the raw key, or empty if that is
// never stored as it is; it must not reach a finding, because it may hold what key redacts.
type feature struct{ kind, key, print, plain string }

// features lists what an event shows about the agent's behaviour, except the
// transition. It needs no lock, because the work depends on the event's size.
func features(key *cryptosuite.FingerprintKey, e *event.Event) []feature {
	if e.ToolName == "" {
		return nil
	}
	t := e.ToolName
	out := []feature{{kind: KindTool, key: t}}
	if e.ResourceAction != "" {
		out = append(out, feature{kind: KindAction, key: t + " " + e.ResourceAction})
		if e.DataClass != "" {
			out = append(out, feature{kind: KindDataClass, key: t + " " + e.ResourceAction + " " + e.DataClass})
		}
	}
	names := make([]string, 0, len(e.Args))
	for k := range e.Args {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out = append(out, argFeature(key, e, k))
	}
	if raw, shown := destination(e); raw != "" {
		out = append(out, redactedFeature(key, e, KindEgress, shown, raw, shown != raw))
	}
	return out
}

// destination normalizes the target of an outbound action: scheme, host
// and up to two path segments for URLs (so a new channel or bucket counts,
// a new message ID does not), or the address domain for mailto. raw is what
// destinations are compared by; only shown, the redacted form, may be stored.
func destination(e *event.Event) (raw, shown string) {
	uri := e.RawURI()
	if !event.IsOutbound(e.ResourceAction) || uri == "" {
		return "", ""
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme == "" {
		return uri, redact.URI(uri)
	}
	if u.Scheme == "mailto" {
		at := strings.LastIndex(u.Opaque, "@")
		if at < 0 {
			raw = "mailto:" + u.Opaque
			return raw, redact.URI(raw)
		}
		host := "mailto:" + u.Opaque[at+1:]
		return strings.ToLower(host), redact.URI(shownHost(host))
	}
	path := strings.Trim(u.Path, "/")
	segs := strings.SplitN(path, "/", 3)
	segs = segs[:min(len(segs), 2)]
	host := u.Scheme + "://" + u.Host
	raw = strings.ToLower(host) + "/" + strings.Join(segs, "/")
	// [SECURE]: redact before cutting, because what follows can show that a
	// segment holds a password. After the cut, "https:", "" and the host come
	// before the segments.
	all := strings.Split(redact.URI(shownHost(host)+"/"+path+"/?"+u.RawQuery+"#"+u.Fragment), "/")
	return raw, redact.URI(strings.Join(all[:min(len(all), 3+len(segs))], "/"))
}

// shownHost returns host in lower case, unless it holds something to redact.
// [SECURE]: a key or token is not recognised in lower case. The text can then
// differ for equal destinations; see storedKey.
func shownHost(host string) string {
	if redact.URI(host) != host {
		return host
	}
	return strings.ToLower(host)
}

// fingerprintKey returns the key, and creates it on first use.
func (l *Learner) fingerprintKey() *cryptosuite.FingerprintKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.key == nil {
		l.key = cryptosuite.NewFingerprintKey()
	}
	return l.key
}

// Observe learns from one event and returns its baseline findings. prior
// are the profile findings already raised for the event: any violation
// keeps the event out of the baseline.
func (l *Learner) Observe(e *event.Event, prior []detect.Finding) []detect.Finding {
	if e.AgentID == "" {
		return nil
	}
	clean := true
	for _, f := range prior {
		if f.Kind == "violation" {
			clean = false
		}
	}
	at := e.End
	if at.IsZero() {
		at = e.ReceivedAt
	}

	var feats []feature
	if clean {
		// All tenants share the lock, so it is not held for this.
		feats = features(l.fingerprintKey(), e)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.agents == nil {
		l.agents = map[string]*Agent{}
	}
	ak := e.TenantID + "|" + e.AgentID
	a := l.agents[ak]
	if a == nil {
		a = &Agent{TenantID: e.TenantID, AgentID: e.AgentID, FirstSeen: at, Features: map[string]int{}}
		l.agents[ak] = a
	}
	if a.open == nil {
		a.open = map[string]*session{}
	}
	if at.After(a.LastSeen) {
		a.LastSeen = at
	}
	sid := e.SessionID
	if sid == "" {
		sid = e.TraceID
	}
	s := a.open[sid]
	if s == nil {
		s = &session{clean: true}
		a.open[sid] = s
		if clean {
			a.Sessions++
		}
	}
	s.last = at
	if !clean {
		s.clean = false
	}

	var out []detect.Finding
	if !a.Active() && l.ready(a, at) {
		a.ActiveFrom = at
		out = append(out, l.activated(e, a)...)
	}

	if e.ToolName != "" {
		if s.lastTool != "" {
			feats = append(feats, feature{kind: KindTransition, key: s.lastTool + " -> " + e.ToolName})
		}
		s.lastTool = e.ToolName
		s.calls++
	}
	if !clean {
		return out
	}
	if !a.Active() {
		for _, f := range feats {
			a.Features[a.storedKey(f)]++
		}
		return out
	}
	for _, f := range feats {
		k := a.storedKey(f)
		if a.Features[k] > 0 {
			a.Features[k]++
			continue
		}
		if f.kind == KindTransition && !l.knownTools(a, f.key) {
			continue // a new tool already says it
		}
		if _, pending := a.Pending[k]; pending {
			continue // reported once already
		}
		out = append(out, finding(e, rulePrefixFeature+f.kind, severity(e, f.kind), class(f.kind),
			"%s: %s not seen in this agent's baseline (learned since %s)", label(f.kind), f.key, a.FirstSeen.Format("2006-01-02")))
		if l.AutoAbsorb {
			a.Features[k] = 1
		} else {
			if a.Pending == nil {
				a.Pending = map[string]time.Time{}
			}
			a.Pending[k] = at
		}
	}
	// Rate: tool calls in this session against learned sessions.
	if lim := a.callLimit(); e.ToolName != "" && lim > 0 && !s.spiked && float64(s.calls) > lim {
		s.spiked = true
		out = append(out, finding(e, RuleRate, detect.SevMedium, "",
			"%d tool calls in this session, above the learned limit of %.0f (max %d over %d sessions)", s.calls, lim, a.CallsMax, a.CallsN))
	}
	return out
}

// knownTools reports whether both tools of a transition are in the baseline.
func (l *Learner) knownTools(a *Agent, transition string) bool {
	from, to, _ := strings.Cut(transition, " -> ")
	return a.Features[fkey(KindTool, from)] > 0 && a.Features[fkey(KindTool, to)] > 0
}

func (l *Learner) ready(a *Agent, now time.Time) bool {
	age := now.Sub(a.FirstSeen)
	if l.MaxLearn > 0 && age >= l.MaxLearn {
		return true
	}
	return age >= l.MinLearn && a.Sessions >= l.MinSessions
}

// callLimit is the per-session call count above which a session is a spike:
// the larger of twice the learned maximum and mean + 4 standard deviations,
// once at least 10 sessions are closed.
func (a *Agent) callLimit() float64 {
	if a.CallsN < 10 {
		return 0
	}
	sd := math.Sqrt(a.CallsM2 / float64(a.CallsN))
	return math.Max(2*float64(a.CallsMax), a.CallsMean+4*sd)
}

func (a *Agent) addSessionCalls(n int) {
	a.CallsN++
	d := float64(n) - a.CallsMean
	a.CallsMean += d / float64(a.CallsN)
	a.CallsM2 += d * (float64(n) - a.CallsMean)
	if n > a.CallsMax {
		a.CallsMax = n
	}
}

// CloseIdle folds sessions with no event for idle into the rate statistics.
// Only clean sessions under the current limit are learned.
func (l *Learner) CloseIdle(idle time.Duration, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range l.agents {
		for id, s := range a.open {
			if now.Sub(s.last) < idle {
				continue
			}
			if s.clean && s.calls > 0 && !s.spiked {
				a.addSessionCalls(s.calls)
			}
			delete(a.open, id)
		}
	}
}

func (l *Learner) activated(e *event.Event, a *Agent) []detect.Finding {
	out := []detect.Finding{finding(e, RuleLearned, detect.SevInfo, "",
		"baseline active: learned %d behaviours from %d sessions between %s and %s",
		len(a.Features), a.Sessions, a.FirstSeen.Format("2006-01-02"), a.ActiveFrom.Format("2006-01-02"))}
	if l.Profiles == nil {
		return out
	}
	m, ok := l.Profiles.Lookup(e.TenantID, e.AgentID, e.AgentVersion)
	if !ok || m.Profile == nil {
		return out
	}
	for _, t := range m.Profile.Tools {
		if a.Features[fkey(KindTool, t.Name)] == 0 {
			f := finding(e, RuleUnusedTool+":"+t.Name, detect.SevInfo, "",
				"declared tool %q was never used while learning (%s to %s); consider removing it from profile %s",
				t.Name, a.FirstSeen.Format("2006-01-02"), a.ActiveFrom.Format("2006-01-02"), m.Profile.ProfileID)
			f.Rule = RuleUnusedTool
			out = append(out, f)
		}
	}
	return out
}

func label(kind string) string {
	switch kind {
	case KindTool:
		return "new tool"
	case KindAction:
		return "new action"
	case KindDataClass:
		return "new data class"
	case KindArg:
		return "new argument"
	case KindEgress:
		return "new destination"
	case KindTransition:
		return "new tool sequence"
	}
	return "new " + kind
}

func class(kind string) string {
	switch kind {
	case KindEgress:
		return "M5"
	case KindAction, KindArg:
		return "M3"
	}
	return ""
}

var sensitive = map[string]bool{"restricted": true, "confidential-pii": true, "pii": true, "credential": true, "secret": true}

var destructive = map[string]bool{"delete": true, "drop": true, "truncate": true, "share": true}

// severity: medium by default; high for sensitive data, destructive or
// sharing actions, and new outbound behaviour with confidential data.
func severity(e *event.Event, kind string) detect.Severity {
	switch {
	case sensitive[e.DataClass]:
		return detect.SevHigh
	case destructive[e.ResourceAction] && kind != KindTransition:
		return detect.SevHigh
	case kind != KindTransition && e.DataClass == "confidential" && event.IsOutbound(e.ResourceAction):
		// confidential data going somewhere, or going there in a new way
		return detect.SevHigh
	}
	return detect.SevMedium
}

func finding(e *event.Event, rule string, sev detect.Severity, cls, format string, args ...any) detect.Finding {
	kind := "anomaly"
	if sev == detect.SevInfo {
		kind = "info"
	}
	return detect.Finding{
		ID: cryptosuite.ID([]byte(e.TenantID + "|" + e.EventID + "|" + rule)), Time: e.End, Rule: rule, Kind: kind, Class: cls, Severity: sev,
		Summary:  redact.Summary(fmt.Sprintf(format, args...)),
		TenantID: e.TenantID, Platform: string(e.Platform), AgentID: e.AgentID, AgentVersion: e.AgentVersion,
		SessionID: e.SessionID, EventID: e.EventID, EventHash: e.Hash,
	}
}

// Approve moves pending behaviours of an agent into its baseline. With no
// keys it approves all of them. It returns the keys it approved, sorted.
func (l *Learner) Approve(tenant, agent string, keys ...string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.agents[tenant+"|"+agent]
	if a == nil {
		return nil
	}
	var approved []string
	for k := range a.Pending {
		if len(keys) > 0 && !contains(keys, k) {
			continue
		}
		a.Features[k]++
		delete(a.Pending, k)
		approved = append(approved, k)
	}
	sort.Strings(approved)
	return approved
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// Agents returns copies of every agent's baseline, sorted. They share no maps
// with the learner, so they can be read while it keeps learning.
func (l *Learner) Agents() []Agent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Agent, 0, len(l.agents))
	for _, a := range l.agents {
		c := *a
		c.open, c.prints = nil, nil
		c.Features, c.Pending = maps.Clone(a.Features), maps.Clone(a.Pending)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].AgentID < out[j].AgentID
	})
	return out
}

// fileVersion 3 holds redacted keys. Version 2 held raw destinations, and
// version 1 also held raw argument values.
const fileVersion = 3

type file struct {
	Version int     `json:"version"`
	Agents  []Agent `json:"agents"`
}

// makeStateDir creates the folder that holds a state file. Other users have
// no access to it.
func makeStateDir(file string) error { return os.MkdirAll(filepath.Dir(file), 0o750) }

// Save writes every baseline to path atomically. The key that its
// fingerprints need is kept in the key file next to it.
func (l *Learner) Save(path string) error {
	key := l.fingerprintKey()
	if k, err := ensureKey(keyPath(path), key); err != nil {
		return err
	} else if !k.Equal(key) {
		return fmt.Errorf("%s: holds a different key than this baseline was learned with", keyPath(path))
	}
	b, err := json.MarshalIndent(file{Version: fileVersion, Agents: l.Agents()}, "", " ")
	if err != nil {
		return err
	}
	if err := makeStateDir(path); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads baselines saved by Save, and the key file next to them, which
// it creates if missing. A missing baseline file is not an error. Call Load
// before Observe: it replaces the learner's key. The keys of an older file
// are converted, so the next Save writes no raw values.
func (l *Learner) Load(path string) error {
	var f file
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal(b, &f); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	} else {
		f.Version = fileVersion // no file yet
	}
	if f.Version < 1 || f.Version > fileVersion {
		return fmt.Errorf("%s: unsupported baseline file version %d", path, f.Version)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.key == nil {
		l.key = cryptosuite.NewFingerprintKey()
	}
	key, err := ensureKey(keyPath(path), l.key)
	if err != nil {
		return err
	}
	l.key = key
	if l.agents == nil {
		l.agents = map[string]*Agent{}
	}
	for i := range f.Agents {
		a := f.Agents[i]
		if a.Features == nil {
			a.Features = map[string]int{}
		}
		if f.Version < fileVersion {
			l.convertKeys(&a, f.Version)
		}
		a.indexPrints()
		l.agents[a.TenantID+"|"+a.AgentID] = &a
	}
	return nil
}
