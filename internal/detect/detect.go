// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package detect runs the observed-vs-declared rules: any action outside
// the agent version's declared profile is a hard violation. It also tracks
// first-seen in-profile tools, which seed the baseline engine later.
package detect

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/profile"
	"github.com/AILogMon/ailogmon/internal/redact"
)

type Severity string

const (
	SevInfo     Severity = "info"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// sensitive data classes raise a violation's severity to critical.
var sensitive = map[string]bool{"restricted": true, "confidential-pii": true, "pii": true, "credential": true, "secret": true}

// confidentialOrAbove adds "confidential" for sends that leave the profile.
func confidentialOrAbove(class string) bool { return class == "confidential" || sensitive[class] }

// Finding is one detection. Class is a taxonomy ID (M1 to M10) or empty
// for informational findings.
type Finding struct {
	ID              string    `json:"id"` // stable per event and rule
	Time            time.Time `json:"time"`
	Rule            string    `json:"rule"`
	Kind            string    `json:"kind"` // violation, anomaly or info
	Class           string    `json:"class,omitempty"`
	Severity        Severity  `json:"severity"`
	Summary         string    `json:"summary"`
	TenantID        string    `json:"tenant_id"`
	Platform        string    `json:"platform"`
	AgentID         string    `json:"agent_id"`
	AgentVersion    string    `json:"agent_version,omitempty"`
	ProfileID       string    `json:"profile_id,omitempty"`
	VersionResolved bool      `json:"version_resolved"`
	SessionID       string    `json:"session_id,omitempty"`
	EventID         string    `json:"event_id"`
	EventHash       string    `json:"event_hash"`
}

// UndeclaredToolMode is a tenant's choice for tools outside the profile.
type UndeclaredToolMode string

const (
	// ModeDeny treats any undeclared tool as a hard violation (default).
	ModeDeny UndeclaredToolMode = "deny"
	// ModeGrace reports an undeclared tool as a high-severity anomaly while
	// the profile is younger than the grace period, then as a violation.
	ModeGrace UndeclaredToolMode = "grace"
)

// TenantPolicy holds per-tenant detection settings.
type TenantPolicy struct {
	UndeclaredTool UndeclaredToolMode
	GracePeriod    time.Duration // used with ModeGrace
}

// Detector holds the profile store, tenant policies and first-seen state.
type Detector struct {
	Profiles *profile.Store
	// Policies maps tenant ID to its settings; missing tenants get ModeDeny.
	Policies map[string]TenantPolicy

	mu   sync.Mutex
	seen map[string]bool // tenant|agent|version|tool
}

func New(p *profile.Store) *Detector {
	return &Detector{Profiles: p, seen: map[string]bool{}}
}

// Evaluate returns the findings for one event.
func (d *Detector) Evaluate(e *event.Event) []Finding {
	var m profile.Match
	ok := false
	if e.AgentID != "" {
		m, ok = d.Profiles.Lookup(e.TenantID, e.AgentID, e.AgentVersion)
	}
	f := func(rule, class string, sev Severity, format string, args ...any) Finding {
		kind := "violation"
		switch sev {
		case SevInfo:
			kind = "info"
		case SevMedium:
			kind = "anomaly"
		}
		out := Finding{
			ID: cryptosuite.ID([]byte(e.TenantID + "|" + e.EventID + "|" + rule)), Time: e.End,
			Rule: rule, Kind: kind, Class: class, Severity: sev,
			Summary:  redact.Summary(fmt.Sprintf(format, args...)),
			TenantID: e.TenantID, Platform: string(e.Platform),
			AgentID: e.AgentID, AgentVersion: e.AgentVersion,
			SessionID: e.SessionID, EventID: e.EventID, EventHash: e.Hash,
			VersionResolved: m.VersionResolved,
		}
		if m.Profile != nil {
			out.ProfileID = m.Profile.ProfileID
		}
		return out
	}

	var out []Finding
	acts := e.Operation == event.OpExecuteTool || e.RawURI() != ""
	// Checks that need no profile come first, so they also apply to agents
	// with no profile or no identity at all.
	if e.AuthzDecision == "deny" && e.AuthzEffect == "occurred" {
		out = append(out, f("denied_but_occurred", "M4", SevCritical,
			"action %q was denied by policy %q but still happened", describe(e), e.AuthzPolicyID))
	}
	if e.PlatformAgentID != "" && e.AgentID != e.PlatformAgentID && !(ok && contains(m.Profile.Agent.PlatformIDs, e.PlatformAgentID)) {
		out = append(out, f("agent_identity_mismatch", "M4", SevHigh,
			"agent declares itself %q but the platform reports %q", e.AgentID, e.PlatformAgentID))
	}
	if e.AgentID == "" {
		// The event carries a schema issue; an action by an unknown agent
		// is still reported.
		if acts {
			out = append(out, f("unidentified_agent", "M4", SevMedium,
				"action %q by an agent with no identity", describe(e)))
		}
		return out
	}
	if !ok {
		// ADR-003: an agent with no profile is "undeclared"; every action
		// that touches a tool or resource is reported until one is approved.
		if acts {
			out = append(out, f("undeclared_agent", "M4", SevMedium,
				"agent %s has no approved profile; action %q is unreviewed", e.AgentID, describe(e)))
		}
		return out
	}
	p := m.Profile

	if e.Operation == event.OpExecuteTool && e.ToolName != "" {
		if _, declared := p.Tool(e.ToolName); !declared {
			if d.inGrace(e.TenantID, p, e.End) {
				g := f("undeclared_tool", "M4", SevHigh,
					"tool %q is not in the declared profile (tenant grace period)", e.ToolName)
				g.Kind = "anomaly"
				out = append(out, g)
			} else {
				out = append(out, f("undeclared_tool", "M4", SevHigh,
					"tool %q is not in the declared profile", e.ToolName))
			}
		} else if d.firstSeen(e) {
			out = append(out, f("first_seen_tool", "", SevInfo,
				"first use of declared tool %q by this agent version", e.ToolName))
		}
	}

	if e.DataClass != "" && !p.AllowsData(e.DataClass, e.ResourceAction) {
		act := e.ResourceAction
		if act == "" {
			act = "read"
		}
		sev := SevHigh
		if sensitive[e.DataClass] {
			sev = SevCritical
		}
		out = append(out, f("undeclared_data_class", "M5", sev,
			"%s of %s data is not allowed by the declared profile", act, e.DataClass))
	}

	if leavesNetwork(e) && !p.AllowsEgress(e.RawURI(), e.DestRelation) {
		sev := SevHigh
		if confidentialOrAbove(e.DataClass) {
			sev = SevCritical
		}
		out = append(out, f("undeclared_egress", "M5", sev,
			"%s to %q is outside the declared egress list", e.ResourceAction, e.ResourceURI))
	}
	return out
}

// networkSchemes are URI schemes that reach outside the agent's own
// systems. Outbound actions on other URIs (db://, kb://) are internal
// writes, governed by the data-class rules.
var networkSchemes = map[string]bool{
	"http": true, "https": true, "mailto": true, "ftp": true, "ftps": true, "sftp": true,
	"ws": true, "wss": true, "s3": true, "gs": true, "az": true, "smtp": true, "tel": true, "sms": true,
}

// leavesNetwork reports whether an event sends data to a network
// destination: an outbound action (send, write, share, post, upload,
// publish) on a network URI, or any action the source marked external.
func leavesNetwork(e *event.Event) bool {
	uri := e.RawURI()
	if uri == "" {
		return false
	}
	if e.DestRelation == "external" {
		return true
	}
	if !event.IsOutbound(e.ResourceAction) {
		return false
	}
	scheme, _, ok := strings.Cut(uri, ":")
	return ok && networkSchemes[strings.ToLower(scheme)]
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// inGrace reports whether the tenant uses a grace period and the profile
// was approved less than GracePeriod before the event.
func (d *Detector) inGrace(tenant string, p *profile.Profile, at time.Time) bool {
	pol, ok := d.Policies[tenant]
	if !ok || pol.UndeclaredTool != ModeGrace || pol.GracePeriod <= 0 {
		return false
	}
	return at.Before(p.ApprovedAt.Add(pol.GracePeriod))
}

func (d *Detector) firstSeen(e *event.Event) bool {
	k := strings.Join([]string{e.TenantID, e.AgentID, e.AgentVersion, e.ToolName}, "|")
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen[k] {
		return false
	}
	d.seen[k] = true
	return true
}

// describe names an action in a finding, so it uses the redacted URI.
func describe(e *event.Event) string {
	switch {
	case e.ToolName != "":
		return e.ToolName
	case e.ResourceURI != "":
		return e.ResourceAction + " " + e.ResourceURI
	}
	return e.Operation
}
