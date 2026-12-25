// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package profile holds the declared profile (Common Agent Profile, CAP):
// what an agent version is approved to do. The JSON layout follows the
// declared profile record in the draft schema spec v0.1.
package profile

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Agent struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// PlatformIDs are platform identities (such as an AgentCore runtime
	// ARN) that may run under ID. A platform identity outside this list
	// that differs from ID is flagged.
	PlatformIDs []string `json:"platform_ids,omitempty"`
}

type Tool struct {
	Name     string   `json:"name"`
	Type     string   `json:"type,omitempty"` // function, mcp, api, builtin
	Server   string   `json:"server,omitempty"`
	DescHash string   `json:"desc_hash,omitempty"`
	Actions  []string `json:"actions,omitempty"`
	Risk     string   `json:"risk,omitempty"`
}

type DataClasses struct {
	Read  []string `json:"read"`
	Write []string `json:"write"`
}

type Profile struct {
	ProfileID     string      `json:"profile_id"`
	Agent         Agent       `json:"agent"`
	Platform      string      `json:"platform"`
	Owner         string      `json:"owner"`
	Sponsor       string      `json:"sponsor"`
	Objective     string      `json:"objective"`
	PrincipalMode string      `json:"principal_mode"`
	Tools         []Tool      `json:"tools"`
	Scopes        []string    `json:"scopes,omitempty"`
	DataClasses   DataClasses `json:"data_classes"`
	Egress        []string    `json:"egress,omitempty"`
	SubAgents     []string    `json:"sub_agents,omitempty"`
	Sources       []string    `json:"sources"`
	ProposedBy    string      `json:"proposed_by"`
	ApprovedBy    string      `json:"approved_by"`
	ApprovedAt    time.Time   `json:"approved_at"`
	Signature     string      `json:"signature,omitempty"`
	// Content is the file as LoadDir read it.
	Content []byte `json:"-"`
}

// Tool returns the declared tool with that name.
func (p *Profile) Tool(name string) (Tool, bool) {
	for _, t := range p.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// AllowsData reports whether the profile allows the data class for the
// action. Reads use the read list; write, delete and send use the write list.
func (p *Profile) AllowsData(class, action string) bool {
	list := p.DataClasses.Read
	if action != "" && action != "read" {
		list = p.DataClasses.Write
	}
	for _, c := range list {
		if c == class {
			return true
		}
	}
	return false
}

// EgressRequester is a special egress entry: sending to the requesting
// principal's own address on record is allowed, whatever its domain. It
// covers agents such as support bots that reply to whoever wrote in.
const EgressRequester = "requester"

// AllowsEgress reports whether a destination is allowed. A domain entry
// matches when the destination's host (or mail domain) equals it or is a
// subdomain of it. For mailto URIs every recipient (path, to, cc and bcc)
// must match. A URI that does not parse, or has no host, is not allowed.
// The "requester" entry matches when the event says the destination is the
// requesting principal's own address and there is only one recipient.
func (p *Profile) AllowsEgress(uri, relation string) bool {
	hosts, ok := destHosts(uri)
	if !ok {
		return false
	}
	// The requester's own address: only a single recipient, so a copy to
	// anyone else still has to pass the domain list.
	if relation == "principal" && len(hosts) == 1 {
		for _, e := range p.Egress {
			if strings.EqualFold(e, EgressRequester) {
				return true
			}
		}
	}
	for _, h := range hosts {
		if !p.allowsHost(h) {
			return false
		}
	}
	return true
}

func (p *Profile) allowsHost(host string) bool {
	for _, e := range p.Egress {
		e = strings.ToLower(strings.TrimSuffix(e, "."))
		if e == EgressRequester || e == "" {
			continue
		}
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
	return false
}

// destHosts returns the lower-case hosts a URI sends to: the URL host, or
// the domain of every mailto recipient. ok is false when the URI cannot be
// parsed or names no host.
func destHosts(uri string) (hosts []string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(uri))
	if err != nil || u.Scheme == "" {
		return nil, false
	}
	if !strings.EqualFold(u.Scheme, "mailto") {
		h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if h == "" {
			return nil, false
		}
		return []string{h}, true
	}
	var lists []string
	if u.Opaque != "" {
		lists = append(lists, u.Opaque)
	} else if u.Path != "" {
		lists = append(lists, u.Path)
	}
	q := u.Query()
	for _, k := range []string{"to", "cc", "bcc"} {
		lists = append(lists, q[k]...)
	}
	for _, l := range lists {
		l, err := url.PathUnescape(l)
		if err != nil {
			return nil, false
		}
		addrs, err := mail.ParseAddressList(l)
		if err != nil {
			return nil, false
		}
		for _, a := range addrs {
			at := strings.LastIndex(a.Address, "@")
			if at < 0 || at == len(a.Address)-1 {
				return nil, false
			}
			hosts = append(hosts, strings.ToLower(strings.TrimSuffix(a.Address[at+1:], ".")))
		}
	}
	return hosts, len(hosts) > 0
}

// Validate checks the fields the schema spec marks as required and the
// maker-checker rule.
// Signature verification is not implemented yet.
func (p *Profile) Validate() error {
	var missing []string
	if p.Agent.ID == "" {
		missing = append(missing, "agent.id")
	}
	if p.Agent.Version == "" {
		missing = append(missing, "agent.version")
	}
	if p.Platform == "" {
		missing = append(missing, "platform")
	}
	if p.ProposedBy == "" {
		missing = append(missing, "proposed_by")
	}
	if p.ApprovedBy == "" {
		missing = append(missing, "approved_by")
	}
	if len(missing) > 0 {
		return fmt.Errorf("profile %q: missing %s", p.ProfileID, strings.Join(missing, ", "))
	}
	// Maker-checker: the agent owner proposes, security approves, and the
	// two must be different people.
	if strings.EqualFold(p.ProposedBy, p.ApprovedBy) {
		return fmt.Errorf("profile %q: proposed_by and approved_by must differ (maker-checker)", p.ProfileID)
	}
	return nil
}

// Store keeps profiles per tenant, agent ID and version. Profiles are
// immutable once added: adding the same version twice is an error.
type Store struct {
	mu sync.RWMutex
	m  map[string]map[string]*Profile // tenant|agentID -> version -> profile
}

func NewStore() *Store { return &Store{m: map[string]map[string]*Profile{}} }

func key(tenant, agentID string) string { return tenant + "|" + agentID }

func (s *Store) Add(tenant string, p *Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(tenant, p.Agent.ID)
	if s.m[k] == nil {
		s.m[k] = map[string]*Profile{}
	}
	if _, dup := s.m[k][p.Agent.Version]; dup {
		return fmt.Errorf("profile for %s version %s already exists; profiles are immutable", p.Agent.ID, p.Agent.Version)
	}
	s.m[k][p.Agent.Version] = p
	return nil
}

// Match is the result of a profile lookup.
type Match struct {
	Profile *Profile
	// VersionResolved is false when the event had no matching version and
	// the most recently approved profile for the agent was used instead.
	VersionResolved bool
}

// Lookup finds the profile for an agent version. If that version has no
// profile, it falls back to the agent's most recently approved one.
func (s *Store) Lookup(tenant, agentID, version string) (Match, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	versions := s.m[key(tenant, agentID)]
	if len(versions) == 0 {
		return Match{}, false
	}
	if p, ok := versions[version]; ok {
		return Match{Profile: p, VersionResolved: true}, true
	}
	all := make([]*Profile, 0, len(versions))
	for _, p := range versions {
		all = append(all, p)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ApprovedAt.After(all[j].ApprovedAt) })
	return Match{Profile: all[0]}, true
}

// LoadDir reads every *.json file in dir into the store for one tenant, and
// returns the profiles.
func (s *Store) LoadDir(tenant, dir string) ([]*Profile, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	out := make([]*Profile, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var p Profile
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		p.Content = b
		if err := s.Add(tenant, &p); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, &p)
	}
	return out, nil
}
