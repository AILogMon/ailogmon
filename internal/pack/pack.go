// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package pack makes and checks evidence packs: one zip file with the
// evidence of one agent and one period, and a report for people.
package pack

// SECURITY CONTEXT
// Entry Points  : New (evidence files, decision log, profiles, possibly altered)
// Trust Boundary: all file content is untrusted, also names of tools and people
// Data Sinks    : the zip file; report.html, through html/template
// Auth Required : No - file permissions of the caller
// Sensitive Data: Yes - events of one agent; IDs of other agents in anchors and decisions
// Known Risks   : without a signature, whoever can write the pack can replace all of it
// Created       : 2026-12-25

import (
	"archive/zip"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/profile"
)

// Names in the pack. Profiles are profiles/1.json and so on, so that no name
// from outside gets into the zip file.
const (
	reportName    = "report.html"
	evidenceName  = "evidence.jsonl"
	decisionsName = "decisions.jsonl"
	manifestName  = "manifest.json"
	signatureName = "manifest.sig"
)

const maxProfiles = 1000

// File names a file and its content.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"` // with its label
}

// Manifest describes a pack.
type Manifest struct {
	Format  int            `json:"format"`
	Tool    string         `json:"tool"`
	Created time.Time      `json:"created"`
	Scope   evidence.Scope `json:"scope"`
	Inputs  []File         `json:"inputs"` // the evidence files, then the decision log
	Files   []File         `json:"files"`
	// Result is that of the check of the whole inputs, not only of the scope.
	Result      evidence.Status         `json:"result"`
	IssueCounts map[evidence.Status]int `json:"issue_counts"`
	// SignedRecords is how many anchors and decisions in the inputs have a
	// signature. PublicKeyIDs are the keys that they were checked with.
	SignedRecords int      `json:"signed_records"`
	PublicKeyIDs  []string `json:"public_key_ids"`
	SignedBy      string   `json:"signed_by,omitempty"` // key ID of manifest.sig
	// Digest is over the manifest with this field empty. The signature is
	// over Digest.
	Digest string `json:"digest"`
}

// encode returns the only form of a manifest that Check accepts.
func (m Manifest) encode() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	return append(b, '\n'), err
}

func (m Manifest) digest() (string, error) {
	m.Digest = ""
	b, err := m.encode()
	if err != nil {
		return "", err
	}
	return cryptosuite.SumWith(cryptosuite.SHA256, b)
}

// Input is an open file. Name is for the report and the manifest.
type Input struct {
	Name string
	File *os.File

	size   int64
	digest string
}

// Options says what goes into a pack.
type Options struct {
	Tool        string // name and version of the program
	Created     time.Time
	Scope       evidence.Scope
	Evidence    []*Input
	DecisionLog *Input             // may be nil
	Profiles    []*profile.Profile // those of other agents are ignored
	Verifier    cryptosuite.Verifier
	Signer      cryptosuite.Signer
}

// Pack is a pack that is ready to be written.
type Pack struct {
	Options
	// Source is the check of the whole inputs.
	Source    *evidence.Report
	selection *evidence.Selection
	decisions []evidence.Decision // about the agent
	decided   bool                // one of them is in the period
	manifest  Manifest
}

// read reads as much of the file as it had at first, since it may be growing,
// and fails if that is not the same each time.
func (in *Input) read(use func(io.Reader) error) error {
	fail := func(err error) error { return fmt.Errorf("%q: %w", in.Name, err) }
	if in.digest == "" {
		fi, err := in.File.Stat()
		if err != nil {
			return fail(err)
		}
		if !fi.Mode().IsRegular() {
			return fail(errors.New("not a regular file"))
		}
		in.size = fi.Size()
	}
	if _, err := in.File.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	h := cryptosuite.NewHasher()
	if err := use(io.TeeReader(io.LimitReader(in.File, in.size), h)); err != nil {
		return fail(err)
	}
	if in.digest == "" {
		in.digest = h.Digest()
	} else if in.digest != h.Digest() {
		return fail(errors.New("the file changed while it was read"))
	}
	return nil
}

// New checks the inputs and selects what belongs to the scope. A bad result
// of the check is not an error: see Source.
func New(o Options) (*Pack, error) {
	p := &Pack{Options: o}
	c := evidence.NewChecker()
	c.Verifier = o.Verifier
	inputs := o.Evidence
	if o.DecisionLog != nil {
		inputs = append(slices.Clone(inputs), o.DecisionLog)
	}
	for _, in := range inputs {
		in.Name = strings.ToValidUTF8(in.Name, "?")
		if err := in.read(func(r io.Reader) error { return c.Read(in.Name, r) }); err != nil {
			return nil, err
		}
		p.manifest.Inputs = append(p.manifest.Inputs, File{in.Name, in.digest})
	}
	p.Source = c.Report()
	for i, f := range p.Source.Files {
		if isLog := i == len(o.Evidence); !isLog && f.Decisions > 0 {
			return nil, fmt.Errorf("%q has decisions: give it as the decision log", f.Name)
		} else if isLog && f.Events+f.Anchors+f.Findings > 0 {
			// [SECURE]: the decision log is copied as a whole.
			return nil, fmt.Errorf("%q has other records than decisions, so it is not a decision log", f.Name)
		}
	}
	p.selection = c.Select(&o.Scope)
	p.decided = c.DecisionIn(&o.Scope)
	for _, d := range c.Decisions() {
		if o.Scope.Names(d.TenantID, d.AgentID) {
			p.decisions = append(p.decisions, d)
		}
	}
	if s := p.selection; s.Anchors+s.OpenEvents+s.LooseFindings == 0 && !p.decided {
		return nil, fmt.Errorf("no records of tenant %q agent %q in this period", o.Scope.TenantID, o.Scope.AgentID)
	}
	p.Profiles = slices.DeleteFunc(slices.Clone(o.Profiles), func(pr *profile.Profile) bool { return pr.Agent.ID != o.Scope.AgentID })
	if len(p.Profiles) > maxProfiles {
		return nil, fmt.Errorf("more than %d profiles of this agent", maxProfiles)
	}

	m := &p.manifest
	m.Format, m.Tool, m.Created, m.Scope = 1, o.Tool, o.Created.UTC().Truncate(time.Second), o.Scope
	m.Result, m.IssueCounts = p.Source.Result, p.Source.IssueCounts
	m.SignedRecords, m.PublicKeyIDs = p.Source.SignedAnchors+p.Source.SignedDecisions, []string{}
	if o.Verifier != nil {
		m.PublicKeyIDs = o.Verifier.KeyIDs()
	}
	if o.Signer != nil {
		m.SignedBy = o.Signer.KeyID()
	}
	return p, nil
}

// sizeLimit is how many more bytes can be written. Check reads no more than
// that, and up to there the zip file needs no 64-bit fields.
type sizeLimit int64

func (l *sizeLimit) Write(b []byte) (int, error) {
	if *l -= sizeLimit(len(b)); *l < 0 {
		return 0, errTooLarge
	}
	return len(b), nil
}

// Write writes the zip file. Call it once.
func (p *Pack) Write(w io.Writer) error {
	z := zip.NewWriter(w)
	left := sizeLimit(maxTotal)
	add := func(name string, write func(io.Writer) error) error {
		f, err := z.Create(name)
		if err != nil {
			return err
		}
		h := cryptosuite.NewHasher()
		if err := write(io.MultiWriter(&left, f, h)); err != nil {
			return err
		}
		p.manifest.Files = append(p.manifest.Files, File{name, h.Digest()})
		return nil
	}
	addBytes := func(name string, b []byte) error {
		return add(name, func(w io.Writer) error { _, err := w.Write(b); return err })
	}

	act := newActivity()
	err := add(evidenceName, func(w io.Writer) error {
		for i, in := range p.Evidence {
			err := in.read(func(r io.Reader) error {
				return p.selection.Copy(i, r, evidence.DefaultMaxLine, func(line []byte) error {
					act.line(line)
					_, err := w.Write(line)
					return err
				})
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if p.DecisionLog != nil {
		if err := add(decisionsName, func(w io.Writer) error {
			return p.DecisionLog.read(func(r io.Reader) error { _, err := io.Copy(w, r); return err })
		}); err != nil {
			return err
		}
	}
	for i, pr := range p.Profiles {
		if err := addBytes(profileName(i), pr.Content); err != nil {
			return err
		}
	}
	if err := add(reportName, func(w io.Writer) error { return p.report(w, act) }); err != nil {
		return err
	}

	m := p.manifest // its list of files is complete now
	if m.Digest, err = m.digest(); err != nil {
		return err
	}
	b, err := m.encode()
	if err != nil {
		return err
	}
	if err := addBytes(manifestName, b); err != nil {
		return err
	}
	if p.Signer != nil {
		sig, err := p.Signer.Sign(context.Background(), cryptosuite.ForPack, m.Digest)
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if b, err = encodeSignature(sig); err != nil {
			return err
		}
		if err := addBytes(signatureName, b); err != nil {
			return err
		}
	}
	return z.Close()
}

func encodeSignature(s cryptosuite.Signature) ([]byte, error) {
	b, err := json.Marshal(s)
	return append(b, '\n'), err
}

func profileName(i int) string { return fmt.Sprintf("profiles/%d.json", i+1) }

// profileRow is a profile that was in use, by the decision log, or a file.
type profileRow struct {
	ID, Version, ProposedBy, ApprovedBy string
	ApprovedAt, LoadedAt                time.Time
	File, Status                        string
}

// profileRows joins the records of profiles in use with the profile files.
// A record says when a profile was loaded, not when its use ended, so the
// last one of each version from before the period counts too.
func (p *Pack) profileRows() []profileRow {
	files := map[string]int{} // by version, which is unique
	for i, pr := range p.Profiles {
		files[pr.Agent.Version] = i
	}
	last := map[string]int{} // by version, the newest row
	digests := map[string]string{}
	var rows []profileRow
	for _, d := range p.decisions {
		if d.Action != evidence.ActionProfileInUse || !p.Scope.To.IsZero() && !d.Time.Before(p.Scope.To) {
			continue
		}
		row := profileRow{ID: d.ProfileID, Version: d.AgentVersion, ProposedBy: d.ProposedBy, ApprovedBy: d.ApprovedBy,
			ApprovedAt: d.ApprovedAt, LoadedAt: d.Time, Status: "no file given"}
		if i, ok := files[d.AgentVersion]; ok {
			row.File, row.Status = profileName(i), "MISMATCH: the file is not the one in use"
			if cryptosuite.Verify(d.ProfileDigest, p.Profiles[i].Content) == nil {
				row.Status = "match"
			}
		}
		if i, ok := last[d.AgentVersion]; ok {
			if d.Time.Before(p.Scope.From) && rows[i].LoadedAt.Before(p.Scope.From) {
				rows[i], digests[d.AgentVersion] = row, d.ProfileDigest
				continue
			}
			// The content of a version should never change, so say it.
			if digests[d.AgentVersion] != d.ProfileDigest && (rows[i].Status != "match" || row.Status != "match") {
				rows[i].Status += "; a later record of this version has another digest"
			}
		}
		digests[d.AgentVersion] = d.ProfileDigest
		last[d.AgentVersion] = len(rows)
		rows = append(rows, row)
	}
	for i, pr := range p.Profiles {
		if _, ok := last[pr.Agent.Version]; !ok {
			rows = append(rows, profileRow{ID: pr.ProfileID, Version: pr.Agent.Version, ProposedBy: pr.ProposedBy, ApprovedBy: pr.ApprovedBy,
				ApprovedAt: pr.ApprovedAt, File: profileName(i), Status: "not recorded: nothing shows that this file was in use"})
		}
	}
	slices.SortStableFunc(rows, func(a, b profileRow) int { return cmp.Compare(a.Version, b.Version) })
	return rows
}
