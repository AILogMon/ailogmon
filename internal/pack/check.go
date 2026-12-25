// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package pack

// SECURITY CONTEXT
// Entry Points  : Check (a zip file from anybody)
// Trust Boundary: the whole zip file is untrusted, also its names and sizes
// Data Sinks    : evidence.Report; nothing is written to disk
// Auth Required : No - an offline check
// Sensitive Data: Yes - events; the report holds only identities, hashes and positions
// Known Risks   : each record takes memory, up to maxLines of them
// Created       : 2026-12-25

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
)

const (
	maxEntries = maxProfiles + 5
	maxTotal   = 1<<32 - 2 // bytes, unpacked; from the next number on, a zip file needs 64-bit fields
	maxLines   = 2_000_000 // of the evidence and the decision log together
	// maxRatio is how much larger than the zip file its content can be.
	// Evidence is full of hashes, so it stays far below.
	maxRatio = 100
	maxSmall = 4 << 20 // for the manifest and its signature
)

var (
	errTooLarge     = errors.New("the content is too large for a pack")
	errTooManyLines = fmt.Errorf("%w: more than %d lines", errTooLarge, maxLines)
)

var entryName = regexp.MustCompile(`^(report\.html|evidence\.jsonl|decisions\.jsonl|manifest\.json|manifest\.sig|profiles/[1-9][0-9]{0,3}\.json)$`)

// budget reads until left is used up. It counts what it reads and does not
// trust the sizes that the zip file gives.
type budget struct {
	r     io.Reader
	left  *int64
	lines *int // may be nil: lines are not counted
}

func (b budget) Read(p []byte) (int, error) {
	n, err := b.r.Read(p[:min(len(p), 64<<10)])
	if *b.left -= int64(n); *b.left < 0 {
		return 0, errTooLarge
	}
	if b.lines != nil {
		if *b.lines -= bytes.Count(p[:n], []byte{'\n'}); *b.lines < 0 {
			return 0, errTooManyLines
		}
	}
	return n, err
}

// Info is what Check found out about the pack itself.
type Info struct {
	Manifest *Manifest `json:"manifest"` // nil if it is not usable
	// Signature is "valid", "not checked" or "none", or "not valid".
	Signature string `json:"signature"`
	// RecordsUnsigned is true if the only key is that of the pack, whose signed
	// manifest says that its records have no signatures. So none were checked.
	RecordsUnsigned bool `json:"records_unsigned,omitempty"`
}

// Check checks a pack and then its records. v may be nil: then signatures are
// not checked. The error is for a file that is not a pack or is too large.
func Check(r io.ReaderAt, size int64, v cryptosuite.Verifier, maxLine int) (*evidence.Report, *Info, error) {
	c := evidence.NewChecker()
	c.Verifier, c.MaxLine = v, maxLine
	problem := func(st evidence.Status, name, format string, args ...any) {
		c.Add(evidence.Issue{Status: st, File: name, Message: fmt.Sprintf(format, args...)})
	}
	if size > maxTotal {
		return nil, nil, errTooLarge
	}
	info := &Info{Signature: "none"}
	z, err := openZip(r, size)
	if errors.Is(err, errLayout) {
		problem(evidence.Tampered, "", "%v", err)
		return c.Report(), info, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if err := checkLayout(r, size, z.File); errors.Is(err, errLayout) {
		problem(evidence.Tampered, "", "%v", err)
	} else if err != nil {
		return nil, nil, err
	}
	entries := map[string]*zip.File{}
	for _, f := range z.File {
		// [SECURE]: only names that a pack can have are read, and names are
		// never used as a path.
		if !entryName.MatchString(f.Name) || entries[f.Name] != nil {
			problem(evidence.Tampered, "", "the zip file has an extra entry %.100q", f.Name)
			continue
		}
		entries[f.Name] = f
	}
	unreadable := func(name string, err error) {
		st := evidence.Unreadable
		if errors.Is(err, errLayout) {
			st = evidence.Tampered
		}
		problem(st, name, "%v", err)
	}
	left, lines := min(maxTotal, 1<<20+maxRatio*size), maxLines
	small := func(name string) []byte {
		f := entries[name]
		delete(entries, name)
		if f == nil {
			return nil
		}
		limit := int64(maxSmall)
		var b []byte
		rc, err := f.Open()
		if err == nil {
			b, err = io.ReadAll(budget{rc, &limit, nil})
			err = errors.Join(err, rc.Close())
		}
		if err != nil {
			unreadable(name, err)
			return nil
		}
		return b
	}

	manifest, sig := small(manifestName), small(signatureName)
	var m Manifest
	if json.Unmarshal(manifest, &m) == nil && m.Format > 1 {
		return nil, nil, fmt.Errorf("format %d of the pack is not known to this version of AILogMon", m.Format)
	}
	// [SECURE]: only the exact form that Write makes is accepted, so nothing
	// can hide in the manifest.
	same, err := m.encode()
	digest, derr := m.digest()
	if err != nil || derr != nil || m.Format != 1 || !bytes.Equal(manifest, same) || m.Digest != digest {
		problem(evidence.Tampered, manifestName, "missing, or not as AILogMon wrote it")
		return c.Report(), info, nil
	}
	info.Manifest = &m
	info.Signature = checkSignature(&m, sig, v, problem)
	// [SECURE]: whoever has only the key of the pack must not be able to strip
	// the signatures that another key made. So any other key that was given
	// must have signed the records, whatever the manifest says.
	if info.Signature == "valid" && m.SignedRecords == 0 && slices.Equal(v.KeyIDs(), []string{m.SignedBy}) {
		c.Verifier, info.RecordsUnsigned = nil, true
	}
	c.Scope = &m.Scope

	for _, want := range []string{reportName, evidenceName} {
		if !slices.ContainsFunc(m.Files, func(f File) bool { return f.Name == want }) {
			problem(evidence.Tampered, want, "the manifest does not list this file")
		}
	}
	for _, want := range m.Files {
		f := entries[want.Name]
		delete(entries, want.Name)
		if f == nil {
			problem(evidence.Tampered, "", "the file %.100q is missing in the pack, or listed twice", want.Name)
			continue
		}
		h := cryptosuite.NewHasher()
		rc, err := f.Open()
		if err == nil {
			count := &lines
			if want.Name != evidenceName && want.Name != decisionsName {
				count = nil
			}
			tee := io.TeeReader(budget{rc, &left, count}, h)
			if count != nil {
				err = c.Read(want.Name, tee)
			} else {
				_, err = io.Copy(io.Discard, tee)
			}
			err = errors.Join(err, rc.Close())
		}
		if errors.Is(err, errTooLarge) {
			return nil, nil, err
		}
		if err != nil {
			unreadable(want.Name, err)
		} else if h.Digest() != want.SHA256 {
			problem(evidence.Tampered, want.Name, "the file does not match its digest in the manifest")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		problem(evidence.Tampered, name, "the manifest does not list this file")
	}

	switch m.Result {
	case evidence.Verified:
	case evidence.Incomplete, evidence.Unreadable, evidence.Tampered:
		problem(m.Result, manifestName, "the source files were %s when the pack was made, see %s", m.Result, reportName)
	default:
		problem(evidence.Tampered, manifestName, "result %.20q is not known", string(m.Result))
	}
	rep := c.Report()
	rep.Limits = append(rep.Limits, "Whoever made the pack chose the source files. "+reportName+" was compared with its digest, not made again from the records.")
	if info.Signature == "valid" && !info.RecordsUnsigned {
		rep.Limits = append(rep.Limits, "Each key that you gave counts for the pack and for the records. If the pack has a key of its own, whoever holds it can sign changed records as well. To rule that out, unpack the pack and check the records with only their own key.")
	}
	if info.Signature != "valid" {
		rep.Limits = append(rep.Limits, "The signature of the pack was not checked, or there is none. Whoever can write to the pack can change any file, also "+reportName+", and compute the manifest again.")
	}
	return rep, info, nil
}

// checkSignature returns the state of the signature and reports problems.
func checkSignature(m *Manifest, raw []byte, v cryptosuite.Verifier, problem func(evidence.Status, string, string, ...any)) string {
	if raw == nil && m.SignedBy == "" {
		if v != nil {
			problem(evidence.Incomplete, signatureName, "the pack is not signed, so the public key protects only the anchors and decisions in it")
		}
		return "none"
	}
	var sig cryptosuite.Signature
	same := []byte(nil)
	err := json.Unmarshal(raw, &sig)
	if err == nil {
		same, err = encodeSignature(sig)
	}
	if err != nil || !bytes.Equal(raw, same) || sig.KeyID != m.SignedBy {
		problem(evidence.Tampered, signatureName, "missing, or not as AILogMon wrote it")
		return "not valid"
	}
	if v == nil {
		return "not checked"
	}
	if err := cryptosuite.CheckSignature(context.Background(), v, cryptosuite.ForPack, m.Digest, sig); err != nil {
		problem(evidence.Tampered, signatureName, "signature: %.200s", err)
		return "not valid"
	}
	return "valid"
}
