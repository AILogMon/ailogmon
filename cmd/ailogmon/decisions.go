// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

// SECURITY CONTEXT
// Entry Points  : command-line arguments; the decision log; declared profiles
// Trust Boundary: arguments and file content are untrusted
// Data Sinks    : stdout, often a terminal; the decision log
// Auth Required : No - file permissions; -by is not authenticated
// Sensitive Data: Yes - names of approvers, kept on purpose; reasons are redacted
// Known Risks   : see docs/approvals.md
// Created       : 2026-12-25

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/profile"
)

const (
	// decisionSuffix is added to the baseline file for the default log.
	decisionSuffix = ".decisions.jsonl"
	maxBy          = 200 // bytes
	maxReason      = 1000
)

// checkText refuses text that is empty, too long or not printable.
func checkText(name, s string, limit int) error {
	switch {
	case strings.TrimSpace(s) == "":
		return fmt.Errorf("%s is required", name)
	case len(s) > limit:
		return fmt.Errorf("%s is longer than %d bytes", name, limit)
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }):
		return fmt.Errorf("%s must be one line of printable UTF-8 text", name)
	}
	return nil
}

// osAccount names the account that runs this process. If the system has no
// name for the ID, Go takes $USER, so only the ID is reliable.
func osAccount() string {
	u, err := user.Current()
	if err != nil || checkText("", u.Username, maxBy) != nil {
		return fmt.Sprintf("uid %d", os.Getuid())
	}
	return fmt.Sprintf("%s (uid %s)", u.Username, u.Uid)
}

// recordProfiles records each profile whose content is not the one that the
// log has last for that agent version. An error with one does not stop the rest.
func recordProfiles(path string, signer cryptosuite.Signer, tenant string, profiles []*profile.Profile) error {
	log, err := evidence.OpenDecisionLog(path, signer)
	if err != nil {
		return err
	}
	defer log.Close()
	type version struct{ tenant, agent, version string }
	last := map[version]string{}
	for _, d := range log.Records() {
		if d.Action == evidence.ActionProfileInUse {
			last[version{d.TenantID, d.AgentID, d.AgentVersion}] = d.ProfileDigest
		}
	}
	var errs []error
	for _, p := range profiles {
		// Verify uses the algorithm of the old digest, so a new -digest is no change.
		if cryptosuite.Verify(last[version{tenant, p.Agent.ID, p.Agent.Version}], p.Content) == nil {
			continue
		}
		if err := log.Append(evidence.Decision{Time: time.Now().UTC(), TenantID: tenant, AgentID: p.Agent.ID,
			Action: evidence.ActionProfileInUse, OSAccount: osAccount(), ProfileID: p.ProfileID, AgentVersion: p.Agent.Version,
			ProposedBy: p.ProposedBy, ApprovedBy: p.ApprovedBy, ApprovedAt: p.ApprovedAt.UTC(), ProfileDigest: cryptosuite.Sum(p.Content)}); err != nil {
			errs = append(errs, fmt.Errorf("agent %q version %q: %w", p.Agent.ID, p.Agent.Version, err))
		}
	}
	return errors.Join(errs...)
}

// decisionsCmd prints a decision log, but only if it passes its check.
func decisionsCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("decisions", flag.ExitOnError)
	path := fs.String("decision-log", "", "decision log, by default <baseline-file>"+decisionSuffix+" of serve, import and baseline approve")
	tenant := fs.String("tenant", "", "show only this tenant")
	agent := fs.String("agent", "", "show only this agent")
	asJSON := fs.Bool("json", false, "print a JSON array")
	keyFiles := publicKeyFlag(fs)
	_ = fs.Parse(args)
	if *path == "" || fs.NArg() > 0 {
		return errors.New("usage: ailogmon decisions -decision-log FILE [-tenant T] [-agent A] [-public-key FILE] [-json]")
	}
	v, bad, err := readVerifier(*keyFiles)
	if err != nil {
		return fmt.Errorf("public key %s: %w", printable(bad), err)
	}
	all, err := evidence.ReadDecisions(*path, v)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("decision log %s: %s: the file has no decisions, so there is nothing to check", printable(*path), evidence.Incomplete)
	}
	shown := []evidence.Decision{}
	for _, d := range all {
		if (*tenant == "" || d.TenantID == *tenant) && (*agent == "" || d.AgentID == *agent) {
			shown = append(shown, d)
		}
	}
	var b bytes.Buffer
	if *asJSON {
		j, err := json.MarshalIndent(shown, "", "  ")
		if err != nil {
			return err
		}
		b.Write(append(asciiJSON(j), '\n'))
	} else {
		for _, d := range shown {
			decisionText(&b, d)
		}
		signatures := "not checked"
		if v != nil {
			signatures = "valid"
		}
		fmt.Fprintf(&b, "%d of %d decisions shown. Hash chain: valid. Signatures: %s.\n", len(shown), len(all), signatures)
	}
	_, err = stdout.Write(b.Bytes())
	return err
}

// decisionText writes one decision. Every text from the file goes through
// printable or %q.
func decisionText(b *bytes.Buffer, d evidence.Decision) {
	fmt.Fprintf(b, "%d  %s  %s  tenant %q agent %q\n", d.Seq, d.Time.UTC().Format(time.RFC3339), printable(d.Action), d.TenantID, d.AgentID)
	line := func(name, value string) {
		if value != "" {
			fmt.Fprintf(b, "    %-15s %s\n", name+":", printable(value))
		}
	}
	for _, it := range d.Items {
		line("approved", it)
	}
	line("by", d.By)
	line("reason", d.Reason)
	line("profile", d.ProfileID)
	line("agent version", d.AgentVersion)
	line("proposed by", d.ProposedBy)
	line("approved by", d.ApprovedBy)
	if !d.ApprovedAt.IsZero() {
		line("approved at", d.ApprovedAt.UTC().Format(time.RFC3339))
	}
	line("profile digest", d.ProfileDigest)
	line("OS account", d.OSAccount)
}
