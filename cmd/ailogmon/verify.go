// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

// SECURITY CONTEXT
// Entry Points  : command-line arguments; evidence files, possibly altered
// Trust Boundary: file names and file content are untrusted
// Data Sinks    : stdout and stderr, often a terminal
// Auth Required : No - reads files the user can read
// Sensitive Data: Yes - prints tenant, agent and session IDs, no other content
// Known Risks   : see the limits in evidence.Report
// Created       : 2026-12-25

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/pack"
)

var verifyExit = map[evidence.Status]int{evidence.Verified: 0, evidence.Tampered: 1, evidence.Unreadable: 2, evidence.Incomplete: 3}

// verifyCmd checks evidence files and returns the exit code.
func verifyCmd(args []string, stdout, stderr io.Writer) int {
	fset := flag.NewFlagSet("verify", flag.ContinueOnError)
	fset.SetOutput(stderr)
	asJSON := fset.Bool("json", false, "print the report as JSON")
	maxLine := fset.Int("max-line", evidence.DefaultMaxLine>>20, "longest line to read, in MiB (1 to 1024)")
	keyFiles := publicKeyFlag(fset)
	packFile := fset.String("pack", "", "check this evidence `file` from ailogmon pack, and nothing else")
	var scope evidence.Scope
	fset.StringVar(&scope.TenantID, "tenant", "", "ask for the events of this tenant only")
	fset.StringVar(&scope.AgentID, "agent", "", "ask for the events of this agent only")
	periodFlags(fset, &scope)
	fset.Usage = func() {
		fmt.Fprint(stderr, `usage: ailogmon verify [flags] FILE...
       ailogmon verify -pack FILE [-public-key FILE]... [-json]

Checks the evidence that serve or import wrote with -out FILE -events, and
decision logs (see ailogmon decisions). It
needs only the files, and the public key if they are signed. Give all files of a log together, in any order.

With -tenant, -agent, -from or -to, session anchors outside this scope need no
events in the files. Their hashes, links and signatures are still checked.

exit code:
  0  VERIFIED    every event in the files matches its hash and has an anchor,
                 and every decision matches its hash
  1  TAMPERED    the records contradict each other: one was changed, removed or added,
                 or with -public-key an anchor or decision has no valid signature
  2  UNREADABLE  a line or file could not be read, or wrong usage
  3  INCOMPLETE  nothing contradicts, but not everything can be checked

`)
		fset.PrintDefaults()
	}
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	scoped := scope != evidence.Scope{}
	if (fset.NArg() == 0) != (*packFile != "") || *packFile != "" && scoped || !validPeriod(scope, stderr) || *maxLine < 1 || *maxLine > 1024 {
		fset.Usage()
		return 2
	}
	c := evidence.NewChecker()
	c.MaxLine = *maxLine << 20
	fail := func(path string, err error) int {
		var pe *fs.PathError // its text repeats the path unquoted
		if errors.As(err, &pe) {
			err = pe.Err
		}
		fmt.Fprintf(stderr, "ailogmon: %s: %v\n", printable(path), err)
		return 2
	}
	v, path, err := readVerifier(*keyFiles)
	if err != nil {
		return fail(path, err)
	}
	c.Verifier = v
	if scoped {
		c.Scope = &scope
	}
	if *packFile != "" {
		rep, info, err := checkPack(*packFile, v, c.MaxLine)
		if err != nil {
			return fail(*packFile, err)
		}
		return printReport(stdout, stderr, *asJSON, rep, info)
	}
	for _, path := range fset.Args() {
		if err := readEvidence(c, path); err != nil {
			return fail(path, err)
		}
	}
	return printReport(stdout, stderr, *asJSON, c.Report(), nil)
}

// printReport prints the result of a check and returns the exit code. info is
// nil if it was not the check of a pack.
func printReport(stdout, stderr io.Writer, asJSON bool, rep *evidence.Report, info *pack.Info) int {
	var out []byte
	if asJSON {
		b, err := json.MarshalIndent(struct {
			*evidence.Report
			Pack *pack.Info `json:"pack,omitempty"`
		}{rep, info}, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "ailogmon:", err)
			return 2
		}
		out = append(asciiJSON(b), '\n')
	} else {
		out = verifyText(rep, info)
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintln(stderr, "ailogmon:", err)
		return 2
	}
	return verifyExit[rep.Result]
}

func publicKeyFlag(fs *flag.FlagSet) *[]string {
	var files []string
	fs.Func("public-key", "PEM `file` with a public key: every anchor and decision must be signed by it; repeat after a key change", func(s string) error {
		files = append(files, s)
		return nil
	})
	return &files
}

// readVerifier returns nil if there are no files, and with an error the file
// that caused it.
func readVerifier(files []string) (v cryptosuite.Verifier, path string, err error) {
	var keys [][]byte
	for _, path := range files {
		b, err := readKeyFile(path, false)
		if err == nil {
			keys = append(keys, b)
			v, err = cryptosuite.ParseVerifier(keys...)
		}
		if err != nil {
			return nil, path, err
		}
	}
	return v, "", nil
}

func readEvidence(c *evidence.Checker, path string) error {
	f, err := openFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return c.Read(path, f)
}

func verifyText(rep *evidence.Report, info *pack.Info) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s\n\n", rep.Result)
	if info != nil {
		packText(&b, info)
	}
	if s := rep.Scope; s != nil {
		fmt.Fprintf(&b, "Only a scope was checked: %s. %d anchors outside it have no events in the files; only their hashes, links and signatures were checked.\n",
			scopeText(*s), rep.OutOfScope)
	}
	fmt.Fprintf(&b, "%d events, %d anchors, %d findings (%d without their event)\n", rep.Events, rep.Anchors, rep.Findings, rep.UnmatchedFindings)
	if rep.LongLines > 0 {
		fmt.Fprintf(&b, "%d lines were too long to read, so a record next to one can look removed. Try a larger -max-line.\n", rep.LongLines)
	}
	switch {
	case rep.SignaturesChecked:
		fmt.Fprintf(&b, "%d of %d anchors have a signature, checked with the public keys\n", rep.SignedAnchors, rep.Anchors)
	case rep.SignedAnchors > 0:
		fmt.Fprintf(&b, "%d of %d anchors have a signature, not checked: give -public-key\n", rep.SignedAnchors, rep.Anchors)
	}
	for _, l := range rep.Logs {
		fmt.Fprintf(&b, "log %q: anchors %d to %d, head %q\n", l.LogID, l.FirstSeq, l.LastSeq, l.Head)
	}
	if rep.Decisions > 0 {
		how := "not checked without -public-key"
		if rep.SignaturesChecked {
			how = "checked with the public keys"
		}
		fmt.Fprintf(&b, "%d decisions, %d have a signature, %s\n", rep.Decisions, rep.SignedDecisions, how)
	}
	for _, l := range rep.DecisionLogs {
		fmt.Fprintf(&b, "decision log %q: decisions %d to %d, head %q\n", l.LogID, l.FirstSeq, l.LastSeq, l.Head)
	}
	for _, a := range rep.Agents {
		fmt.Fprintf(&b, "tenant %q agent %q: %d starts, %d anchors, %d sessions (%d starts), %d of %d events anchored\n",
			a.TenantID, a.AgentID, a.Starts, a.Anchors, a.Sessions, a.SessionStarts, a.AnchoredEvents, a.Events)
	}
	if len(rep.Issues) > 0 {
		fmt.Fprintln(&b)
	}
	total := 0
	for _, n := range rep.IssueCounts {
		total += n
	}
	for _, is := range rep.Issues {
		fmt.Fprintf(&b, "%s %s", is.Status, printable(is.File))
		if is.Line > 0 {
			fmt.Fprintf(&b, ":%d", is.Line)
		}
		fmt.Fprintf(&b, ": %s", is.Message)
		if is.TenantID+is.AgentID+is.SessionID != "" {
			fmt.Fprintf(&b, " (tenant %q agent %q session %q)", is.TenantID, is.AgentID, is.SessionID)
		}
		fmt.Fprintln(&b)
	}
	if more := total - len(rep.Issues); more > 0 {
		fmt.Fprintf(&b, "... and %d more\n", more)
	}
	fmt.Fprint(&b, "\nWhat this check cannot show:\n")
	for _, l := range rep.Limits {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	return b.Bytes()
}

// printable returns s as it is if it is safe on a terminal, else quoted.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		return strconv.Quote(s)
	}
	return s
}

// asciiJSON escapes every character outside printable ASCII. encoding/json
// leaves some control characters, such as U+009B, as they are.
func asciiJSON(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		switch {
		case r < 0x7f:
			out.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}
