// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

// SECURITY CONTEXT
// Entry Points  : command-line arguments; evidence, decision log, profile and pack files
// Trust Boundary: arguments and file content are untrusted
// Data Sinks    : the new pack file (0600); stdout and stderr, often a terminal
// Auth Required : No - file permissions
// Sensitive Data: Yes - see internal/pack
// Known Risks   : see docs/evidence-pack.md
// Created       : 2026-12-25

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/pack"
	"github.com/AILogMon/ailogmon/internal/profile"
)

// periodFlags adds -from and -to.
func periodFlags(fset *flag.FlagSet, s *evidence.Scope) {
	set := func(to *time.Time) func(string) error {
		return func(v string) error {
			t, err := time.Parse(time.DateOnly, v)
			if err != nil {
				t, err = time.Parse(time.RFC3339, v)
			}
			if err != nil || t.IsZero() {
				return errors.New("not a date such as 2026-12-25 or a time such as 2026-12-25T08:00:00Z")
			}
			*to = t.UTC()
			return nil
		}
	}
	fset.Func("from", "sessions closed at this `time` or later: a date (0:00 UTC) or RFC 3339", set(&s.From))
	fset.Func("to", "sessions closed before this `time`: a date (0:00 UTC, so without that day) or RFC 3339", set(&s.To))
}

func validPeriod(s evidence.Scope, stderr io.Writer) bool {
	if s.To.IsZero() || s.From.Before(s.To) {
		return true
	}
	fmt.Fprintln(stderr, "ailogmon: -from must be before -to")
	return false
}

func scopeText(s evidence.Scope) string {
	or := func(t time.Time, none string) string {
		if t.IsZero() {
			return none
		}
		return t.Format(time.RFC3339Nano)
	}
	name := func(id string) string {
		if id == "" {
			return "any"
		}
		return fmt.Sprintf("%q", id)
	}
	return fmt.Sprintf("tenant %s, agent %s, sessions closed from %s to before %s", name(s.TenantID), name(s.AgentID), or(s.From, "the start"), or(s.To, "the end"))
}

// packCmd writes an evidence pack and returns the exit code of verify for the
// source files.
func packCmd(args []string, stdout, stderr io.Writer) int {
	fset := flag.NewFlagSet("pack", flag.ContinueOnError)
	fset.SetOutput(stderr)
	o := pack.Options{Tool: "ailogmon " + version, Created: time.Now()}
	fset.StringVar(&o.Scope.AgentID, "agent", "", "agent ID (required)")
	fset.StringVar(&o.Scope.TenantID, "tenant", "default", "tenant ID")
	periodFlags(fset, &o.Scope)
	profiles := fset.String("profiles", "", "directory of declared profile JSON files; those of the agent go into the pack")
	decisionLog := fset.String("decision-log", "", "decision log; all of it goes into the pack")
	signingKey := fset.String("signing-key", "", "private key file (see ailogmon keygen) that signs the pack")
	out := fset.String("out", "", "new zip `file` (required)")
	keyFiles := publicKeyFlag(fset)
	fset.Usage = func() {
		fmt.Fprint(stderr, `usage: ailogmon pack -agent A [-tenant T] [-from TIME] [-to TIME] [-profiles DIR]
         [-decision-log FILE] [-public-key FILE]... [-signing-key FILE]
         -out pack.zip EVIDENCE-FILE...

Checks the evidence files and writes a zip file for an auditor: a report to
read, and the original records of one agent. Check it with ailogmon verify -pack.
Give all evidence files of a log together.

The pack also holds the session anchors of ALL agents in the files, because the
log chain needs them: they show tenant, agent and session IDs, event counts and
times. With -decision-log it holds the whole log, also decisions about others.

The exit code is that of ailogmon verify for the source files. The pack is
written whatever the result is, and the report shows the result first. If no
pack could be written, there is an error on stderr and the exit code is 2.

`)
		fset.PrintDefaults()
	}
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if o.Scope.AgentID == "" || o.Scope.TenantID == "" || *out == "" || fset.NArg() == 0 || !validPeriod(o.Scope, stderr) {
		fset.Usage()
		return 2
	}
	res, err := writePack(o, *out, *profiles, *decisionLog, *signingKey, *keyFiles, fset.Args())
	if err != nil {
		fmt.Fprintln(stderr, "ailogmon:", printable(err.Error()))
		return 2
	}
	if _, err := fmt.Fprintf(stdout, "%s\n\nThis is the result for the source files. The pack is in %s.\n", res, printable(*out)); err != nil {
		fmt.Fprintln(stderr, "ailogmon:", err)
		return 2
	}
	return verifyExit[res]
}

func writePack(o pack.Options, out, profiles, decisionLog, signingKey string, keyFiles, files []string) (res evidence.Status, err error) {
	bad := ""
	if o.Verifier, bad, err = readVerifier(keyFiles); err != nil {
		return "", fmt.Errorf("public key %s: %w", bad, err)
	}
	if signingKey != "" {
		if o.Signer, err = readSigner(signingKey); err != nil {
			return "", err
		}
	}
	if profiles != "" {
		// LoadDir finds no files in a directory that does not exist.
		if fi, err := os.Stat(profiles); err != nil {
			return "", err
		} else if !fi.IsDir() {
			return "", fmt.Errorf("%s is not a directory", profiles)
		}
		if o.Profiles, err = profile.NewStore().LoadDir(o.Scope.TenantID, profiles); err != nil {
			return "", err
		}
	}
	open := func(path string) (*pack.Input, error) {
		f, err := openFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		// Only the base name: the directories of this host are not evidence.
		return &pack.Input{Name: filepath.Base(path), File: f}, nil
	}
	for _, path := range files {
		in, err := open(path)
		if err != nil {
			return "", err
		}
		defer in.File.Close()
		o.Evidence = append(o.Evidence, in)
	}
	if decisionLog != "" {
		if o.DecisionLog, err = open(decisionLog); err != nil {
			return "", err
		}
		defer o.DecisionLog.File.Close()
	}
	p, err := pack.New(o)
	if err != nil {
		return "", err
	}
	err = publish(out, func(f *os.File) error {
		if err := p.Write(f); err != nil {
			return err
		}
		// Nobody gets a pack that verify -pack cannot read.
		rep, _, err := checkOpenPack(f, nil, evidence.DefaultMaxLine)
		if err == nil && p.Source.Result == evidence.Verified && rep.Result != evidence.Verified {
			err = fmt.Errorf("the finished pack is %s", rep.Result)
		}
		if err != nil {
			return fmt.Errorf("check of the finished pack: %w", err)
		}
		return nil
	})
	if errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("%s exists already, and is not replaced", out)
	}
	return p.Source.Result, err
}

// publish makes a new file at path with what write puts into it. The file gets
// this name only when it is complete. If write fails, or SIGINT, SIGTERM
// or SIGHUP stops it, nothing is left.
func publish(path string, write func(*os.File) error) error {
	// Link below finds this out too, but only after all the work.
	if _, err := os.Lstat(path); err == nil {
		return fs.ErrExist
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	f, err := os.CreateTemp(filepath.Dir(path), "ailogmon-pack-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	done := make(chan error, 1)
	go func() {
		err := write(f)
		if err == nil {
			err = f.Sync()
		}
		done <- err
	}()
	select {
	case err = <-done:
	case <-ctx.Done(): // write fails at its next use of f, which is closed now
	}
	cerr := f.Close()
	if ctx.Err() != nil {
		return errors.New("interrupted, so no pack was written")
	}
	if err = errors.Join(err, cerr); err != nil {
		return err
	}
	// [SECURE]: a hard link appears with its full content, and fails if the
	// name is taken, also by a link.
	return os.Link(f.Name(), path)
}

func checkPack(path string, v cryptosuite.Verifier, maxLine int) (*evidence.Report, *pack.Info, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	return checkOpenPack(f, v, maxLine)
}

func checkOpenPack(f *os.File, v cryptosuite.Verifier, maxLine int) (*evidence.Report, *pack.Info, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	return pack.Check(f, fi.Size(), v, maxLine)
}

func packText(w io.Writer, info *pack.Info) {
	if m := info.Manifest; m != nil {
		fmt.Fprintf(w, "Pack made %s by %s. The source files were %s then.\n", m.Created.Format(time.RFC3339), printable(m.Tool), printable(string(m.Result)))
	}
	fmt.Fprintf(w, "Signature of the pack: %s\n", info.Signature)
	if info.RecordsUnsigned {
		fmt.Fprint(w, "WARNING: THE RECORDS THEMSELVES ARE UNSIGNED, says the manifest. Only the key of the pack vouches for them.\n"+
			"If the records should be signed by another key, give its -public-key too.\n")
	}
}
