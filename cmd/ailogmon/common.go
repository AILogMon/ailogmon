// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/AILogMon/ailogmon/internal/baseline"
	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/ocsf"
	"github.com/AILogMon/ailogmon/internal/output"
	"github.com/AILogMon/ailogmon/internal/pipeline"
	"github.com/AILogMon/ailogmon/internal/profile"
)

// engineFlags are shared by serve and import.
type engineFlags struct {
	tenant   string
	profiles string
	format   string
	out      string
	events   bool
	noInfo   bool
	grace    time.Duration

	digest     string
	signingKey string
	chainState string

	noBaseline   bool
	baselineFile string
	minLearn     time.Duration
	minSessions  int
	maxLearn     time.Duration
	autoAbsorb   bool
	decisionLog  string
}

func (e *engineFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&e.tenant, "tenant", "default", "tenant ID")
	fs.StringVar(&e.profiles, "profiles", "profiles", "directory of declared profile JSON files")
	fs.StringVar(&e.format, "format", "ocsf", "finding format: ocsf or native")
	fs.StringVar(&e.out, "out", "-", "where to append JSON lines; - for stdout")
	fs.BoolVar(&e.events, "events", false, "also write every normalized event")
	fs.BoolVar(&e.noInfo, "no-info", false, "skip info-level findings such as first-seen notes")
	fs.DurationVar(&e.grace, "grace", 0, "grace period after profile approval in which undeclared tools are anomalies, not violations (0 = default deny)")
	fs.StringVar(&e.digest, "digest", cryptosuite.DefaultDigest, "digest for new evidence hashes: "+strings.Join(cryptosuite.Approved(), ", ")+"; existing records verify by their own label")
	fs.StringVar(&e.signingKey, "signing-key", "", "private key file (see ailogmon keygen) that signs every session anchor and decision")
	fs.StringVar(&e.chainState, "chain-state", "", "file that keeps the evidence log going between runs; empty starts a new log each time")
	fs.BoolVar(&e.noBaseline, "no-baseline", false, "turn off the learned baseline")
	fs.StringVar(&e.baselineFile, "baseline-file", "", "file that keeps learned baselines between runs, with its key in <file>.key; empty keeps them in memory")
	fs.DurationVar(&e.minLearn, "baseline-min-learn", baseline.DefaultMinLearn, "shortest learning period per agent")
	fs.IntVar(&e.minSessions, "baseline-min-sessions", baseline.DefaultMinSessions, "sessions an agent must have before learning ends")
	fs.DurationVar(&e.maxLearn, "baseline-max-learn", baseline.DefaultMaxLearn, "learning ends after this long even with few sessions")
	fs.BoolVar(&e.autoAbsorb, "baseline-auto-absorb", false, "add new in-profile behaviour to the baseline after one anomaly, instead of waiting for approval")
	fs.StringVar(&e.decisionLog, "decision-log", "", "file that records which profile content is in use; default <baseline-file>"+decisionSuffix+" if there is a -baseline-file")
}

type engine struct {
	pipeline *pipeline.Pipeline
	baseline *baseline.Learner // nil with -no-baseline
	chain    *evidence.Chain
	out      *output.Writer
	closer   io.Closer

	baselineFile string
}

// close closes the output and the chain state.
func (e *engine) close() {
	if err := errors.Join(e.closer.Close(), e.chain.CloseState()); err != nil {
		log.Print(err)
	}
}

// anchorIdle closes every session that was idle for that long, and writes
// their anchors and those that could not be written before.
func (e *engine) anchorIdle(idle time.Duration, now time.Time) error {
	_, err := e.chain.CloseIdle(idle, now)
	return errors.Join(err, e.chain.Flush(e.out))
}

// cutShort reports whether the last line of a file has no end, as after a
// crash. If the file cannot be read it says yes: a blank line does no harm.
func cutShort(path string, out *os.File) bool {
	fi, err := out.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return false
	}
	f, err := openFile(path)
	if err != nil {
		return true
	}
	defer f.Close()
	last := make([]byte, 1)
	_, err = f.ReadAt(last, fi.Size()-1)
	return err != nil || last[0] != '\n'
}

func (e *engineFlags) build() (*engine, error) {
	ocsf.Version = version
	if err := cryptosuite.SetDigest(e.digest); err != nil {
		return nil, err
	}
	store := profile.NewStore()
	profiles, err := store.LoadDir(e.tenant, e.profiles)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "loaded %d declared profiles from %s\n", len(profiles), e.profiles)
	if e.format != "ocsf" && e.format != "native" {
		return nil, fmt.Errorf("-format must be ocsf or native")
	}
	var w io.Writer = os.Stdout
	var closer io.Closer = io.NopCloser(nil)
	torn := false
	if e.out != "-" {
		f, err := os.OpenFile(e.out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, err
		}
		w, closer, torn = f, f, cutShort(e.out, f)
	}
	o := output.New(w)
	o.OCSF = e.format == "ocsf"
	o.Events = e.events
	o.Info = !e.noInfo
	o.CutShort = torn
	det := detect.New(store)
	if e.grace > 0 {
		det.Policies = map[string]detect.TenantPolicy{e.tenant: {UndeclaredTool: detect.ModeGrace, GracePeriod: e.grace}}
	}
	chain := evidence.NewChain()
	chain.EventsWritten = e.events
	if e.signingKey != "" {
		if chain.Signer, err = readSigner(e.signingKey); err != nil {
			return nil, err
		}
	}
	eng := &engine{
		pipeline: &pipeline.Pipeline{Chain: chain, Detector: det, Sink: o},
		chain:    chain, out: o, closer: closer, baselineFile: e.baselineFile,
	}
	if !e.noBaseline {
		bl := baseline.New(store)
		bl.MinLearn, bl.MinSessions, bl.MaxLearn, bl.AutoAbsorb = e.minLearn, e.minSessions, e.maxLearn, e.autoAbsorb
		if e.baselineFile != "" {
			if err := bl.Load(e.baselineFile); err != nil {
				return nil, err
			}
		}
		eng.baseline = bl
		eng.pipeline.Baseline = bl
	}
	if e.chainState != "" {
		if err := chain.OpenState(e.chainState); err != nil {
			return nil, err
		}
		// Anchors that a crash kept out of the output. If the output still
		// cannot be written they stay pending: detection must go on.
		if err := chain.Flush(o); err != nil {
			log.Print(err)
		}
	}
	if e.decisionLog == "" && e.baselineFile != "" {
		e.decisionLog = e.baselineFile + decisionSuffix
	}
	if e.decisionLog != "" {
		// Detection must go on without the record.
		if err := recordProfiles(e.decisionLog, chain.Signer, e.tenant, profiles); err != nil {
			log.Printf("the profiles in use are not recorded: %v", err)
		}
	}
	return eng, nil
}

// saveBaseline writes the learned baselines if a file was given.
func (e *engine) saveBaseline() error {
	if e.baseline == nil || e.baselineFile == "" {
		return nil
	}
	return e.baseline.Save(e.baselineFile)
}
