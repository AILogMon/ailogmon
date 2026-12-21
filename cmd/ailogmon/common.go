// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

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
}

func (e *engineFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&e.tenant, "tenant", "default", "tenant ID")
	fs.StringVar(&e.profiles, "profiles", "profiles", "directory of declared profile JSON files")
	fs.StringVar(&e.format, "format", "ocsf", "finding format: ocsf or native")
	fs.StringVar(&e.out, "out", "-", "where to append JSON lines; - for stdout")
	fs.BoolVar(&e.events, "events", false, "also write every normalized event")
	fs.BoolVar(&e.noInfo, "no-info", false, "skip info-level findings such as first-seen notes")
	fs.DurationVar(&e.grace, "grace", 0, "grace period after profile approval in which undeclared tools are anomalies, not violations (0 = default deny)")
}

type engine struct {
	pipeline *pipeline.Pipeline
	chain    *evidence.Chain
	out      *output.Writer
	closer   io.Closer
}

func (e *engineFlags) build() (*engine, error) {
	ocsf.Version = version
	store := profile.NewStore()
	n, err := store.LoadDir(e.tenant, e.profiles)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "loaded %d declared profiles from %s\n", n, e.profiles)
	if e.format != "ocsf" && e.format != "native" {
		return nil, fmt.Errorf("-format must be ocsf or native")
	}
	var w io.Writer = os.Stdout
	var closer io.Closer = io.NopCloser(nil)
	if e.out != "-" {
		f, err := os.OpenFile(e.out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, err
		}
		w, closer = f, f
	}
	o := output.New(w)
	o.OCSF = e.format == "ocsf"
	o.Events = e.events
	o.Info = !e.noInfo
	det := detect.New(store)
	if e.grace > 0 {
		det.Policies = map[string]detect.TenantPolicy{e.tenant: {UndeclaredTool: detect.ModeGrace, GracePeriod: e.grace}}
	}
	chain := evidence.NewChain()
	return &engine{
		pipeline: &pipeline.Pipeline{Chain: chain, Detector: det, Sink: o},
		chain:    chain, out: o, closer: closer,
	}, nil
}
