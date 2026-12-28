// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/AILogMon/ailogmon/internal/baseline"
)

// baselineCmd lists learned baselines and approves pending behaviour.
// Stop `ailogmon serve` first: it rewrites the file every minute.
//
//	ailogmon baseline list -baseline-file baseline.json
//	ailogmon baseline approve -baseline-file baseline.json -tenant acme -agent A "action=db.query delete"
func baselineCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ailogmon baseline list|approve [flags]")
	}
	fs := flag.NewFlagSet("baseline "+args[0], flag.ExitOnError)
	file := fs.String("baseline-file", "baseline.json", "baseline file written by serve or import")
	tenant := fs.String("tenant", "default", "tenant ID")
	agent := fs.String("agent", "", "agent ID (approve)")
	all := fs.Bool("all", false, "approve every pending behaviour of the agent")
	_ = fs.Parse(args[1:])

	l := baseline.New(nil)
	if _, err := os.Stat(*file); err != nil {
		return err
	}
	if err := l.Load(*file); err != nil {
		return err
	}
	switch args[0] {
	case "list":
		for _, a := range l.Agents() {
			state := "learning"
			if a.Active() {
				state = "active since " + a.ActiveFrom.Format("2006-01-02")
			}
			fmt.Printf("%s  %s  %s, %d sessions, %d behaviours, %d pending\n", a.TenantID, a.AgentID, state, a.Sessions, len(a.Features), len(a.Pending))
			keys := make([]string, 0, len(a.Pending))
			for k := range a.Pending {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				kind, key := baseline.SplitKey(k)
				fmt.Printf("    pending %s=%s  (first seen %s)\n", kind, key, a.Pending[k].Format("2006-01-02 15:04"))
			}
		}
		return nil
	case "approve":
		if *agent == "" {
			return fmt.Errorf("-agent is required")
		}
		var keys []string
		for _, arg := range fs.Args() {
			kind, key, ok := strings.Cut(arg, "=")
			if !ok {
				return fmt.Errorf("%q: name a behaviour as kind=key, as list prints it", arg)
			}
			keys = append(keys, baseline.Key(kind, key))
		}
		if len(keys) == 0 && !*all {
			return fmt.Errorf("name behaviours as kind=key arguments, or pass -all")
		}
		n := l.Approve(*tenant, *agent, keys...)
		if err := l.Save(*file); err != nil {
			return err
		}
		fmt.Printf("approved %d behaviours\n", n)
		return nil
	}
	return fmt.Errorf("unknown baseline command %q", args[0])
}
