// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AILogMon/ailogmon/internal/baseline"
	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/redact"
)

// baselineCmd lists learned baselines and approves pending behaviour.
// Stop `ailogmon serve` first: it rewrites the file every minute.
//
//	ailogmon baseline list -baseline-file baseline.json
//	ailogmon baseline approve -baseline-file baseline.json -tenant acme -agent A -by NAME -reason WHY "action=db.query delete"
func baselineCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ailogmon baseline list|approve [flags]")
	}
	fs := flag.NewFlagSet("baseline "+args[0], flag.ExitOnError)
	file := fs.String("baseline-file", "baseline.json", "baseline file written by serve or import")
	tenant := fs.String("tenant", "default", "tenant ID")
	agent := fs.String("agent", "", "agent ID (approve)")
	all := fs.Bool("all", false, "approve every pending behaviour of the agent")
	by := fs.String("by", "", "your name or address, for the decision log (approve)")
	reason := fs.String("reason", "", "why you approve, for the decision log (approve)")
	decisionLog := fs.String("decision-log", "", "file that records the approval; default <baseline-file>"+decisionSuffix)
	signingKey := fs.String("signing-key", "", "private key file (see ailogmon keygen) that signs the decision")
	_ = fs.Parse(args[1:])

	l := baseline.New(nil)
	if _, err := os.Stat(*file); err != nil {
		return err
	}
	switch args[0] {
	case "list":
		if err := l.Load(*file); err != nil {
			return err
		}
		for _, a := range l.Agents() {
			state := "learning"
			if a.Active() {
				state = "active since " + a.ActiveFrom.Format("2006-01-02")
			}
			fmt.Printf("%s  %s  %s, %d sessions, %d behaviours, %d pending\n", printable(a.TenantID), printable(a.AgentID), state, a.Sessions, len(a.Features), len(a.Pending))
			keys := make([]string, 0, len(a.Pending))
			for k := range a.Pending {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("    pending %s  (first seen %s)\n", printable(item(k)), a.Pending[k].Format("2006-01-02 15:04"))
			}
		}
		return nil
	case "approve":
		// [SECURE]: flags end at the first behaviour. A later one, such as
		// -signing-key=FILE, must not be lost.
		for _, arg := range fs.Args() {
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("%q: put all flags before the first behaviour", arg)
			}
		}
		if *agent == "" {
			return fmt.Errorf("-agent is required")
		}
		if err := errors.Join(checkText("-by", *by, maxBy), checkText("-reason", *reason, maxReason)); err != nil {
			return err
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
		var signer cryptosuite.Signer
		if *signingKey != "" {
			var err error
			if signer, err = readSigner(*signingKey); err != nil {
				return err
			}
		}
		// [SECURE]: the lock is taken before the file is read, so of two
		// approvals at once none is lost, whatever their decision logs are.
		lock, err := evidence.Lock(*file)
		if err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
		defer lock.Close()
		if *decisionLog == "" {
			*decisionLog = *file + decisionSuffix
		}
		decisions, err := evidence.OpenDecisionLog(*decisionLog, signer)
		if err != nil {
			return err
		}
		defer decisions.Close()
		if err := l.Load(*file); err != nil {
			return err
		}
		if missing := notPending(l, *tenant, *agent, keys); len(missing) > 0 {
			return fmt.Errorf("nothing approved: not pending for tenant %q agent %q: %s", *tenant, *agent, strings.Join(missing, ", "))
		}
		approved := l.Approve(*tenant, *agent, keys...)
		if len(approved) > 0 {
			for i, k := range approved {
				approved[i] = item(k)
			}
			// The decision is on disk before the baseline changes.
			if err := decisions.Append(evidence.Decision{Time: time.Now().UTC(), TenantID: *tenant, AgentID: *agent,
				Action: evidence.ActionBaselineApprove, Items: approved, By: *by, OSAccount: osAccount(), Reason: redact.Text(*reason)}); err != nil {
				return err
			}
			if err := l.Save(*file); err != nil {
				return fmt.Errorf("the decision is recorded, but the baseline was not saved: run the command again: %w", err)
			}
		}
		fmt.Printf("approved %d behaviours\n", len(approved))
		return nil
	}
	return fmt.Errorf("unknown baseline command %q", args[0])
}

// notPending returns the keys that the agent has not pending, quoted.
func notPending(l *baseline.Learner, tenant, agent string, keys []string) []string {
	var pending map[string]time.Time
	for _, a := range l.Agents() {
		if a.TenantID == tenant && a.AgentID == agent {
			pending = a.Pending
		}
	}
	var out []string
	for _, k := range keys {
		if _, ok := pending[k]; !ok {
			out = append(out, strconv.Quote(item(k)))
		}
	}
	return out
}

// item is a stored key as list shows it and approve takes it.
func item(k string) string {
	kind, key := baseline.SplitKey(k)
	return kind + "=" + key
}
