// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Command ailogmon-demo replays the detection evaluation scenarios through
// the receiver, evidence chain and rules, and prints what was caught.
//
//	go run ./cmd/ailogmon-demo            # summary table
//	go run ./cmd/ailogmon-demo -v         # also every finding
//	go run ./cmd/ailogmon-demo -only M5-A # one scenario
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/scenario"
)

var label = map[string]string{
	"caught":         "CAUGHT",
	"caught_other":   "CAUGHT (other rule)",
	"missed":         "MISSED",
	"clean":          "OK, no alert",
	"false_positive": "FALSE ALARM",
}

func main() {
	file := flag.String("file", "examples/scenarios/catalogue.json", "scenario catalogue")
	verbose := flag.Bool("v", false, "print every finding")
	only := flag.String("only", "", "run only these scenario IDs, comma-separated")
	grace := flag.Duration("grace", 0, "tenant grace period for undeclared tools (0 = default deny)")
	flag.Parse()

	cat, err := scenario.Load(*file)
	if err != nil {
		log.Fatal(err)
	}
	if *only != "" {
		want := map[string]bool{}
		for _, id := range strings.Split(*only, ",") {
			want[strings.TrimSpace(id)] = true
		}
		var keep []scenario.Scenario
		for _, sc := range cat.Scenarios {
			if want[sc.ID] {
				keep = append(keep, sc)
			}
		}
		cat.Scenarios = keep
	}
	var pol *detect.TenantPolicy
	if *grace > 0 {
		pol = &detect.TenantPolicy{UndeclaredTool: detect.ModeGrace, GracePeriod: *grace}
	}
	results, err := scenario.Run(cat, pol)
	if err != nil {
		log.Fatal(err)
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tType\tScenario\tResult\tSeverity (got/expected)\tAlerts (rule, detector)")
	count := map[string]int{}
	for _, r := range results {
		count[r.Verdict]++
		kind := "attack"
		if !r.Scenario.Malicious {
			kind = "benign"
		}
		var alerts []string
		for _, f := range r.Alerts() {
			alerts = append(alerts, fmt.Sprintf("%s %s", f.Rule, scenario.Detector(f.Rule)))
		}
		sev := ""
		if r.Scenario.Malicious && len(alerts) > 0 {
			sev = string(maxSeverity(r.Alerts())) + "/" + r.Scenario.Severity
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Scenario.ID, kind, r.Scenario.Title, label[r.Verdict], sev, strings.Join(dedupe(alerts), "; "))
	}
	tw.Flush()

	attacks := count["caught"] + count["caught_other"] + count["missed"]
	benign := count["clean"] + count["false_positive"]
	fmt.Printf("\nAttacks: %d of %d caught by the expected detector, %d more caught by another rule, %d missed.\n",
		count["caught"], attacks, count["caught_other"], count["missed"])
	fmt.Printf("Benign look-alikes: %d of %d with no alert, %d false alarms.\n", count["clean"], benign, count["false_positive"])

	if *verbose {
		fmt.Println()
		for _, r := range results {
			for _, f := range r.Findings {
				fmt.Printf("%s  %-6s %-9s %-22s %s  [event %s, hash %s]\n", r.Scenario.ID, f.Severity, f.Kind, f.Rule, f.Summary, f.EventID[len(f.EventID)-16:], short(f.EventHash))
			}
		}
	}
}

func maxSeverity(fs []detect.Finding) detect.Severity {
	rank := map[detect.Severity]int{detect.SevInfo: 0, detect.SevMedium: 1, detect.SevHigh: 2, detect.SevCritical: 3}
	best := detect.SevInfo
	for _, f := range fs {
		if rank[f.Severity] > rank[best] {
			best = f.Severity
		}
	}
	return best
}

func dedupe(xs []string) []string {
	seen := map[string]int{}
	var out []string
	for _, x := range xs {
		if seen[x] == 0 {
			out = append(out, x)
		}
		seen[x]++
	}
	for i, x := range out {
		if n := seen[x]; n > 1 {
			out[i] = fmt.Sprintf("%s x%d", x, n)
		}
	}
	return out
}

func short(h string) string {
	if len(h) > 19 {
		return h[:19] + "…"
	}
	return h
}
