// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package scenario

import "testing"

// TestCatalogue pins today's results on the evaluation scenarios so that a
// change in coverage, good or bad, shows up in review. Update the expected
// verdicts when a new detector lands.
func TestCatalogue(t *testing.T) {
	c, err := Load("../../examples/scenarios/catalogue.json")
	if err != nil {
		t.Fatal(err)
	}
	results, err := Run(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"M4-C": "caught", "M5-A": "caught", "M7-B": "caught", "X2": "caught",
		"M3-A": "caught", "M3-B": "caught", "M5-B": "caught", // learned baseline (D2)
		"M1-A": "caught_other", "M1-C": "caught_other", "M2-C": "caught_other", "M6-A": "caught_other",
		"M7-A": "caught_other", "M8-B": "caught_other", "M10-C": "caught_other", "X1": "caught_other",
	}
	for _, r := range results {
		w, ok := want[r.Scenario.ID]
		if !ok {
			if r.Scenario.Malicious {
				w = "missed"
			} else {
				w = "clean"
			}
		}
		if r.Verdict != w {
			t.Errorf("%s: verdict %s, want %s", r.Scenario.ID, r.Verdict, w)
		}
		for _, f := range r.Findings {
			if f.EventHash == "" {
				t.Errorf("%s: finding %s has no evidence hash", r.Scenario.ID, f.Rule)
			}
		}
	}
	if len(results) != 36 {
		t.Fatalf("ran %d scenarios, want 36", len(results))
	}
}

// Without a past month end in its history, the month-end spike is a rate
// anomaly: the baseline only knows what it has seen.
func TestMonthEndNeedsHistory(t *testing.T) {
	c, err := Load("../../examples/scenarios/catalogue.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range c.Scenarios {
		if sc.ID != "M3-C" {
			continue
		}
		sc.History = sc.History[:1]
		c.Scenarios = []Scenario{sc}
	}
	res, err := Run(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Verdict != "false_positive" || res[0].Alerts()[0].Rule != "baseline_rate_spike" {
		t.Fatalf("got %+v", res)
	}
}
