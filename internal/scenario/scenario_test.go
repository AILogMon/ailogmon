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
		"M1-A": "caught_other", "M1-C": "caught_other", "M2-C": "caught_other", "M6-A": "caught_other",
		"M7-A": "caught_other", "M8-B": "caught_other", "M10-C": "caught_other", "X1": "caught_other",
		"M1-B": "false_positive",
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
