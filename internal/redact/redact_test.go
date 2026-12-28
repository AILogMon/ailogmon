// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package redact

import "testing"

func TestText(t *testing.T) {
	cases := map[string]string{
		"refund ticket 4471 for wei.lim@example.com":              "refund ticket 4471 for [EMAIL]",
		"customer S1234567D asked about card 4111 1111 1111 1111": "customer [NRIC] asked about card [CARD]",
		"call +65 9123 4567 today":                                "call [PHONE] today",
		"use key AKIAABCDEFGHIJKLMNOP":                            "use key [SECRET]",
		"account 0123456789":                                      "account [NUMBER]",
		"fix failing checkout tests in PR 212":                    "fix failing checkout tests in PR 212",
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSummaryKeepsDomain(t *testing.T) {
	got := Summary(`send to "mailto:wei.lim@gmail.com" by S1234567D`)
	if got != `send to "mailto:[USER]@gmail.com" by [NRIC]` {
		t.Fatal(got)
	}
}
