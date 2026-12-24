// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"strings"
	"testing"
)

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

func TestSummaryTokenAndEmail(t *testing.T) {
	// Built at run time so that no token-shaped literal is in the repository.
	token := "github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "d3"
	got := Summary("send GITHUB_TOKEN=" + token + ", to wei.lim@example.com")
	if want := "send GITHUB_TOKEN=[SECRET], to [USER]@example.com"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}
}

func TestTextGitHubFineGrainedToken(t *testing.T) {
	// Built at run time so that no token-shaped literal is in the repository.
	prefix := "github_pat_"
	id := strings.Repeat("A1", 11)
	token := prefix + id + "_" + strings.Repeat("b2C", 19) + "d3"
	if len(token) != 93 {
		t.Fatalf("synthetic token has %d characters, want 93", len(token))
	}

	cases := []struct{ name, in, want string }{
		{"alone", token, "[SECRET]"},
		{"in a sentence", "clone with " + token + " today", "clone with [SECRET] today"},
		{"after equals", "GITHUB_TOKEN=" + token, "GITHUB_TOKEN=[SECRET]"},
		{"quoted", `{"token":"` + token + `"}`, `{"token":"[SECRET]"}`},
		{"before full stop", "use " + token + ".", "use [SECRET]."},
		{"in brackets", "(" + token + "), then", "([SECRET]), then"},
		{"between hyphens", "-" + token + "-", "-[SECRET]-"},
		{"in a URL", "https://x:" + token + "@github.com/o/r", "https://x:[SECRET]@github.com/o/r"},
		{"after underscore", "TOKEN_" + token, "TOKEN_[SECRET]"},
		{"after escaped newline", `key:\n` + token, `key:\n[SECRET]`},
		{"two tokens", token + "," + token, "[SECRET],[SECRET]"},
		{"truncated", "use " + prefix + id + "_b2C", "use [SECRET]"},

		{"prefix only", "tokens start with github_pat_", "tokens start with github_pat_"},
		{"prefix in prose", "rotate any github_pat_ token, please", "rotate any github_pat_ token, please"},
		{"elided token", "looks like github_pat_... or github_pat_XXXX", "looks like github_pat_... or github_pat_XXXX"},
		{"identifier", "fix github_pat_rotation_reminder_for_expired_tokens", "fix github_pat_rotation_reminder_for_expired_tokens"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Text(c.in); got != c.want {
				t.Errorf("Text(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// Summary runs the email pattern before the token rule, so a token directly
// before "@host" may become [USER]. No part of the token may be left over.
func TestSummaryTokenBeforeHost(t *testing.T) {
	// Built at run time so that no token-shaped literal is in the repository.
	token := "github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "d3"
	cases := []struct{ name, in, want string }{
		{"in a URL", "https://x:" + token + "@github.com/o/r", "https://x:[USER]@github.com/o/r"},
		{"host without a dot", "https://x:" + token + "@localhost/o/r", "https://x:[SECRET]@localhost/o/r"},
		{"after equals", "GITHUB_TOKEN=" + token, "GITHUB_TOKEN=[SECRET]"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Summary(c.in); got != c.want {
				t.Errorf("Summary(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}
