// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package redact removes personal data and secrets from free text before it
// is stored, such as an agent's stated objective. It is pattern based and
// errs toward removing too much. It is not a substitute for keeping content
// capture off when it is not needed.
package redact

import (
	"regexp"
	"strings"
)

type rule struct {
	re   *regexp.Regexp
	with string
	// needs lists characters of which every match has at least one. Most texts
	// have none, and looking for them is much faster than the expression.
	needs string
}

func (r rule) canMatch(s string) bool { return strings.ContainsAny(s, r.needs) }

// email is named because Summary also uses it on its own.
var email = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)

const digits = "0123456789"

// Order matters: secrets and cards before generic numbers.
var rules = []rule{
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "[SECRET]", "A"},
	{regexp.MustCompile(`\b(sk|pk|rk|xox[abpr])-[A-Za-z0-9_-]{16,}\b`), "[SECRET]", "-"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`), "[SECRET]", "_"},
	// GitHub fine-grained token: 22 alphanumerics, "_", 59 alphanumerics. The
	// tail is loose so truncated or longer tokens go too. There is no leading \b
	// because the token may follow a word character, as in "TOKEN_github_pat_...".
	{regexp.MustCompile(`github_pat_[A-Za-z0-9]{22}[A-Za-z0-9_]*`), "[SECRET]", "_"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), "[SECRET]", "."},
	{email, "[EMAIL]", "@"},
	{regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), "[CARD]", digits},
	{regexp.MustCompile(`(?i)\b[STFGM]\d{7}[A-Z]\b`), "[NRIC]", digits},
	{regexp.MustCompile(`\+\d{1,3}[ -]?\d{4}[ -]?\d{4}\b|\b\d{4}[ -]\d{4}\b`), "[PHONE]", digits},
	{regexp.MustCompile(`\b\d{8,}\b`), "[NUMBER]", digits},
}

// Text returns s with personal data and secrets replaced by placeholders.
func Text(s string) string {
	for _, r := range rules {
		if r.canMatch(s) {
			s = r.re.ReplaceAllString(s, r.with)
		}
	}
	return s
}

// Summary redacts text meant for findings and SIEMs: like Text, but an
// email address keeps its domain ("[USER]@acme.sg"), because the domain is
// what an egress decision is about.
func Summary(s string) string {
	s = email.ReplaceAllStringFunc(s, func(m string) string {
		at := strings.LastIndex(m, "@")
		return "[USER]" + m[at:]
	})
	return Text(s)
}
