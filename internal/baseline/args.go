// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

// SECURITY CONTEXT
// Entry Points  : argument values from agents; argument keys of older files
// Trust Boundary: raw values must not leave this package
// Data Sinks    : feature keys, which reach findings and the baseline file
// Auth Required : No
// Sensitive Data: Yes - raw argument values, in memory only; stored redacted
// Known Risks   : redaction is pattern based (see internal/redact)
// Created       : 2026-12-24

import (
	"encoding/binary"
	"regexp"
	"strings"
	"time"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/redact"
)

// Argument keys are "<tool> <name>=<value>". If redaction changed the value,
// the key ends with a fingerprint of the raw key: "note=[EMAIL]#h3fa9c1d2e4b7".
// So does the key of a value that itself ends like a fingerprint. Without its
// own fingerprint, an agent could copy one from a finding and pass a new value
// off as a known one. A stored key that ends like a fingerprint was therefore
// always given it here, never by an agent.
// A value that the length limit cuts inside a character has one too, because
// JSON cannot hold the bytes that are left of that character.
// The "h" keeps an all-digit fingerprint from looking like a number to redact.
const (
	printMark = "#h"
	// cutValue stands for a value from a version 1 file that may have been
	// cut at the length limit; see convertArg.
	cutValue = "[TRUNCATED]"
)

var printSuffix = regexp.MustCompile(printMark + `([0-9a-f]{12})$`)

// jsonText returns s as it reads back from JSON, where each invalid byte
// becomes U+FFFD. Cutting at a byte limit can split a character, and the key
// must be the same before and after Save and Load. Different bytes can give the
// same text, so values are never compared by it.
func jsonText(s string) string { return string([]rune(s)) }

// fingerprint identifies a raw argument key, "<tool> <name>=<value>", of one
// agent. Tenant and agent are included so that equal values cannot be linked
// between them. Each field follows its length, so no two field lists give the
// same input. The raw key is one field because a version 1 file holds it whole.
// Its bytes are used as they arrived, not as jsonText returns them.
func fingerprint(key *cryptosuite.FingerprintKey, tenant, agent, rawKey string) string {
	var b []byte
	for _, s := range []string{tenant, agent, rawKey} {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	return key.Fingerprint(b)
}

// argFeature describes one argument of a tool call.
func (l *Learner) argFeature(e *event.Event, name string) feature {
	prefix := e.ToolName + " " + name + "="
	raw, redacted := e.RawArgs[name]
	if !redacted {
		raw = e.Args[name]
	}
	rawKey := prefix + raw
	f := feature{kind: KindArg, key: prefix + jsonText(e.Args[name]), print: fingerprint(l.key, e.TenantID, e.AgentID, rawKey)}
	// [SECURE]: raw is already cut, so this also sees a value that ends like a
	// fingerprint only because of the cut.
	if jsonText(rawKey) == rawKey && !printSuffix.MatchString(rawKey) {
		f.plain = rawKey
	}
	if redacted || f.plain == "" {
		f.key += printMark + f.print
	}
	return f
}

// storedKey returns the key under which a behaviour is, or will be, stored.
// Raw values are compared by fingerprint, because the redacted text can
// differ for equal raw values: it may show text from beyond the limit. For the
// same reason an equal value may be stored without a fingerprint, under its
// plain key, if redaction did not change it that time.
func (a *Agent) storedKey(f feature) string {
	k := fkey(f.kind, f.key)
	if f.print == "" {
		return k
	}
	old, ok := a.prints[f.print]
	switch {
	case ok && strings.HasSuffix(old, "="+cutValue+printMark+f.print):
		// Seen again after an upgrade: now the full key is known.
		a.rename(old, k)
		delete(a.prints, f.print)
	case ok:
		return old
	case f.plain != "":
		if p := fkey(f.kind, f.plain); a.has(p) {
			return p
		}
	}
	if strings.HasSuffix(k, printMark+f.print) {
		if a.prints == nil {
			a.prints = map[string]string{}
		}
		a.prints[f.print] = k
	}
	return k
}

// has reports whether a behaviour is learned or pending.
func (a *Agent) has(k string) bool {
	_, pending := a.Pending[k]
	return pending || a.Features[k] > 0
}

func (a *Agent) rename(from, to string) {
	if n, ok := a.Features[from]; ok {
		delete(a.Features, from)
		a.Features[to] += n
	}
	if at, ok := a.Pending[from]; ok {
		delete(a.Pending, from)
		a.Pending[to] = at
	}
}

// indexPrints rebuilds prints from the stored keys, after convertArgs. It can
// trust the suffix: a value that ends like a fingerprint is stored with its own
// fingerprint after it.
func (a *Agent) indexPrints() {
	a.prints = map[string]string{}
	add := func(k string) {
		if kind, key := SplitKey(k); kind == KindArg {
			if m := printSuffix.FindStringSubmatch(key); m != nil {
				a.prints[m[1]] = k
			}
		}
	}
	for k := range a.Features {
		add(k)
	}
	for k := range a.Pending {
		add(k)
	}
}

// convertArgs replaces the raw argument keys of a version 1 file.
func (l *Learner) convertArgs(a *Agent) {
	features := make(map[string]int, len(a.Features))
	for k, n := range a.Features {
		features[l.convertArg(a, k)] += n
	}
	a.Features = features
	if a.Pending == nil {
		return
	}
	pending := make(map[string]time.Time, len(a.Pending))
	for k, at := range a.Pending {
		pending[l.convertArg(a, k)] = at
	}
	a.Pending = pending
}

// convertArg returns the current form of a version 1 feature key of agent a.
//
// A value at the length limit may have been cut, so half a secret can be at
// its end that no pattern matches, and the redacted form of the full value is
// unknown. Its text is dropped and only the fingerprint is kept; storedKey
// restores the text when the value is seen again.
//
// If the cut fell inside a character, the file has lost the bytes that were
// left of it. The fingerprint then matches no value, so the value alerts once
// more. Matching on the text that is left would hide other values.
func (l *Learner) convertArg(a *Agent, k string) string {
	kind, raw := SplitKey(k)
	name, val, ok := strings.Cut(raw, "=")
	if kind != KindArg || !ok {
		return k
	}
	red := cutValue
	if len(val) < event.MaxArgLen {
		if red = redact.Text(val); red == val && !printSuffix.MatchString(raw) {
			return k
		}
		if len(red) > event.MaxArgLen { // a placeholder can be longer than the value
			red = jsonText(red[:event.MaxArgLen])
		}
	}
	return fkey(kind, name+"="+red+printMark+fingerprint(l.key, a.TenantID, a.AgentID, raw))
}
