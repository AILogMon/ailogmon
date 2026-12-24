// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package redact

// SECURITY CONTEXT
// Entry Points  : URI (untrusted text from agents, often malformed)
// Trust Boundary: the result may be stored and shown; the input may not
// Data Sinks    : events, evidence hashes, findings, the baseline file
// Auth Required : No
// Sensitive Data: Yes - credentials and personal data in the input
// Known Risks   : pattern based; a secret under an unknown name can remain
// Created       : 2026-12-24

import (
	"regexp"
	"strings"
)

const (
	// maxDecode is how many layers of percent-encoding are looked through.
	maxDecode = 3
	// maxPasses bounds the work on text that keeps changing.
	maxPasses = 8
)

// URI redacts a resource URI for storage and output. Like Summary, it keeps
// the domain of an email address. It also removes the userinfo of a URL, the
// values of credential parameters in the query and fragment, and the secret of
// a Slack webhook, and it finds all of these behind percent-encoding.
//
// It works on the text, because a malformed URI can hold secrets too. Whatever
// it does not redact stays as it is, byte for byte. The result must not be used
// for decisions: it can name another destination than the original.
func URI(s string) string {
	for range maxPasses {
		// One replacement can uncover another, so repeat until nothing
		// changes. That also makes URI(URI(s)) == URI(s).
		next := uriPass(s)
		if next == s {
			return s
		}
		s = next
	}
	return "[REDACTED]" // [SECURE]: fail closed
}

func uriPass(s string) string {
	for depth := 0; depth <= maxDecode; depth++ {
		v, ok := viewOf(s, depth)
		if !ok {
			break // nothing is encoded this deep
		}
		for _, find := range uriFinders {
			if edits := find(v.text); len(edits) > 0 {
				s = v.apply(s, edits)
				if v, ok = viewOf(s, depth); !ok {
					break
				}
			}
		}
	}
	return s
}

// view is a text after some rounds of percent-decoding.
type view struct {
	text string
	// at[i] is where byte i of text starts in the original, and at[len(text)]
	// is the length of the original. It is nil if nothing was decoded.
	at []int
}

// edit replaces text[from:to] of a view. Edits are in order and do not overlap.
type edit struct {
	from, to int
	with     string
}

// viewOf decodes s depth times. ok is false if the last round changes nothing.
func viewOf(s string, depth int) (v view, ok bool) {
	v.text = s
	for range depth {
		if v, ok = v.decode(); !ok {
			return v, false
		}
	}
	return v, true
}

// decode undoes one layer of percent-encoding. Malformed escapes stay.
func (v view) decode() (view, bool) {
	s := v.text
	if first := strings.IndexByte(s, '%'); first < 0 || len(s)-first < 3 {
		return v, false
	}
	text, at := make([]byte, 0, len(s)), make([]int, 0, len(s)+1)
	for i := 0; i < len(s); {
		at = append(at, v.pos(i))
		if s[i] == '%' && i+2 < len(s) {
			hi, lo := unhex(s[i+1]), unhex(s[i+2])
			if hi >= 0 && lo >= 0 {
				text = append(text, byte(hi<<4|lo))
				i += 3
				continue
			}
		}
		text = append(text, s[i])
		i++
	}
	if len(text) == len(s) {
		return v, false
	}
	return view{text: string(text), at: append(at, v.pos(len(s)))}, true
}

func (v view) pos(i int) int {
	if v.at == nil {
		return i
	}
	return v.at[i]
}

func unhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// apply makes the edits in s, the original of the view.
func (v view) apply(s string, edits []edit) string {
	var b strings.Builder
	done := 0
	for _, e := range edits {
		b.WriteString(s[done:v.pos(e.from)])
		b.WriteString(e.with)
		done = v.pos(e.to)
	}
	b.WriteString(s[done:])
	return b.String()
}

// uriFinders look for one kind of value each. The structural ones come first,
// because they know where a value ends; the rest are what Summary does.
var uriFinders = func() []func(string) []edit {
	out := []func(string) []edit{findRecipients, findUserinfo, findParams, findSlackHook, func(s string) []edit {
		var out []edit
		for _, m := range email.FindAllStringIndex(s, -1) {
			out = append(out, edit{m[0], m[0] + strings.LastIndexByte(s[m[0]:m[1]], '@'), "[USER]"})
		}
		return out
	}}
	for _, r := range rules {
		out = append(out, func(s string) []edit {
			var out []edit
			for _, m := range r.re.FindAllStringIndex(s, -1) {
				out = append(out, edit{m[0], m[1], r.with})
			}
			return out
		})
	}
	return out
}()

var (
	mailtoStart = regexp.MustCompile(`(?i)^\s*mailto:`)
	// Everything before the "@" of a recipient: also names, quoted text and
	// addresses at a host without a dot, which the email pattern misses.
	pathRecipient  = regexp.MustCompile(`(?:"[^"]*"|[^"@,;])+@`)
	queryRecipient = regexp.MustCompile(`(?:"[^"]*"|[^"@,;?&#=])+@`)
)

// findRecipients finds the user part of every address in a mailto URI.
func findRecipients(s string) []edit {
	m := mailtoStart.FindStringIndex(s)
	if m == nil {
		return nil
	}
	query := queryStart(s)
	var out []edit
	for _, part := range []struct {
		from, to int
		re       *regexp.Regexp
	}{{m[1], query, pathRecipient}, {query, len(s), queryRecipient}} {
		for _, a := range part.re.FindAllStringIndex(s[part.from:part.to], -1) {
			out = append(out, edit{part.from + a[0], part.from + a[1] - 1, "[USER]"})
		}
	}
	return out
}

func queryStart(s string) int {
	if i := strings.IndexByte(s, '?'); i >= 0 {
		return i
	}
	return len(s)
}

// authorityStart also accepts a missing or an extra slash at the start of the
// text, and a URL inside a URL.
var authorityStart = regexp.MustCompile(`^\s*(?:[A-Za-z][A-Za-z0-9+.-]*:/*|//+)|://+`)

// findUserinfo finds "user:password" or a lone token before "@host".
func findUserinfo(s string) []edit {
	mailto := mailtoStart.MatchString(s)
	lastAt := strings.LastIndexByte(s, '@')
	var out []edit
	done := 0
	for _, m := range authorityStart.FindAllStringIndex(s, -1) {
		from := m[1]
		if from > lastAt {
			break // also keeps the search for "@" below linear
		}
		if from < done || (mailto && m[0] == 0) {
			continue
		}
		end := "/?#"
		if m[0] > 0 {
			end += "&" // inside another URL's query
		}
		authority := s[from:]
		if i := strings.IndexAny(authority, end); i >= 0 {
			authority = authority[:i]
		}
		at := strings.LastIndexByte(authority, '@')
		if at < 0 && strings.HasSuffix(s[:from], "://") && !validPort(authority) {
			// Not a port, so a password with an unescaped "/", "?" or "#".
			at = strings.IndexByte(s[from:], '@')
		}
		if at >= 0 {
			out = append(out, edit{from, from + at, "[USER]"})
			done = from + at
		}
	}
	return out
}

// validPort reports whether what follows the last colon can be a port.
func validPort(authority string) bool {
	host := authority[strings.LastIndexByte(authority, ']')+1:]
	i := strings.LastIndexByte(host, ':')
	return i < 0 || strings.Trim(host[i+1:], "0123456789") == ""
}

// Parameter names, in lower case and without punctuation.
var (
	secretNames = map[string]bool{
		"key": true, "sig": true, "code": true, "auth": true, "authorization": true, "pwd": true, "pass": true,
		"session": true, "sessionid": true, "sessid": true, "jsessionid": true, "phpsessid": true, "sid": true,
	}
	// These also cover names such as client_secret and X-Amz-Security-Token.
	secretSuffixes = []string{"token", "secret", "password", "passwd", "passphrase", "signature",
		"credential", "credentials", "apikey", "accesskey", "secretkey", "privatekey"}
)

// findParams finds the values of credential parameters. A name can follow any
// separator, so that nested URLs and "#/route?token=" are covered.
func findParams(s string) []edit {
	i := 0
	if mailtoStart.MatchString(s) {
		i = queryStart(s) // ";" separates recipients before that
	}
	var out []edit
	for i < len(s) {
		sep := strings.IndexAny(s[i:], "?&#;")
		if sep < 0 {
			break
		}
		i += sep + 1
		n := strings.IndexAny(s[i:], "=?&#;")
		if n < 0 {
			break
		}
		name := s[i : i+n]
		i += n
		if s[i] != '=' || !secretName(name) {
			continue
		}
		i++
		end := len(s)
		if n := strings.IndexAny(s[i:], "&#"); n >= 0 {
			end = i + n
		}
		if end > i {
			out = append(out, edit{i, end, "[SECRET]"})
		}
		i = end
	}
	return out
}

func secretName(name string) bool {
	v := view{text: name}
	for range maxDecode {
		v, _ = v.decode()
	}
	name = strings.Map(func(r rune) rune {
		switch {
		case 'A' <= r && r <= 'Z':
			return r + 'a' - 'A'
		case 'a' <= r && r <= 'z', '0' <= r && r <= '9':
			return r
		}
		return -1
	}, v.text)
	name = strings.TrimRight(name, "0123456789") // token[0]
	if secretNames[name] {
		return true
	}
	for _, suffix := range secretSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

var slackHook = regexp.MustCompile(`(?i)hooks\.slack\.com\.?(?::\d*)?/+services/+([^?#&]+)`)

// slackIDs are the team and webhook IDs, which are kept: T<team>/B<webhook>/.
var slackIDs = regexp.MustCompile(`^T[A-Z0-9]+(?:/+|$)(?:B[A-Z0-9]+(?:/+|$))?`)

func findSlackHook(s string) []edit {
	var out []edit
	for _, m := range slackHook.FindAllStringSubmatchIndex(s, -1) {
		from, to := m[2], m[3]
		if from += len(slackIDs.FindString(s[from:to])); from < to {
			out = append(out, edit{from, to, "[SECRET]"})
		}
	}
	return out
}
