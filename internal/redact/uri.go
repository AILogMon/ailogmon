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
	// MaxURI is the longest result of URI, in bytes, and all that it looks at.
	MaxURI = 8 << 10
	// maxDecode is how many layers of percent-encoding are looked through.
	maxDecode = 3
	// maxPasses bounds the work on text that keeps changing.
	maxPasses = 8

	truncated = "[TRUNCATED]"
)

// URI redacts a resource URI for storage and output. Like Summary, it keeps
// the domain of an email address. It also removes the userinfo of a URL, the
// values of credential parameters in the query and fragment, and the secret of
// a Slack webhook, and it finds all of these behind percent-encoding.
//
// It works on the text, because a malformed URI can hold secrets too. Whatever
// it does not redact stays as it is, byte for byte, except that a URI longer
// than MaxURI is cut and ends with "[TRUNCATED]". The result must not be used
// for decisions: it can name another destination than the original.
func URI(s string) string {
	s = cutURI(s)
	for range maxPasses {
		// One replacement can uncover another, or make the text too long, so
		// repeat until nothing changes. That also makes URI(URI(s)) == URI(s).
		next := cutURI(uriPass(s))
		if next == s {
			return s
		}
		s = next
	}
	return "[REDACTED]" // [SECURE]: fail closed
}

// uriSeparator is where a long URI can be cut: no token that a rule looks for
// contains one, so none is cut in half.
var uriSeparator = regexp.MustCompile(`(?i)[/?&#,;]|%(?:25)*(?:2f|3f|26|23|2c|3b)`)

// cutURI cuts a long URI after a separator and marks the cut.
func cutURI(s string) string {
	if len(s) <= MaxURI {
		return s
	}
	s = s[:MaxURI-len(truncated)]
	end := 0
	if seps := uriSeparator.FindAllStringIndex(s, -1); len(seps) > 0 {
		end = seps[len(seps)-1][1]
	}
	return s[:end] + truncated
}

func uriPass(s string) string {
	// [SECURE]: the "@" that marks a user name or password, or the end of a
	// quoted name, may be in the part that was cut off. So take them as present.
	s, cut := strings.CutSuffix(s, truncated)
	if cut {
		s += `"@`
	}

	// Addresses are looked for in the most decoded text. In any other, an
	// encoded separator looks like a part of the user name, and the domain
	// before it would be lost.
	v := decodeAll(s)
	mailto := mailtoStart.MatchString(v.text)
	if mailto {
		s = v.apply(s, findRecipients(v.text))
		v = decodeAll(s)
	}
	s = v.apply(s, v.findEmails())

	for depth := 0; depth <= maxDecode; depth++ {
		v, ok := viewOf(s, depth)
		if !ok {
			break // nothing is encoded this deep
		}
		for _, find := range uriFinders {
			if edits := find(v.text); len(edits) > 0 {
				if mailto {
					keepDomains(v.text, edits)
				}
				s = v.apply(s, edits)
				if v, ok = viewOf(s, depth); !ok {
					break
				}
			}
		}
	}

	if cut {
		s = strings.TrimSuffix(strings.TrimSuffix(s, "@"), `"`) + truncated
	}
	return s
}

var anyAt = regexp.MustCompile(`@|%(?:25)*40`)

// keepDomains ends each edit at the first "@", because in a mailto URI every
// "@" can be followed by a destination.
func keepDomains(s string, edits []edit) {
	for i, e := range edits {
		if m := anyAt.FindStringIndex(s[e.from:e.to]); m != nil {
			edits[i].to = e.from + m[0]
		}
	}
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

// decodeAll decodes s as far as is supported.
func decodeAll(s string) view {
	v := view{text: s}
	for range maxDecode {
		v, _ = v.decode()
	}
	return v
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
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				text = append(text, hi<<4|lo)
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

// encoded reports whether byte i of the text was percent-encoded.
func (v view) encoded(i int) bool { return v.pos(i+1)-v.pos(i) > 1 }

func unhex(c byte) (n byte, ok bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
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
	out := []func(string) []edit{findUserinfo, findParams, findSlackHook}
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
	// The same leading space that strings.TrimSpace removes.
	mailtoStart = regexp.MustCompile(`(?i)^[\s\v\x{85}\pZ]*mailto:`)
	// Everything before the "@" of a recipient: also names, quoted text and
	// addresses at a host without a dot, which findEmails misses. The host is
	// part of the match, so that the next match cannot start in it.
	pathRecipient  = regexp.MustCompile(`(?:"[^"@]*"|[^@,;])*@` + recipientHost)
	queryRecipient = regexp.MustCompile(`(?:"[^"@]*"|[^@,;?&#=])*@` + recipientHost)
)

const recipientHost = `\s*[^\s"@,;:?&#=()<>]*`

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
			from, to := part.from+a[0], part.from+a[1]
			if at := from + strings.LastIndexByte(s[from:to], '@'); at > from {
				out = append(out, edit{from, at, "[USER]"})
			}
		}
	}
	return out
}

// emailHost has no \b at its end, unlike email: what follows can be encoded.
var emailHost = regexp.MustCompile(`(?i)@[A-Z0-9.-]+\.[A-Z]{2,}`)

// findEmails finds the user part of email addresses in the most decoded view.
// An encoded character belongs to it unless it is a separator.
func (v view) findEmails() []edit {
	var out []edit
	done := 0
	for _, m := range emailHost.FindAllStringIndex(v.text, -1) {
		from := m[0]
		for from > done && (emailByte(v.text[from-1]) || v.encoded(from-1) && strings.IndexByte("@,;/?&#=", v.text[from-1]) < 0) {
			from--
		}
		// An encoded separator right before the "@" is marked too, or Summary
		// would take it and all before it for a user name.
		if from < m[0] || from > done && v.encoded(from-1) {
			out = append(out, edit{from, m[0], "[USER]"})
		}
		done = m[1]
	}
	return out
}

func emailByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c >= 0x80 || strings.IndexByte("._%+-", c) >= 0
}

func queryStart(s string) int {
	if i := strings.IndexByte(s, '?'); i >= 0 {
		return i
	}
	return len(s)
}

// authorityStart also accepts a missing or an extra slash at the start of the
// text, and a URL inside a URL. Browsers read "\" as "/", so the host ends there,
// but other clients take what follows for userinfo.
var authorityStart = regexp.MustCompile(`^\s*(?:[A-Za-z][A-Za-z0-9+.-]*:/*|//+)|://+|\\+`)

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
		end := `/?#\`
		if m[0] > 0 {
			end += "&" // inside another URL's query
		}
		authority := s[from:]
		if i := strings.IndexAny(authority, end); i >= 0 {
			authority = authority[:i]
		}
		at := strings.LastIndexByte(authority, '@')
		if at < 0 && (strings.HasSuffix(s[:from], "://") || s[from-1] == '\\') && !validPort(authority) {
			// Not a port, so a password with an unescaped "/", "?" or "#".
			at = strings.IndexByte(s[from:], '@')
		}
		if at > 0 {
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
	name = strings.Map(func(r rune) rune {
		switch {
		case 'A' <= r && r <= 'Z':
			return r + 'a' - 'A'
		case 'a' <= r && r <= 'z', '0' <= r && r <= '9':
			return r
		}
		return -1
	}, decodeAll(name).text)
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
