// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package redact

// SECURITY CONTEXT
// Entry Points  : redactMailto (untrusted mailto URIs from agents, often malformed)
// Trust Boundary: the result may be stored and shown; the input may not
// Data Sinks    : events, evidence hashes, findings, the baseline file
// Auth Required : No
// Sensitive Data: Yes - addresses, names and message text in the input
// Known Risks   : an address without "@" that looks like a domain is kept
// Created       : 2026-12-24

import (
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

const mailtoScheme = "mailto:"

// isMailto accepts the leading space that detection ignores too.
func isMailto(s string) bool {
	s = strings.TrimLeftFunc(s[:min(len(s), MaxURI)], unicode.IsSpace)
	return len(s) >= len(mailtoScheme) && strings.EqualFold(s[:len(mailtoScheme)], mailtoScheme)
}

// redactMailto rebuilds a mailto URI from what is needed as evidence, which is
// where it sends to: "mailto:[USER]@acme.sg?cc=[USER]@b.sg&subject=[TEXT]".
//
// [SECURE]: nothing is copied unless it is known to be a host or a short header
// name. The output reads back as the same parts, so it is stable.
func redactMailto(s string) string {
	s, marked := strings.CutSuffix(s, truncated)
	n := mailtoLimit(s)
	cut := n < len(s)
	s = s[:n]

	start := len(s) - len(strings.TrimLeftFunc(s, unicode.IsSpace)) + len(mailtoScheme)
	body := strings.TrimRightFunc(s[start:], unicode.IsSpace)
	space := s[start+len(body):]
	body, fragment, hasFragment := strings.Cut(body, "#")
	path, query, hasQuery := strings.Cut(body, "?")

	// The part that a cut goes through is not complete.
	var b strings.Builder
	b.WriteString(s[:start])
	b.WriteString(mailtoPath(path, cut && !hasQuery && !hasFragment))
	if hasQuery {
		sep := "?"
		headers := strings.Split(query, "&")
		for i, h := range headers {
			b.WriteString(sep + mailtoHeader(h, cut && !hasFragment && i == len(headers)-1))
			sep = "&"
		}
	}
	if hasFragment {
		b.WriteString("#" + hideText(fragment))
	}
	if !cut {
		b.WriteString(space)
	}
	if cut || marked {
		b.WriteString(truncated)
	}
	return b.String()
}

// mailtoLimit returns how much of s is looked at: MaxURI bytes, where a
// placeholder counts as one. What a placeholder stands for has at least one
// byte, so the output is never over the limit, no recipient has to be dropped
// from it to make room, and it is at most a few times MaxURI long.
func mailtoLimit(s string) int {
	i := 0
	for n := 0; n < MaxURI && i < len(s); n++ {
		if strings.HasPrefix(s[i:], "[USER]") || strings.HasPrefix(s[i:], "[TEXT]") {
			i += len("[USER]")
		} else {
			i++
		}
	}
	return i
}

// The depths below are how often detection decodes that part. The addresses
// must be split where detection splits them, or a host could get lost.

func mailtoPath(path string, cut bool) string {
	if rest, ok := strings.CutPrefix(path, "//"); ok {
		host, rest, slash := strings.Cut(rest, "/")
		if !slash {
			return "//" + addressList(host, 1, cut)
		}
		return "//" + addressList(host, 1, false) + "/" + addressList(rest, 2, cut)
	}
	if rest, ok := strings.CutPrefix(path, "/"); ok {
		return "/" + addressList(rest, 2, cut)
	}
	return addressList(path, 1, cut)
}

var headerName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

func mailtoHeader(h string, cut bool) string {
	name, value, ok := strings.Cut(h, "=")
	if !ok && cut {
		return ""
	}
	if !ok {
		if name, value, ok = strings.Cut(decodeText(h, maxDecode), "="); !ok {
			return hideText(h)
		}
	}
	name = decodeText(name, maxDecode)
	switch strings.ToLower(name) {
	case "to", "cc", "bcc":
		return name + "=" + addressList(strings.ReplaceAll(value, "+", " "), 2, cut)
	}
	if name != "" && (!headerName.MatchString(name) || Text(name) != name) {
		name = "[TEXT]"
	}
	return name + "=" + hideText(value)
}

func hideText(s string) string {
	if s == "" {
		return ""
	}
	return "[TEXT]"
}

func decodeText(s string, depth int) string {
	v := view{text: s}
	for range depth {
		v, _ = v.decode()
	}
	return v.text
}

// addressList redacts a list of addresses that is encoded depth times. If it
// is cut, only what is before the last separator is used.
func addressList(s string, depth int, cut bool) string {
	s = decodeText(s, depth)
	end := ""
	if cut {
		n := lastSeparator(s)
		if n < 0 {
			return ""
		}
		s, end = s[:n], s[n:n+1]
	}
	// Detection uses the same parser, so this finds the same hosts.
	if list, err := mail.ParseAddressList(s); err == nil && len(list) > 0 {
		out := make([]string, len(list))
		for i, a := range list {
			out[i], _ = redactAddress(a.Address)
		}
		return strings.Join(out, ",") + end
	}
	return looseList(s, maxDecode-depth) + end
}

var spaceAroundAt = regexp.MustCompile(`\s*@\s*`)

// looseList redacts a list that is not valid, and can be decoded depth times
// more. Detection takes no host from it, but it still shows what was tried.
func looseList(s string, depth int) string {
	s = spaceAroundAt.ReplaceAllString(withoutQuoted(s), "@")
	var b strings.Builder
	for {
		n := strings.IndexAny(s, ",;")
		if n < 0 {
			b.WriteString(looseAddress(s, depth))
			return b.String()
		}
		b.WriteString(looseAddress(s[:n], depth))
		b.WriteByte(s[n])
		s = s[n+1:]
	}
}

func looseAddress(s string, depth int) string {
	s = strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == '<' || r == '>' })
	if s == "" {
		return ""
	}
	last := strings.LastIndexByte(s, '@')
	if last < 0 {
		if more := decodeText(s, 1); more != s && depth > 0 {
			return looseList(more, depth-1)
		}
		if host := hostName(s); isDomain(s) {
			return host
		}
		return "[USER]"
	}
	// Several addresses can be in one, as in "a@b.sg?cc=c@d.sg". But an "@"
	// can also be in a user name, so all but the last must be before a domain.
	var out []string
	pos := 0
	for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("<>?&#", r) }) {
		pos += strings.Index(s[pos:], part) + len(part)
		if !strings.Contains(part, "@") {
			continue
		}
		if a, host := redactAddress(part); pos > last || isDomain(host) {
			out = append(out, a)
		}
	}
	return strings.Join(out, ",")
}

// redactAddress keeps the host of an address with an "@".
func redactAddress(s string) (redacted, host string) {
	at := strings.LastIndexByte(s, '@')
	host = hostName(s[at+1:])
	switch {
	case host == "":
		return "[USER]", ""
	case at == 0:
		return "@" + host, host
	}
	return "[USER]@" + host, host
}

var (
	hostText  = regexp.MustCompile(`^(?:\[(?:SECRET|CARD|NRIC|PHONE|NUMBER)\]|[0-9A-Za-z._-]|[^\x00-\x{9f}\pZ\x{FFFD}])+`)
	domainEnd = regexp.MustCompile(`[^.]\.(?:\pL[\pL\pM]+|(?i:xn--[0-9a-z-]+))\.?$`)
)

// hostName returns the host name or address literal at the start of s. A key
// or number in a name is redacted.
func hostName(s string) string {
	s = decodeText(s, maxDecode)
	if n := strings.IndexByte(s, ']'); n > 0 && s[0] == '[' {
		ip := strings.TrimPrefix(s[1:n], "IPv6:")
		if a, err := netip.ParseAddr(ip); err == nil && a.Zone() == "" {
			return s[:n+1]
		}
	}
	s = hostText.FindString(s)
	if len(s) < 8 {
		return s // too short for any rule
	}
	for range maxPasses {
		next := Text(s)
		if next == s {
			return s
		}
		s = next // one replacement can uncover another
	}
	return "[SECRET]"
}

// isDomain reports whether all of s is a host that cannot be a plain word.
func isDomain(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() || strings.HasPrefix(s, "[") {
		return hostName(s) == s
	}
	return s != "" && hostText.FindString(s) == s && domainEnd.MatchString(s)
}

// quotedEnd returns where the quoted text or comment at s[from] ends, or -1.
func quotedEnd(s string, from int) int {
	depth := 0
	for i := from; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case s[from] == '"' && c == '"' && i > from:
			return i + 1
		case s[from] == '(' && c == '(':
			depth++
		case s[from] == '(' && c == ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// lastSeparator returns the index of the last separator outside quoted text and
// comments, or -1. Quoted text without an end is one that was cut.
func lastSeparator(s string) int {
	last := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ',', ';':
			last = i
		case '"', '(':
			end := quotedEnd(s, i)
			if end < 0 {
				return last
			}
			i = end - 1
		}
	}
	return last
}

// withoutQuoted replaces quoted text and comments, because an "@" or a
// separator in them means nothing. A quote without an end is not one.
func withoutQuoted(s string) string {
	var b strings.Builder
	open := "" // the quotes that have no end; looking again would be slow
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c != '"' && c != '(') || strings.IndexByte(open, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		end := quotedEnd(s, i)
		switch {
		case end < 0:
			open += string(c)
			b.WriteByte(c)
			continue
		case c == '"':
			b.WriteByte('x')
		default:
			b.WriteByte(' ')
		}
		i = end - 1
	}
	return b.String()
}
