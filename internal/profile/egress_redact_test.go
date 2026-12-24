// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/AILogMon/ailogmon/internal/redact"
)

var domain = regexp.MustCompile(`^[a-z0-9.-]+`)

func decoded(s string) string {
	for range 4 {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if i+2 < len(s) {
				if d, err := url.PathUnescape(s[i : i+3]); err == nil && len(d) == 1 {
					b.WriteString(d)
					i += 2
					continue
				}
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	return strings.ToLower(s)
}

// Redaction must not hide who a mail goes to: every host that the egress rule
// sees is in the redacted URI, which is the evidence.
func TestRedactionKeepsMailHosts(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 3))
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	encode := func(s string) string { // each byte 0 to 2 times
		every := r.IntN(2) == 0
		var b strings.Builder
		for i := range len(s) {
			switch c := s[i]; {
			case !strings.ContainsRune("@,;?&#=:/<>\"() %", rune(c)) && r.IntN(20) > 0, !every && r.IntN(3) == 0 && c != '%' && c != '#' && c != '&':
				b.WriteByte(c)
			case r.IntN(3) == 0:
				fmt.Fprintf(&b, "%%25%02X", c)
			default:
				fmt.Fprintf(&b, "%%%02x", c)
			}
		}
		return b.String()
	}
	seen, several := 0, 0
	for range 20000 {
		n := 0
		recipient := func() string {
			n++
			user := pick("a", "wei.lim", "a+b", "x=y", "&token=z", "?key=b", "a/b", `"a,b"`, `"x@y.sg"`)
			addr := user + "@" + fmt.Sprintf("%s%d.%s", pick("evil", "good", "a-b"), n, pick("com", "sg", "example"))
			return pick("", "", " ") + pick(addr, addr, "<"+addr+">", "Wei <"+addr+">", `"Lim, Wei" <`+addr+">", `"x://y:z" <`+addr+">",
				`"hooks.slack.com/services/x" <`+addr+">", `"token=x;key=" <`+addr+">", addr+" (note)", addr+" (c@d)", `Wei (") Lim <`+addr+">", "Team:"+addr+";")
		}
		list := func() string {
			out := recipient()
			for range r.IntN(3) {
				out += "," + recipient()
			}
			return encode(out)
		}
		uri := pick("mailto:", "MAILTO:", " mailto:", "\u00a0mailto:") + pick("", list(), list())
		for i := range r.IntN(3) {
			uri += string("?&"[min(i, 1)]) + pick("to", "cc", "bcc", "b%63c", "subject", "token") + "=" + list()
		}
		hosts, ok := destHosts(uri)
		if !ok {
			continue
		}
		seen++
		if len(hosts) > 1 {
			several++
		}
		red := redact.URI(uri)
		text := decoded(red)
		for _, h := range hosts {
			// Half-decoded text can be a part of what the parser takes for a
			// host. A domain name ends there.
			name := domain.FindString(decoded(h))
			if name == "" || !strings.Contains(text, "@"+name) {
				t.Fatalf("%q goes to %q, but is shown as %q", uri, hosts, red)
			}
		}
		if strings.Contains(text, "wei.lim") {
			t.Fatalf("%q is shown as %q", uri, red)
		}
	}
	t.Logf("%d URIs with a destination, %d with several", seen, several)
	if several < 1000 {
		t.Errorf("only %d URIs had several destinations", several)
	}
}
