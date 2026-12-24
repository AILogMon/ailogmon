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
// sees is in the redacted URI, which is the evidence. Nothing else is: no user,
// name or header value.
func TestRedactionKeepsMailHosts(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 3))
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	encode := func(s string) string { // each byte 0 to 2 times
		every, twice := r.IntN(2) == 0, r.IntN(4) == 0
		var b strings.Builder
		for i := range len(s) {
			switch c := s[i]; {
			case !strings.ContainsRune("@,;?&#=:/<>\"() %$", rune(c)) && r.IntN(20) > 0, !every && r.IntN(3) == 0 && c != '%' && c != '#' && c != '&':
				b.WriteByte(c)
			case twice && r.IntN(3) == 0:
				fmt.Fprintf(&b, "%%25%02X", c)
			default:
				fmt.Fprintf(&b, "%%%02x", c)
			}
		}
		return b.String()
	}
	// Every secret has "zq9" in it, and no host has.
	secret := func() string {
		return pick("", "a", "wei:", "p%40", "%", "http://b.sg/?token=") + pick("Zq9", "zq9", "$Zq9/", "x@zq9.sg", "Zq9, zq9;", "&zq9")
	}
	check := func(uri, complete string) int {
		hosts, ok := destHosts(complete)
		if !ok {
			return 0
		}
		red := redact.URI(uri)
		text := decoded(red)
		for _, h := range hosts {
			// Half-decoded text can be a part of what the parser takes for a
			// host. A domain name ends there.
			name := domain.FindString(decoded(h))
			if name == "" || !strings.Contains(text, "[user]@"+name) {
				t.Fatalf("%.999q goes to %q, but is shown as %.999q", uri, h, red)
			}
		}
		// Text that is encoded too often can be a host itself.
		if strings.Contains(text, "zq9") && !strings.Contains(strings.Join(hosts, " "), "zq9") || strings.Contains(text, "redacted") {
			t.Fatalf("%.999q is shown as %.999q", uri, red)
		}
		if again := redact.URI(red); again != red {
			t.Fatalf("%.999q is not stable: %.999q", red, again)
		}
		return len(hosts)
	}

	n := 0
	recipient := func() string {
		n++
		user := pick("zq9", "a+zq9", "x=Zq9", "&token=zq9", "?key=zq9", "zq9/b", `"a,zq9"`, `"x@zq9.sg"`, "p%zq9")
		addr := user + "@" + fmt.Sprintf("%s%d.%s", pick("evil", "good", "a-b"), n, pick("com", "sg", "example"))
		return pick("", "", " ") + pick(addr, addr, "<"+addr+">", "Zq9 <"+addr+">", `"Zq9, Wei" <`+addr+">", `"x://y:zq9@z" <`+addr+">",
			`"hooks.slack.com/services/zq9" <`+addr+">", `"token=zq9;key=" <`+addr+">", addr+" (zq9)", addr+" (c@zq9)", `Wei (") zq9 <`+addr+">", "Zq9:"+addr+";")
	}
	list := func() string {
		out := recipient()
		for range r.IntN(3) {
			out += "," + recipient()
		}
		return encode(out)
	}
	seen, several := 0, 0
	for range 4000 {
		n = 0
		uri := pick("mailto:", "MAILTO:", " mailto:", "\u00a0mailto:") + pick("", list(), list())
		for i := range r.IntN(4) {
			uri += string("?&"[min(i, 1)])
			if r.IntN(2) == 0 {
				uri += pick("to", "cc", "bcc", "b%63c") + "=" + list()
			} else {
				uri += pick("subject", "body", "%62ody", "token", "x") + "=" + encode(secret())
			}
		}
		hosts := check(uri, uri)
		seen += min(hosts, 1)
		several += min(hosts/2, 1)
	}
	t.Logf("%d URIs with a destination, %d with several", seen, several)
	if several < 500 {
		t.Errorf("only %d URIs had several destinations", several)
	}

	// Over the limit, the recipients that are complete before it stay.
	for range 12 {
		n = 0
		recipient := func() string {
			n++
			host := fmt.Sprintf("@h%d.sg", n)
			return pick("zq9"+host, "zq9%40"+host[1:], "Zq9 <x=zq9"+host+">", "%22Zq9, x@zq9.sg%22 <zq9"+host+">", "zq9"+host+" (c@zq9, d)")
		}
		uri := pick("mailto:", "mailto:a@evil.com?bcc=", "mailto:a@evil.com?body="+encode(secret())+"&cc=") + recipient()
		complete := ""
		for len(uri) < redact.MaxURI+500 {
			next := uri + pick(",", "%2C")
			if len(next) <= redact.MaxURI {
				complete = uri
			}
			uri = next + recipient()
		}
		if check(uri, complete) < 50 {
			t.Errorf("%.200q... has few recipients", uri)
		}
	}
}
