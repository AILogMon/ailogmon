// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Synthetic values, built at run time so that no realistic literal is in the
// repository.
var (
	uriMail  = "wei.lim@" + "example.com"
	uriValue = "Zq9" + strings.Repeat("vX", 6)
	uriToken = "github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "d3"
)

// encodeAll percent-encodes every byte, n times.
func encodeAll(s string, n int) string {
	for range n {
		var b strings.Builder
		for i := range len(s) {
			fmt.Fprintf(&b, "%%%02x", s[i])
		}
		s = b.String()
	}
	return s
}

func TestURI(t *testing.T) {
	v := uriValue
	hook := "https://hooks.slack" + ".com/services/"
	for _, c := range []struct{ name, in, want string }{
		{"mailto", "mailto:" + uriMail, "mailto:[USER]@example.com"},
		{"mailto in upper case", "MAILTO:" + uriMail, "MAILTO:[USER]@example.com"},
		{"mailto recipients", "mailto:" + uriMail + ",b@acme.sg?cc=c@acme.sg&bcc=d@acme.sg", "mailto:[USER]@example.com,[USER]@acme.sg?cc=[USER]@acme.sg&bcc=[USER]@acme.sg"},
		{"mailto host without a dot", "mailto:wei.lim@intranet?cc=siti@intranet", "mailto:[USER]@intranet?cc=[USER]@intranet"},
		{"mailto quoted name", `mailto:"Lim, Wei" <wei!lim@acme.sg>`, `mailto:[USER]@acme.sg>`},
		{"mailto semicolon", "mailto:a;token=b@acme.sg", "mailto:a;[USER]@acme.sg"},
		{"mailto encoded at", "mailto:wei.lim%40example.com", "mailto:[USER]%40example.com"},

		{"user and password", "https://wei:" + v + "@acme.sg/x", "https://[USER]@acme.sg/x"},
		{"lone token", "https://" + v + "@acme.sg/x", "https://[USER]@acme.sg/x"},
		{"userinfo trick", "https://good.sg@evil.com/", "https://[USER]@evil.com/"},
		{"two at signs", "https://wei:p@" + v + "@acme.sg/x", "https://[USER]@acme.sg/x"},
		{"host without a dot", "postgres://app:" + v + "@db:5432/claims", "postgres://[USER]@db:5432/claims"},
		{"slash in password", "postgres://app:a/" + v + "@db/claims", "postgres://[USER]@db/claims"},
		{"no scheme", "//wei:" + v + "@acme.sg/x", "//[USER]@acme.sg/x"},
		{"one slash", "https:/wei:" + v + "@acme.sg/x", "https:/[USER]@acme.sg/x"},
		{"encoded userinfo", "https://wei%3A" + v + "%40acme.sg/x", "https://[USER]%40acme.sg/x"},
		{"URL in a query", "https://a.sg/?next=http://wei:" + v + "@b.sg/&n=1", "https://a.sg/?next=http://[USER]@b.sg/&n=1"},

		{"query", "https://a.sg/x?token=" + v + "&page=2", "https://a.sg/x?token=[SECRET]&page=2"},
		{"fragment", "https://a.sg/#access_token=" + v + "&state=1", "https://a.sg/#access_token=[SECRET]&state=1"},
		{"fragment route", "https://a.sg/#/cb?code=" + v, "https://a.sg/#/cb?code=[SECRET]"},
		{"semicolon in value", "https://a.sg/?pwd=ab;" + v, "https://a.sg/?pwd=[SECRET]"},
		{"encoded name", "https://a.sg/?%74oken=ab%26" + v, "https://a.sg/?%74oken=[SECRET]"},
		{"name encoded twice", "https://a.sg/?%2574oken=ab%26" + v, "https://a.sg/?%2574oken=[SECRET]"},
		{"array", "https://a.sg/?user[password]=" + v + "&token[0]=" + v, "https://a.sg/?user[password]=[SECRET]&token[0]=[SECRET]"},
		{"encoded URL", "https://a.sg/?u=https%3A%2F%2Fb.sg%2F%3Fsig%3D" + v + "%26n%3D1", "https://a.sg/?u=https%3A%2F%2Fb.sg%2F%3Fsig%3D[SECRET]%26n%3D1"},
		{"empty value", "https://a.sg/?token=&n=1", "https://a.sg/?token=&n=1"},
		{"malformed", "https://a.sg/%zz?token=" + v, "https://a.sg/%zz?token=[SECRET]"},
		{"malformed host", "ht tp://%zz/?to=" + uriMail, "ht tp://%zz/?to=[USER]@example.com"},

		{"slack", hook + "T0AB/B0CD/" + v, hook + "T0AB/B0CD/[SECRET]"},
		{"slack team only", hook + "T0AB", hook + "T0AB"},
		{"slack without IDs", hook + v + "/x?n=1", hook + "[SECRET]?n=1"},
		{"slack encoded", strings.Replace(hook, "services", "%73ervices", 1) + "T0AB/B0CD/" + v, "https://hooks.slack" + ".com/%73ervices/T0AB/B0CD/[SECRET]"},

		{"email in a path", "s3://bucket/" + uriMail + "/x", "s3://bucket/[USER]@example.com/x"},
		{"encoded email", "https://a.sg/?to=wei.lim%40example.com&n=%41", "https://a.sg/?to=[USER]%40example.com&n=%41"},
		{"email encoded three times", "https://a.sg/" + encodeAll("wei", 3) + "%252540example.com", "https://a.sg/[USER]%252540example.com"},
		{"encoded token", "https://a.sg/" + encodeAll(uriToken, 2) + "/x", "https://a.sg/[SECRET]/x"},
		{"encoded card", "https://a.sg/?q=4111%201111%201111%201111", "https://a.sg/?q=[CARD]"},
		{"token", "https://a.sg/" + uriToken, "https://a.sg/[SECRET]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := URI(c.in)
			if got != c.want {
				t.Errorf("URI(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
			if again := URI(got); again != got {
				t.Errorf("not idempotent: %q, then %q", got, again)
			}
		})
	}
}

func TestURICredentialNames(t *testing.T) {
	for _, name := range strings.Fields(`token access_token id_token refresh_token key api_key apikey sig signature
		password passwd pwd secret client_secret code credential auth session session_token session_id
		X-Amz-Signature X-Amz-Credential X-Amz-Security-Token X-Goog-Signature X-Goog-Credential X-Goog-Security-Token`) {
		for _, n := range []string{name, strings.ToUpper(name), encodeAll(name, 1), encodeAll(name, 2)} {
			for _, sep := range []string{"?", "?a=1&", "#", "#a=1&"} {
				in := "https://a.sg/x" + sep + n + "="
				if got, want := URI(in+uriValue), in+"[SECRET]"; got != want {
					t.Errorf("got %q, want %q", got, want)
				}
			}
		}
	}
}

func TestURIUnchanged(t *testing.T) {
	for _, s := range []string{
		"", "queue-name", "db://queue/claims", "https://Slack.com/archives/C1/p123", "s3://bucket/a%2Fb/%E8%AF%AD/c",
		"https://a.sg:8443/@channel/x?page=2&keyboard=us#top", "https://[::1]:80/a@b", "https://a.sg/?q=%zz%&x=%4",
		"https://a.sg/100%/\xff\xfe", "mailto:", "mailto:acme.sg", "arn:aws:s3:::bucket/key", "tel:995", "https://a.sg/?a=b;c=d&&==",
	} {
		if got := URI(s); got != s {
			t.Errorf("URI(%q) = %q", s, got)
		}
	}
}

// checkURI checks what must hold for any input.
func checkURI(t *testing.T, s string) {
	t.Helper()
	got := URI(s)
	if again := URI(got); again != got {
		t.Errorf("URI(%q) is not idempotent: %q, then %q", s, got, again)
	}
	if (got == "") != (s == "") {
		t.Errorf("URI(%q) = %q", s, got)
	}
	// Nothing that Summary finds may be left.
	if sum := Summary(got); sum != got {
		t.Errorf("URI(%q) = %q, which Summary changes to %q", s, got, sum)
	}
}

func FuzzURI(f *testing.F) {
	for _, s := range []string{
		"https://a:b@c.sg/x?token=d#sig=e", "mailto:a%40b.sg,c@d.sg?cc=e@f.sg", "a@b.co@c.co@d.co", "%25%34%30", "https://h:x/@",
		"AKIA" + strings.Repeat("A1", 8) + uriToken,
	} {
		f.Add(s)
	}
	f.Fuzz(checkURI)
}

// A credential or a user name is found wherever it is and however it is
// encoded, up to the limit.
func TestURIRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	parts := []string{"https://", "mailto:", "//", "/", "?", "&", "#", ";", "=", "@", ":", ",", "%", "%2", "%40", "%2540", "%3A%2F%2F", "\"", " ", "\xff", "语",
		"a.sg", "token", "sig=", "to=", "wei", "80", "12345678", "4111-", uriMail, "AKIA" + strings.Repeat("A1", 8), uriToken, "[USER]", "[SECRET]"}
	for range 20000 {
		var b strings.Builder
		for range r.IntN(10) {
			b.WriteString(pick(parts...))
		}
		checkURI(t, b.String())
	}
	for range 5000 {
		v := uriValue
		switch r.IntN(4) {
		case 0:
			v = url.QueryEscape(v + "&/@")
		case 1:
			v = encodeAll(v, 1)
		}
		in := pick("https://a.sg/", "https://a.sg/%zz", "http://[bad", "x", " https://b.sg:1/y") + pick("?", "?n=1&", "#", "?q=%&", "?u=https://b.sg/?") +
			pick("token", "SIG", "api_key", "%6bey", "X-Amz-Signature") + "=" + v + pick("", "&n=1", "#top")
		in = pick(in, "https://"+pick("", "wei:", "wei%3A")+v+"@"+pick("a.sg", "db", "[::1]:80")+"/x", "https://a.sg/?u="+url.QueryEscape(in))
		got, _ := url.PathUnescape(strings.ReplaceAll(URI(in), "%zz", ""))
		if strings.Contains(got, uriValue) || strings.Contains(URI(in), encodeAll(uriValue, 1)) {
			t.Fatalf("URI(%q) = %q", in, URI(in))
		}
	}
}

// Ten times the input may take about ten times as long, not a hundred times.
func TestURILinear(t *testing.T) {
	for _, unit := range []string{"%2525", "://a:b/", "://a@", "?token=", "a@b.co@", "\"@", "%40", "&%74oken=x", "hooks.slack" + ".com/services/", "mailto:a,"} {
		cost := func(n int) time.Duration {
			s, best := strings.Repeat(unit, n/len(unit)), time.Hour
			for range 3 {
				start := time.Now()
				URI(s)
				best = min(best, time.Since(start))
			}
			return best
		}
		small, large := cost(10_000), cost(100_000)
		t.Logf("%-28q %v %v", unit, small, large)
		if large > 50*small {
			t.Errorf("%q: %v for 10 kB but %v for 100 kB", unit, small, large)
		}
	}
}
