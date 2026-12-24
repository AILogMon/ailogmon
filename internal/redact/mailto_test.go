// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"fmt"
	"strings"
	"testing"
)

func TestMailto(t *testing.T) {
	v := uriValue
	for _, c := range []struct{ name, in, want string }{
		{"address", "mailto:" + uriMail, "mailto:[USER]@example.com"},
		{"upper case", "MAILTO:" + uriMail, "MAILTO:[USER]@example.com"},
		{"leading space", "\u00a0 mailto:" + uriMail, "\u00a0 mailto:[USER]@example.com"},
		{"recipients", "mailto:" + uriMail + ",b@acme.sg?cc=c@acme.sg&bcc=d@acme.sg", "mailto:[USER]@example.com,[USER]@acme.sg?cc=[USER]@acme.sg&bcc=[USER]@acme.sg"},
		{"host without a dot", "mailto:wei.lim@intranet?cc=siti@intranet", "mailto:[USER]@intranet?cc=[USER]@intranet"},
		{"address literals", "mailto:a@[192.0.2.1],b@[IPv6:2001:db8::1]", "mailto:[USER]@[192.0.2.1],[USER]@[IPv6:2001:db8::1]"},
		{"not an address literal", "mailto:a@[" + v + "]", "mailto:[USER]"},
		{"quoted name", `mailto:"Lim, x@y.sg" <wei!lim@acme.sg>`, `mailto:[USER]@acme.sg`},
		{"comment", "mailto:a@evil.com (c@d),b@good.sg", "mailto:[USER]@evil.com,[USER]@good.sg"},
		{"group", "mailto:Team:a@evil.com,b@good.sg;", "mailto:[USER]@evil.com,[USER]@good.sg"},
		{"parameter in a name", "mailto:%3Ftoken=b@evil.com", "mailto:[USER]@evil.com"},
		{"text after the host", "mailto:a@evil.com/" + v, "mailto:[USER]@evil.com"},
		{"text after an encoded separator", "mailto:a@evil.com%253Fbody=" + v, "mailto:[USER]@evil.com"},
		{"number in a host", "mailto:a@" + strings.Repeat("9", 8) + ".sg", "mailto:[USER]@[NUMBER].sg"},

		{"encoded at", "mailto:wei.lim%40example.com", "mailto:[USER]@example.com"},
		{"encoded recipients", "mailto:a%40evil.com%2Cb@good.sg", "mailto:[USER]@evil.com,[USER]@good.sg"},
		{"encoded twice", "mailto:x@good.sg?bcc=a%2540evil.com%252Cb@good.sg", "mailto:[USER]@good.sg?bcc=[USER]@evil.com,[USER]@good.sg"},
		{"encoded three times", "mailto:a%252540evil.com%25252Cb%252540good.sg", "mailto:[USER]@evil.com,[USER]@good.sg"},
		{"encoded quoted name", "mailto:%22Lim%2C%20Wei%22%20%3Cwei@acme.sg%3E", "mailto:[USER]@acme.sg"},
		{"encoded header name", "mailto:?b%63c=a@evil.com&%53ubject=" + v, "mailto:?bcc=[USER]@evil.com&Subject=[TEXT]"},
		{"encoded equals sign", "mailto:?cc%3Da@evil.com", "mailto:?cc=[USER]@evil.com"},
		{"encoded query", "mailto:a@evil.com%3Fcc=b@good.sg", "mailto:[USER]@evil.com,[USER]@good.sg"},
		{"slashes", "mailto://a@evil.com/b%2540good.sg", "mailto://[USER]@evil.com/[USER]@good.sg"},
		// The parser of net/url takes what is before the third slash for a host.
		{"quote in a URL host", `mailto://"/a@evil.com,"x"@good.sg`, `mailto://[USER]/[USER]@evil.com,[USER]@good.sg`},

		{"at sign in a header", "mailto:help@good.sg?subject=x&password=p%40ss" + v, "mailto:[USER]@good.sg?subject=[TEXT]&password=[TEXT]"},
		{"URL in a header", "mailto:x@good.sg?body=https://wei:p%40Zq9$" + v + "@b.sg/", "mailto:[USER]@good.sg?body=[TEXT]"},
		{"empty header", "mailto:x@good.sg?subject=&body=", "mailto:[USER]@good.sg?subject=&body="},
		{"header without a value", "mailto:x@good.sg?" + v, "mailto:[USER]@good.sg?[TEXT]"},
		{"strange header name", "mailto:x@good.sg?a/" + v + "=1&AKIA" + strings.Repeat("A1", 8) + "=1", "mailto:[USER]@good.sg?[TEXT]=[TEXT]&[TEXT]=[TEXT]"},
		{"fragment", "mailto:x@good.sg#" + v + "@evil.com", "mailto:[USER]@good.sg#[TEXT]"},

		{"no at sign", "mailto:wei", "mailto:[USER]"},
		{"no at sign and like IPv6", "mailto:a::", "mailto:[USER]"},
		{"no at sign in one", "mailto:wei;b@acme.sg", "mailto:[USER];[USER]@acme.sg"},
		{"malformed", "mailto:%zz" + v + "@evil.com%zz", "mailto:[USER]@evil.com"},
		{"two at signs", "mailto:p@" + v + " x@evil.com", "mailto:[USER]@evil.com"},
		{"missing comma", "mailto:a@evil.com b@good.sg", "mailto:[USER]@evil.com,[USER]@good.sg"},
		{"quote without an end", `mailto:"a@evil.com,b@good.sg`, "mailto:[USER]@evil.com,[USER]@good.sg"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := URI(c.in); got != c.want {
				t.Errorf("URI(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
			checkURI(t, c.in)
		})
	}
}

func TestMailtoUnchanged(t *testing.T) {
	for _, s := range []string{
		"mailto:", "mailto:?", "mailto:?subject=", "MAILTO:gmail.com", "mailto:mail.acme.com.sg", "mailto:xn--p1ai.xn--p1ai", "mailto:语.中国", "mailto:192.0.2.1", "mailto:[2001:db8::1]",
		"mailto:[USER]@acme.sg,[USER]@b.sg?cc=[USER]@c.sg&subject=[TEXT]&body=", "mailto:[USER]@acme.sg,[TRUNCATED]", " mailto:[USER]@[NUMBER].sg ",
	} {
		if got := URI(s); got != s {
			t.Errorf("URI(%q) = %q", s, got)
		}
	}
}

// Every recipient that is complete before the cut stays, also when the
// placeholders make the result longer than the limit.
func TestMailtoCut(t *testing.T) {
	long := strings.Repeat("a", 9000)
	for _, c := range []struct{ in, want string }{
		{"mailto:thief@evil.com?body=me@home.sg/" + long, "mailto:[USER]@evil.com?body=[TEXT][TRUNCATED]"},
		{"mailto:thief@evil.com?cc=b@good.sg," + long, "mailto:[USER]@evil.com?cc=[USER]@good.sg,[TRUNCATED]"},
		{"mailto:thief@evil.com?" + long, "mailto:[USER]@evil.com?[TRUNCATED]"},
		{"mailto:thief@evil.com#" + long, "mailto:[USER]@evil.com#[TEXT][TRUNCATED]"},
		{"mailto:a@evil.com%2C" + long + "@good.sg", "mailto:[USER]@evil.com,[TRUNCATED]"},
		{"mailto:Team:a@evil.com," + long, "mailto:[USER]@evil.com,[TRUNCATED]"},
		{"mailto:" + long, "mailto:[TRUNCATED]"},
	} {
		if got := URI(c.in); got != c.want {
			t.Errorf("URI(%.60q...) = %.200q, want %q", c.in, got, c.want)
		}
		checkURI(t, c.in)
	}

	var in, want strings.Builder
	in.WriteString("mailto:")
	want.WriteString("mailto:")
	for i := 0; in.Len() < 2*MaxURI; i++ {
		rcpt := fmt.Sprintf("a@h%d.sg,", i)
		if in.Len()+len(rcpt) <= MaxURI {
			want.WriteString("[USER]" + rcpt[1:])
		}
		in.WriteString(rcpt)
	}
	want.WriteString(truncated)
	if got := URI(in.String()); got != want.String() {
		t.Errorf("got %d bytes, want %d", len(got), want.Len())
	}

	// Wherever the cut is, no part of the last recipient is left.
	for _, tail := range []string{`"QQ1@QQ2, QQ3; QQ4@QQ5" <QQ6@b.sg>`, "%22QQ1@QQ2%2C QQ3%22 <QQ4@b.sg>", "(QQ1@QQ2, QQ3) QQ4@b.sg", "QQ1/QQ2&QQ3@b.sg"} {
		for pad := MaxURI - len(tail) - 1; pad < MaxURI; pad++ {
			in := "mailto:" + strings.Repeat("y", pad-len("mailto:@a.sg,")) + "@a.sg," + tail + long
			if got := URI(in); got != "mailto:[USER]@a.sg,"+truncated {
				t.Fatalf("%q at %d: %q", tail, pad, got)
			}
		}
	}
}
