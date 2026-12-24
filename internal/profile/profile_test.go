// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"strings"
	"testing"
)

func valid() *Profile {
	return &Profile{ProfileID: "p", Agent: Agent{ID: "a", Version: "1"}, Platform: "agentcore",
		ProposedBy: "owner", ApprovedBy: "security"}
}

func TestMakerChecker(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	p := valid()
	p.ApprovedBy = "Owner"
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "maker-checker") {
		t.Fatalf("same person approving should fail, got %v", err)
	}
	p = valid()
	p.ProposedBy = ""
	if err := p.Validate(); err == nil {
		t.Fatal("missing proposed_by should fail")
	}
}

func TestImmutable(t *testing.T) {
	s := NewStore()
	if err := s.Add("t", valid()); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("t", valid()); err == nil {
		t.Fatal("adding the same version twice should fail")
	}
}

func TestEgress(t *testing.T) {
	p := valid()
	p.Egress = []string{"acme.sg"}
	for uri, want := range map[string]bool{
		"mailto:a@acme.sg":                            true,
		"https://api.acme.sg/x":                       true,
		"mailto:a@gmail.com":                          false,
		"https://acme.sg.evil.com/":                   false,
		"mailto:a@acme.sg,b@sub.acme.sg?cc=c@acme.sg": true,
		"HTTPS://API.ACME.SG./x":                      true,
		// Post-merge review of PR 3: these passed with the old parser.
		"https://evil.com/drop/@acme.sg":      false,
		"https://evil.com/?to=a@acme.sg":      false,
		"mailto:thief@evil.com?cc=a@acme.sg":  false,
		"mailto:a@acme.sg?cc=thief@evil.com":  false,
		"mailto:a@acme.sg?bcc=thief@evil.com": false,
		"mailto:a@acme.sg,thief@evil.com":     false,
		"https://a@acme.sg@evil.com/":         false,
		"https://acme.sg:443@evil.com/":       false,
		"acme.sg":                             false,
		"mailto:":                             false,
		"https://%zz":                         false,
	} {
		if got := p.AllowsEgress(uri, ""); got != want {
			t.Errorf("%s: got %v want %v", uri, got, want)
		}
	}
}

func TestEgressRequester(t *testing.T) {
	p := valid()
	p.Egress = []string{"acme.sg", EgressRequester}
	if !p.AllowsEgress("mailto:someone@gmail.com", "principal") {
		t.Error("requester's own address should be allowed")
	}
	if p.AllowsEgress("mailto:someone@gmail.com?cc=thief@evil.com", "principal") {
		t.Error("requester entry let a second recipient through")
	}
	if p.AllowsEgress("mailto:someone@gmail.com", "external") {
		t.Error("an external address should not be allowed")
	}
}
