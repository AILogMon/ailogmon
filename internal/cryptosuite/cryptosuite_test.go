// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
)

func TestSumVerifyEachApproved(t *testing.T) {
	for _, name := range Approved() {
		s, err := SumWith(name, []byte("a"), []byte("b"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(s, name+":") {
			t.Fatalf("%s: label %q", name, s)
		}
		if err := Verify(s, []byte("ab")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := Verify(s, []byte("abc")); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: tampered data: %v", name, err)
		}
		z, _ := Zero(name)
		if !IsZero(z) {
			t.Errorf("%s: zero %q", name, z)
		}
	}
}

func TestKnownVector(t *testing.T) {
	s, _ := SumWith(SHA256, []byte("abc"))
	if s != "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(s)
	}
}

func TestNoDowngrade(t *testing.T) {
	for _, bad := range []string{
		"md5:900150983cd24fb0d6963f7d28e17f72",
		"sha1:a9993e364706816aba3e25717850c26c9cd0d89d",
		"none:x",
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		if err := Verify(bad, []byte("abc")); err == nil {
			t.Errorf("%q verified", bad)
		}
	}
	if IsZero("md5:00000000000000000000000000000000") {
		t.Error("unapproved zero accepted")
	}
	// A real SHA-256 value relabelled as SHA3-256 does not verify.
	if err := Verify("sha3-256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", []byte("abc")); err == nil {
		t.Error("relabelled digest verified")
	}
}

func TestSetDigest(t *testing.T) {
	defer SetDigest(DefaultDigest)
	if err := SetDigest("md5"); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("md5: %v", err)
	}
	if err := SetDigest(SHA384); err != nil {
		t.Fatal(err)
	}
	if s := Sum([]byte("x")); !strings.HasPrefix(s, "sha384:") || len(s) != len("sha384:")+96 {
		t.Fatal(s)
	}
	if len(ID([]byte("x"))) != 32 {
		t.Fatal("ID length")
	}
}

type okVerifier struct{ called bool }

func (*okVerifier) KeyIDs() []string { return nil }

func (v *okVerifier) Verify(context.Context, Purpose, string, Signature) error {
	v.called = true
	return nil
}

func TestCheckSignature(t *testing.T) {
	v := &okVerifier{}
	d, _ := SumWith(SHA256, []byte("anchor"))
	if err := CheckSignature(context.Background(), v, ForAnchor, d, Signature{Algorithm: "rsa-pkcs1-1024"}); err == nil || v.called {
		t.Fatal("weak signature algorithm reached the verifier")
	}
	if err := CheckSignature(context.Background(), v, ForAnchor, d, Signature{Algorithm: SigMLDSA65}); err != nil || !v.called {
		t.Fatalf("approved: %v", err)
	}
}

func TestServerTLS(t *testing.T) {
	c, err := ServerTLS("")
	if err != nil || c.MinVersion != tls.VersionTLS12 {
		t.Fatal(c, err)
	}
	for _, id := range c.CipherSuites {
		name := tls.CipherSuiteName(id)
		if !strings.Contains(name, "ECDHE") || !(strings.Contains(name, "GCM") || strings.Contains(name, "CHACHA20")) {
			t.Errorf("suite %s", name)
		}
	}
	if c, _ := ServerTLS("1.3"); c.MinVersion != tls.VersionTLS13 {
		t.Fatal("1.3")
	}
	if _, err := ServerTLS("1.0"); err == nil {
		t.Fatal("1.0 accepted")
	}
}
