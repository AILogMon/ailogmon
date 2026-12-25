// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func newKey(t *testing.T) (Signer, []byte, []byte) {
	t.Helper()
	priv, pub, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv, pub
}

func TestEd25519SignAndVerify(t *testing.T) {
	ctx := context.Background()
	s, _, pub := newKey(t)
	other, _, otherPub := newKey(t)
	v, err := ParseVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	d := Sum([]byte("anchor"))
	sig, err := s.Sign(ctx, ForAnchor, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSignature(ctx, v, ForAnchor, d, sig); err != nil {
		t.Fatal(err)
	}
	if both, err := ParseVerifier(otherPub, pub); err != nil || CheckSignature(ctx, both, ForAnchor, d, sig) != nil {
		t.Fatal("two keys:", err)
	}
	foreign, err := other.Sign(ctx, ForAnchor, d)
	if err != nil {
		t.Fatal(err)
	}
	renamed := foreign
	renamed.KeyID = sig.KeyID
	short, alg, id := sig, sig, sig
	short.Value = short.Value[:63]
	alg.Algorithm = SigMLDSA65
	id.KeyID = "x"
	for name, bad := range map[string]Signature{"other key": foreign, "other key, same ID": renamed, "short": short, "algorithm": alg, "key ID": id, "empty": {}} {
		if CheckSignature(ctx, v, ForAnchor, d, bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if CheckSignature(ctx, v, ForAnchor, Sum([]byte("other")), sig) == nil {
		t.Error("another digest: accepted")
	}
	if CheckSignature(ctx, v, ForDecision, d, sig) == nil {
		t.Error("another purpose: accepted")
	}
}

// The signed bytes name the purpose, the algorithm and the key.
func TestSignedMessage(t *testing.T) {
	for p, first := range map[Purpose]string{ForAnchor: "ailogmon session anchor signature v1", ForDecision: "ailogmon decision signature v1"} {
		if got := string(message(p, "k", "sha256:00")); got != first+"\ned25519\nk\nsha256:00" {
			t.Fatalf("%q", got)
		}
	}
}

func TestParseKeysRefused(t *testing.T) {
	_, priv, pub := newKey(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	block := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }
	for name, b := range map[string][]byte{"empty": nil, "public": pub, "two": append(bytes.Clone(priv), priv...), "cut": priv[:len(priv)/2], "ecdsa": block("PRIVATE KEY", ecPriv), "garbage": block("PRIVATE KEY", []byte("x"))} {
		if _, err := ParseSigner(b); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("signer from %s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{"empty": nil, "private": priv, "two": append(bytes.Clone(pub), pub...), "ecdsa": block("PUBLIC KEY", ecPub)} {
		if _, err := ParseVerifier(b); !errors.Is(err, ErrPublicKey) {
			t.Errorf("verifier from %s: %v", name, err)
		}
	}
}

func TestSignerDoesNotPrintKey(t *testing.T) {
	s, priv, _ := newKey(t)
	p, _ := pem.Decode(priv)
	seed := p.Bytes[len(p.Bytes)-32:]
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		out := fmt.Sprintf(verb, s)
		for _, form := range []string{"%d", "%x", "%#v"} {
			if key := strings.Trim(fmt.Sprintf(form, seed), "[]"); strings.Contains(out, key) {
				t.Errorf("%s shows the key", verb)
			}
		}
	}
}
