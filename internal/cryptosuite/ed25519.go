// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

// SECURITY CONTEXT
// Entry Points  : ParseSigner, ParseVerifier (PEM files); Verify (untrusted signatures)
// Trust Boundary: the private key stays in this process and its key file
// Data Sinks    : signatures and key IDs go to evidence files
// Auth Required : No
// Sensitive Data: Yes - the private key; only NewSigningKey returns it, for its file
// Known Risks   : whoever holds the private key can sign anything
// Created       : 2026-12-25

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// anchorDomain starts every signed message, so that a signature made for an
// anchor cannot be passed off as one made for something else.
const anchorDomain = "ailogmon session anchor signature v1"

// Errors for malformed keys. They never quote the key.
var (
	ErrPrivateKey = errors.New("not an Ed25519 private key (one PKCS #8 PEM block)")
	ErrPublicKey  = errors.New("not an Ed25519 public key (one PKIX PEM block)")
)

// message is what is signed. It covers the algorithm and the key ID, so
// neither can be changed without breaking the signature.
func message(keyID, labelledDigest string) []byte {
	return []byte(anchorDomain + "\n" + SigEd25519 + "\n" + keyID + "\n" + labelledDigest)
}

// NewSigningKey returns a new random Ed25519 key pair in PEM form. Write the
// private key to its key file and nowhere else.
func NewSigningKey() (privatePEM, publicPEM []byte, err error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), nil
}

// onePEM returns the content of the only PEM block in b, or nil.
func onePEM(b []byte, typ string) []byte {
	p, rest := pem.Decode(b)
	if p == nil || p.Type != typ || len(bytes.TrimSpace(rest)) > 0 {
		return nil
	}
	return p.Bytes
}

// keyID names a public key: the first 128 bits of the SHA-256 digest of its
// PKIX form. It does not follow SetDigest, so a key keeps its ID.
func keyID(pub ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:16]), nil
}

type ed25519Signer struct {
	id string
	// [SECURE]: a function, not the key, so printing the signer in a log or
	// an error message cannot show the key.
	sign func(message []byte) []byte
}

// ParseSigner reads a private key made by NewSigningKey.
func ParseSigner(privatePEM []byte) (Signer, error) {
	k, err := x509.ParsePKCS8PrivateKey(onePEM(privatePEM, "PRIVATE KEY"))
	key, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, ErrPrivateKey
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, ErrPrivateKey
	}
	id, err := keyID(pub)
	if err != nil {
		return nil, err
	}
	return &ed25519Signer{id: id, sign: func(m []byte) []byte { return ed25519.Sign(key, m) }}, nil
}

func (s *ed25519Signer) Algorithm() string { return SigEd25519 }
func (s *ed25519Signer) KeyID() string     { return s.id }

func (s *ed25519Signer) Sign(_ context.Context, labelledDigest string) (Signature, error) {
	return Signature{Algorithm: SigEd25519, KeyID: s.id, Value: s.sign(message(s.id, labelledDigest))}, nil
}

type ed25519Verifier map[string]ed25519.PublicKey // by key ID

// ParseVerifier reads public keys made by NewSigningKey. The verifier accepts
// a signature by any of them.
func ParseVerifier(publicPEMs ...[]byte) (Verifier, error) {
	v := ed25519Verifier{}
	for _, b := range publicPEMs {
		k, err := x509.ParsePKIXPublicKey(onePEM(b, "PUBLIC KEY"))
		pub, ok := k.(ed25519.PublicKey)
		if err != nil || !ok {
			return nil, ErrPublicKey
		}
		id, err := keyID(pub)
		if err != nil {
			return nil, err
		}
		v[id] = pub
	}
	return v, nil
}

func (v ed25519Verifier) Verify(_ context.Context, labelledDigest string, sig Signature) error {
	if sig.Algorithm != SigEd25519 {
		return fmt.Errorf("%w: signature %q", ErrNotApproved, sig.Algorithm)
	}
	pub, ok := v[sig.KeyID]
	if !ok {
		return fmt.Errorf("signed by another key, ID %.64q", sig.KeyID)
	}
	if !ed25519.Verify(pub, message(sig.KeyID, labelledDigest), sig.Value) {
		return errors.New("the signature is not valid")
	}
	return nil
}

// RandomID returns a new random name of at least 128 bits.
func RandomID() string { return rand.Text() }
