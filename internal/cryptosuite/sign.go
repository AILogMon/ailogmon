// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

import (
	"context"
	"fmt"
)

// Signature algorithm names. Only Ed25519 is implemented in this version; the
// others fix the names that later ones will use.
const (
	SigEd25519        = "ed25519"           // RFC 8032
	SigECDSAP256      = "ecdsa-p256"        // FIPS 186-5, SHA-256
	SigECDSAP384      = "ecdsa-p384"        // FIPS 186-5, SHA-384
	SigRSAPSS3072     = "rsa-pss-3072"      // FIPS 186-5, SHA-256
	SigMLDSA65        = "ml-dsa-65"         // FIPS 204, post-quantum
	SigSLHDSASHA2128s = "slh-dsa-sha2-128s" // FIPS 205, post-quantum
)

var approvedSig = map[string]bool{
	SigEd25519: true, SigECDSAP256: true, SigECDSAP384: true,
	SigRSAPSS3072: true, SigMLDSA65: true, SigSLHDSASHA2128s: true,
}

// IsApprovedSignature reports whether name is an approved signature
// algorithm.
func IsApprovedSignature(name string) bool { return approvedSig[name] }

// Purpose starts every signed message, so that a signature made for one kind
// of record cannot be passed off as one for another.
type Purpose string

const (
	ForAnchor   Purpose = "ailogmon session anchor signature v1"
	ForDecision Purpose = "ailogmon decision signature v1"
	ForPack     Purpose = "ailogmon evidence pack signature v1"
)

// Signature is a detached signature with what is needed to check it.
type Signature struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Value     []byte `json:"sig"`
}

// Signer signs a labelled digest, such as an anchor or profile hash.
// Implementations may keep the key in a file, a cloud KMS or an HSM; the key
// never has to leave it.
type Signer interface {
	Algorithm() string
	KeyID() string
	Sign(ctx context.Context, p Purpose, labelledDigest string) (Signature, error)
}

// Verifier checks signatures for the keys it knows.
type Verifier interface {
	Verify(ctx context.Context, p Purpose, labelledDigest string, sig Signature) error
	// KeyIDs returns the IDs of these keys, sorted.
	KeyIDs() []string
}

// CheckSignature rejects signatures with an unapproved algorithm before
// asking the verifier, so a signature cannot be relabelled to a weaker
// scheme.
func CheckSignature(ctx context.Context, v Verifier, p Purpose, labelledDigest string, sig Signature) error {
	if !IsApprovedSignature(sig.Algorithm) {
		return fmt.Errorf("%w: signature %q", ErrNotApproved, sig.Algorithm)
	}
	if _, err := Algorithm(labelledDigest); err != nil {
		return err
	}
	return v.Verify(ctx, p, labelledDigest, sig)
}
