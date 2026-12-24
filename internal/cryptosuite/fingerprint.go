// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

// SECURITY CONTEXT
// Entry Points  : Fingerprint (untrusted data), ParseFingerprintKey (key file)
// Trust Boundary: the key stays in this process and its key file
// Data Sinks    : fingerprints go to baseline files and findings
// Auth Required : No
// Sensitive Data: Yes - the key; it has no accessor except Encode
// Known Risks   : whoever holds the key can test guesses against fingerprints
// Created       : 2026-12-24

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	fingerprintKeySize = 32 // bytes; the output size of SHA-256, as RFC 2104 advises
	fingerprintLabel   = "hmac-sha256:"
	// FingerprintLen is the length of a fingerprint in hex characters.
	FingerprintLen = 12
)

// ErrFingerprintKey is returned for a malformed key. It never quotes the key.
var ErrFingerprintKey = errors.New("malformed fingerprint key")

// FingerprintKey makes fingerprints that tell redacted values apart. A plain
// digest of a phone number or NRIC can be reversed by hashing every possible
// value; without the key a fingerprint cannot.
//
// The algorithm is always HMAC-SHA-256. It does not follow SetDigest, because
// stored fingerprints must still match after the configured digest changes.
type FingerprintKey struct{ key []byte }

// NewFingerprintKey returns a new random key.
func NewFingerprintKey() *FingerprintKey {
	k := make([]byte, fingerprintKeySize)
	// [SECURE]: CSPRNG. Read never returns an error (Go 1.24); it crashes the
	// program if the system has no randomness, so a weak key is not possible.
	_, _ = rand.Read(k)
	return &FingerprintKey{key: k}
}

// ParseFingerprintKey reads a key written by Encode.
func ParseFingerprintKey(s string) (*FingerprintKey, error) {
	h, ok := strings.CutPrefix(strings.TrimSpace(s), fingerprintLabel)
	if !ok {
		return nil, ErrFingerprintKey
	}
	k, err := hex.DecodeString(h)
	if err != nil || len(k) != fingerprintKeySize {
		return nil, ErrFingerprintKey
	}
	return &FingerprintKey{key: k}, nil
}

// Encode returns the key in the form the key file holds. Write it nowhere else.
func (k *FingerprintKey) Encode() string { return fingerprintLabel + hex.EncodeToString(k.key) }

// Equal compares two keys in constant time.
func (k *FingerprintKey) Equal(o *FingerprintKey) bool { return hmac.Equal(k.key, o.key) }

// String and GoString keep the key out of logs and error messages.
func (k *FingerprintKey) String() string   { return "[fingerprint key]" }
func (k *FingerprintKey) GoString() string { return k.String() }

// Fingerprint returns FingerprintLen hex characters that identify data under
// this key.
func (k *FingerprintKey) Fingerprint(data []byte) string {
	m := hmac.New(sha256.New, k.key)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))[:FingerprintLen]
}
