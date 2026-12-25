// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package cryptosuite is the one place where AILogMon chooses cryptographic
// algorithms, so they can be reviewed together and changed by configuration.
//
// Digests are written with their algorithm as a label ("sha256:<hex>").
// New records use the configured algorithm; existing records are verified
// with the algorithm their label names, so a chain can mix algorithms after
// a change. Only approved algorithms are accepted when verifying: a record
// relabelled to a weaker or unknown algorithm fails, so a label cannot be
// used to downgrade a chain.
//
// Signing is an interface (Signer, Verifier) with one implementation, an
// Ed25519 key in a file. Cloud KMS, HSM (PKCS#11) or post-quantum signatures
// can plug in behind it.
package cryptosuite

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sort"
	"strings"
	"sync"
)

// Digest algorithm names, as they appear in labels and configuration.
const (
	SHA256   = "sha256"
	SHA384   = "sha384"
	SHA512   = "sha512"
	SHA3_256 = "sha3-256"
	SHA3_512 = "sha3-512"
)

// DefaultDigest is used for new records unless configured otherwise.
const DefaultDigest = SHA256

// approved lists the digests AILogMon will create or accept. All are
// NIST-approved (FIPS 180-4, FIPS 202). Remove one here to retire it: its
// records then fail verification.
var approved = map[string]func() hash.Hash{
	SHA256:   sha256.New,
	SHA384:   sha512.New384,
	SHA512:   sha512.New,
	SHA3_256: func() hash.Hash { return sha3.New256() },
	SHA3_512: func() hash.Hash { return sha3.New512() },
}

var (
	mu      sync.RWMutex
	current = DefaultDigest
)

// Errors returned when verifying.
var (
	ErrUnlabelled  = errors.New("digest has no algorithm label")
	ErrNotApproved = errors.New("digest algorithm is not approved")
	ErrMismatch    = errors.New("digest does not match")
)

// Approved returns the approved digest names, sorted.
func Approved() []string {
	out := make([]string, 0, len(approved))
	for k := range approved {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IsApproved reports whether name is an approved digest.
func IsApproved(name string) bool {
	_, ok := approved[name]
	return ok
}

// SetDigest chooses the digest for new records. Call it once at start-up.
func SetDigest(name string) error {
	if !IsApproved(name) {
		return fmt.Errorf("%w: %q (approved: %s)", ErrNotApproved, name, strings.Join(Approved(), ", "))
	}
	mu.Lock()
	current = name
	mu.Unlock()
	return nil
}

// Digest returns the digest used for new records.
func Digest() string {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

func sum(name string, parts ...[]byte) ([]byte, error) {
	newHash, ok := approved[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrNotApproved, name)
	}
	h := newHash()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil), nil
}

// Sum returns the labelled digest of data with the configured algorithm.
func Sum(data ...[]byte) string {
	s, _ := SumWith(Digest(), data...)
	return s
}

// SumWith returns the labelled digest of data with the named algorithm.
func SumWith(name string, data ...[]byte) (string, error) {
	b, err := sum(name, data...)
	if err != nil {
		return "", err
	}
	return name + ":" + hex.EncodeToString(b), nil
}

// Hasher makes the labelled SHA-256 digest of what is written to it. It does
// not follow SetDigest: it is for whole files, which people check with
// sha256sum.
type Hasher struct{ hash.Hash }

// NewHasher returns a Hasher.
func NewHasher() Hasher { return Hasher{sha256.New()} }

// Digest returns the labelled digest of everything written so far.
func (h Hasher) Digest() string { return SHA256 + ":" + hex.EncodeToString(h.Sum(nil)) }

// Parse splits a labelled digest into algorithm and hex value.
func Parse(labelled string) (name, value string, err error) {
	name, value, ok := strings.Cut(labelled, ":")
	if !ok || name == "" || value == "" {
		return "", "", ErrUnlabelled
	}
	return name, value, nil
}

// Algorithm returns the algorithm named by a labelled digest.
func Algorithm(labelled string) (string, error) {
	name, _, err := Parse(labelled)
	return name, err
}

// Verify recomputes data's digest with the algorithm named in labelled and
// compares in constant time. The algorithm must be approved.
func Verify(labelled string, data ...[]byte) error {
	name, _, err := Parse(labelled)
	if err != nil {
		return err
	}
	want, err := SumWith(name, data...)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(labelled)) != 1 {
		return ErrMismatch
	}
	return nil
}

// Zero returns the all-zero labelled digest for an algorithm, used as the
// start of a chain.
func Zero(name string) (string, error) {
	newHash, ok := approved[name]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrNotApproved, name)
	}
	return name + ":" + strings.Repeat("0", 2*newHash().Size()), nil
}

// IsZero reports whether labelled is the zero digest of an approved
// algorithm.
func IsZero(labelled string) bool {
	name, _, err := Parse(labelled)
	if err != nil {
		return false
	}
	z, err := Zero(name)
	return err == nil && z == labelled
}

// ID returns a stable 32-character hex identifier for data, from the
// configured digest. Identifiers name records; they are not evidence.
func ID(data ...[]byte) string {
	b, _ := sum(Digest(), data...)
	return hex.EncodeToString(b[:16])
}
