// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

import (
	"crypto/tls"
	"fmt"
)

// TLS 1.2 cipher suites allowed: ECDHE key exchange with AEAD ciphers only
// (forward secrecy; no CBC, RSA key exchange, 3DES or RC4). TLS 1.3 suites
// are all AEAD and not configurable in Go.
var tls12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// ServerTLS returns the server TLS policy. minVersion is "1.2" (default) or
// "1.3".
func ServerTLS(minVersion string) (*tls.Config, error) {
	c := &tls.Config{CipherSuites: tls12Suites}
	switch minVersion {
	case "", "1.2":
		c.MinVersion = tls.VersionTLS12
	case "1.3":
		c.MinVersion = tls.VersionTLS13
	default:
		return nil, fmt.Errorf("TLS minimum version must be 1.2 or 1.3, not %q", minVersion)
	}
	return c, nil
}
