# Cryptography in AILogMon

All cryptographic choices live in one package, [`internal/cryptosuite`](../internal/cryptosuite), so they can be reviewed in one place and changed by configuration rather than code edits.

## Inventory

| Use | Where | Algorithm today | Configurable |
| --- | --- | --- | --- |
| Evidence chain: event and anchor hashes, over events as stored, so with redacted arguments and URIs | `internal/evidence` | SHA-256 | `-digest` |
| Objective text hash | `internal/mapping` | SHA-256 | `-digest` |
| Finding and grouping identifiers (not evidence) | `internal/detect`, `internal/baseline`, `internal/otlpfile` | first 128 bits of the configured digest | `-digest` |
| Fingerprints of redacted arguments and destinations in the baseline | `internal/baseline` | HMAC-SHA-256 with a random 256-bit key, cut to 48 bits; key in `<baseline-file>.key` | no: stored fingerprints must keep matching, so `-digest` does not change them |
| API key comparison | `internal/receiver` | constant-time compare | n/a |
| TLS for OTLP/HTTP and OTLP/gRPC | `cmd/ailogmon serve` | TLS 1.2+; TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305 | `-tls-min-version 1.2\|1.3`, `-tls-cert`, `-tls-key` |
| Signing of anchors and profiles | not built yet | interface only (`Signer`, `Verifier`) | later |

The scenario replay harness uses SHA-256 directly to make deterministic test trace IDs. That is test data, not evidence.

## Approved digests

`sha256` (default), `sha384`, `sha512` (FIPS 180-4), `sha3-256` and `sha3-512` (FIPS 202).

Every digest is stored with its algorithm as a label, for example `sha256:ba78…`.

## Changing the digest

```sh
ailogmon serve -digest sha384 ...
```

New records use the new algorithm. Existing records keep their label and are verified with the algorithm it names, so a chain that spans the change still verifies. Each chain starts at the zero digest of the algorithm in use (for example `sha384:000…`).

**No downgrade:** verification accepts only approved algorithms. A record relabelled as `md5:` or `sha1:`, or with any unknown label, fails verification. To retire an algorithm, remove it from the approved list in `cryptosuite`; records that still use it then fail and must be re-anchored.

## Signing (planned)

`cryptosuite.Signer` and `Verifier` define how anchors and profile hashes will be signed, with the key held in a file, a cloud KMS or an HSM (PKCS#11). The approved signature names are fixed now:

- **Classical:** `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa-pss-3072`.
- **Post-quantum:** `ml-dsa-65` (FIPS 204) and `slh-dsa-sha2-128s` (FIPS 205).

`CheckSignature` rejects any other algorithm before a verifier sees it.

## FIPS 140-3

AILogMon uses only the Go standard library for cryptography. Go 1.24 includes the Go Cryptographic Module, and setting `GODEBUG=fips140=on` restricts AILogMon to it. Check the module's current CMVP status before you describe a deployment as FIPS-validated.
