# Cryptography in AILogMon

All cryptographic choices live in one package, [`internal/cryptosuite`](../internal/cryptosuite), so they can be reviewed in one place and changed by configuration rather than code edits.

## Inventory

| Use | Where | Algorithm today | Configurable |
| --- | --- | --- | --- |
| Evidence chain: event, anchor and decision hashes, over events as stored, so with redacted arguments and URIs | `internal/evidence` | SHA-256 | `-digest` |
| Objective text hash | `internal/mapping` | SHA-256 | `-digest` |
| Finding and grouping identifiers (not evidence) | `internal/detect`, `internal/baseline`, `internal/otlpfile` | first 128 bits of the configured digest | `-digest` |
| Fingerprints of redacted arguments and destinations in the baseline | `internal/baseline` | HMAC-SHA-256 with a random 256-bit key, cut to 48 bits; key in `<baseline-file>.key` | no: stored fingerprints must keep matching, so `-digest` does not change them |
| API key comparison | `internal/receiver`, `internal/readapi` | constant-time compare | n/a |
| TLS for OTLP/HTTP, OTLP/gRPC and the read-only API | `cmd/ailogmon serve` and `api` | TLS 1.2+; TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305 | `-tls-min-version 1.2\|1.3`, `-tls-cert`, `-tls-key` |
| Digest of a profile file in the decision log | `cmd/ailogmon` | SHA-256 | `-digest` |
| Signatures of session anchors and decisions | `internal/evidence` | Ed25519 | on with `-signing-key`; checked with `verify -public-key` |
| Digests of the files in an evidence pack, of its source files and of its manifest | `internal/pack` | SHA-256 | no: people check them with `sha256sum` |
| Signature of an evidence pack | `internal/pack` | Ed25519 | on with `pack -signing-key`; checked with `verify -pack -public-key` |
| ID of a signing key (a name, not evidence) | `internal/cryptosuite` | first 128 bits of SHA-256 over the public key in PKIX form | no: a key must keep its ID |
| ID of an evidence log (a name) | `internal/evidence` | random, at least 128 bits | n/a |
| Damage check of the `-chain-state` file (it has no key, so it does not stop tampering) | `internal/evidence` | SHA-256 | `-digest` |
| Signing of profiles | not built yet | interface only | later |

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

`ailogmon baseline approve` has no `-digest` and always uses SHA-256.

## Signing

`-signing-key` signs each session anchor and each [decision](approvals.md) with Ed25519 (RFC 8032), from the Go standard library. It needs no random number per signature, and signing the same record twice gives the same bytes. `ailogmon keygen` writes the private key as PKCS #8 PEM with mode 0600, and the public key as PKIX PEM. The private key is not encrypted in its file.

The signature is over this text, with line feeds between the parts and none at the end:

```
ailogmon session anchor signature v1
ed25519
<key ID>
<labelled hash of the anchor>
```

For a decision the first line is `ailogmon decision signature v1`, and the hash is that of the decision. For an [evidence pack](evidence-pack.md) it is `ailogmon evidence pack signature v1`, and the hash is the `digest` of its manifest. So a signature of one kind of record is not valid for another. The algorithm and key ID are signed too, so they cannot be changed. The hash covers all fields of the record except the hash and the signature.

`cryptosuite.Signer` and `Verifier` are the interfaces, so the key can later be in a cloud KMS or an HSM (PKCS#11). Signing of profile hashes is planned. The approved signature names are fixed now:

- **Classical:** `ed25519` (built), `ecdsa-p256`, `ecdsa-p384`, `rsa-pss-3072`.
- **Post-quantum:** `ml-dsa-65` (FIPS 204) and `slh-dsa-sha2-128s` (FIPS 205).

`CheckSignature` rejects any other algorithm before a verifier sees it.

## FIPS 140-3

AILogMon uses only the Go standard library for cryptography. Go 1.24 includes the Go Cryptographic Module, and setting `GODEBUG=fips140=on` restricts AILogMon to it. Check the module's current CMVP status before you describe a deployment as FIPS-validated.
