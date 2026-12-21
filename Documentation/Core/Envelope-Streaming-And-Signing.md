# Envelope Encryption, Streaming & Signing

## `InMemoryKeyRing` & Key Lifecycle

`InMemoryKeyRing` manages versioned 256-bit symmetric keys (`Aes256Gcm` and `ChaCha20Poly1305`) partitioned by `KeyPurpose` (`EnvelopeEncryption`, `SymmetricSigning`, `KeyWrapping`):

- **Rotation**: `RotateKey(keyName, newAlgorithm, lifetime)` promotes a new active version and transitions the previous active version to `KeyVersionState.DecryptOnly` so existing ciphertexts remain readable while new encryptions use the latest version (and optionally switch algorithms).
- **Revocation Guard**: `RevokeKey(keyName, version, allowRevokeActive: false)` refuses to revoke the active primary version with `SecretErrorCode.OperationGuarded`. Rotate first, or pass `allowRevokeActive: true` for emergency compromise revocation.
- **Purpose Enforcement**: Exporting a key checks `KeyPurpose` strictly and fails closed with `SecretErrorCode.InvalidPurpose` on mismatch.

## `EnvelopeProtector` (`BSKE` v1)

Zero-allocation span-first envelope encryption using a random 256-bit Data Encryption Key (`DEK`) per message:

1. Generates a fresh 256-bit `DEK` and 96-bit data nonce.
2. Encrypts the payload under the `DEK` with caller-supplied Associated Authenticated Data (`AAD`, such as tenant + entity ID).
3. Derives a per-envelope Key Encryption Key (`KEK`) via HKDF-SHA256 from the key ring's primary key and wraps the `DEK` with header-bound AAD.
4. Emits a self-describing `BSKE` v1 binary header containing key name, key version, data algorithm, KEK algorithm, nonces, wrapped DEK, and AEAD tags.

### O(1) Zero-Reencryption DEK Rewrap

When a key rotates (including algorithm upgrades such as `Aes256Gcm` -> `ChaCha20Poly1305`), call `NeedsRewrap(envelope)` and `Rewrap(sourceEnvelope, destination)` (or `RewrapToArray`):

- Unwraps the `DEK` under the old key version and re-wraps only the 32-byte `DEK` under the new primary key version.
- The payload ciphertext and data tag are copied untouched in O(1) cryptographic time without ever decrypting the plaintext.

```csharp
var protector = new EnvelopeProtector(keyRing);
var aad = "tenant:acme|invoice:99"u8;

// Span-first zero-heap-allocation path
var envLen = EnvelopeProtector.GetEnvelopeLength("pii-key", plaintext.Length);
Span<byte> envelope = stackalloc byte[envLen];
protector.Encrypt("pii-key", plaintext, envelope, aad);

Span<byte> output = stackalloc byte[plaintext.Length];
protector.Decrypt(envelope, output, aad);
```

## `ChunkedStreamProtector` (`BSKS` v1)

Authenticated streaming encryption for arbitrarily large files, backups, or blobs:

- Wraps a per-stream random 256-bit `DEK` using an HKDF-SHA256 derived KEK salted with the stream's random base nonce (`BSKS` domain separation) and authenticates `chunkSize` and algorithm inside the KEK header AAD before allocating chunk buffers.
- Derives unique per-chunk nonces (`baseNonce XOR chunkIndex`) and binds stream header, chunk index, final-chunk marker, and caller `associatedData` into each chunk's AEAD AAD.
- Detects tampering, chunk reordering, chunk duplication, stream truncation, and trailing bytes immediately on decrypt. Because chunks are streamed directly to `destination`, callers must discard or truncate `destination` whenever `DecryptAsync` returns a failed result.

## `MacProtector` (`BSKM` v1)

Versioned, span-first HMAC-SHA256 authentication tokens (`MacProtector.TokenLengthBytes == 46` bytes) for keys with `KeyPurpose.SymmetricSigning`:

- Self-describing header embeds the signing key version so verification automatically selects the right historical key across rotations.
- Uses `CryptographicOperations.FixedTimeEquals` for constant-time verification.

## `AsymmetricSigningKeyRing` (`BSKG` v1)

Versioned ECDSA asymmetric signing key ring (`SigningAlgorithm.EcdsaP256Sha256` and `EcdsaP384Sha384`):

- `SignData` produces compact IEEE P1363 version-tagged signatures (`BSKG` v1).
- `VerifyData` verifies against the embedded key version (and supports `ExportPublicKeys` for external SPKI / JWKS distribution).
- Includes the same active-primary revocation guard (`allowRevokeActive: false`) as `InMemoryKeyRing`.

## `ShamirSecretSharing` & `KeyDerivation`

- **`ShamirSecretSharing`**: Information-theoretic M-of-N threshold splitting over `GF(256)` (`totalShares` 2..255, `threshold` 2..`totalShares`) with `BSKSH` share headers, a secret-shared 256-bit blinding salt + `HMACSHA256` commitment (zero offline guessability from `< threshold` shares), duplicate/corrupt extra-share validation, and `Combine` returning a zeroing `SecretLease`.
- **`KeyDerivation`**: HKDF-SHA256 subkey derivation (`DeriveSubkey`), PBKDF2-SHA512 passphrase stretching (`DeriveKeyFromPassphrase`), constant-time HMAC helpers, and prefixed API token generation (`GeneratePrefixedApiKey("bsk_live_")`).
