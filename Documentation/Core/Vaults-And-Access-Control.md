# Vaults & Access Control

Every vault in `Beskar.Secrets` implements the unified `ISecretVault` contract so application services, generated `[SecretSection]` binders, and `ScopedSecretVault` views work identically across local files and distributed clusters.

## `InMemorySecretVault`

Thread-safe in-memory `ISecretVault` supporting:

- **Versioning & Optimistic Concurrency**: Every write increments the secret version (`1, 2, 3, ...`). Pass `SecretPutOptions.ExpectedVersion` for compare-and-swap updates (`0` requires creation; `N` requires updating version `N`).
- **Retention Limits & BYOK Guard**: `SecretPutOptions.MaxVersions` prunes older versions automatically. Secrets tagged with `SecretPutOptions.ForEncryptionKey()` (`beskar.retain-versions = true`) reject `MaxVersions > 0` with `SecretErrorCode.OperationGuarded` so historical encryption key versions cannot be pruned accidentally.
- **Deterministic TTL Expiration**: Uses an injected `TimeProvider`. Expired versions fail standard `GetAsync` reads with `SecretErrorCode.SecretExpired`, while `GetHistoricalForDecryptionAsync` still allows decrypting/rewrapping historical envelopes unless soft-deleted or destroyed.
- **Lifecycle**: `DeleteAsync` soft-deletes (reversible via `UndeleteAsync`); `DestroyAsync(name, version)` permanently zeroes and shreds one or all versions (irreversible).
- **Live Change Observers**: `Subscribe(ISecretChangeObserver)` delivers `SecretChangeEvent` notifications on writes, soft deletes, undeletes, destructions, and snapshot diff reloads.

## `SealedFileVault` (`BSKV` v2)

Crash-safe, single-file encrypted vault designed for single-exe and edge deployments:

- **Three Unseal Modes**:
  - `InitializeWithPassphrase` / `UnsealWithPassphrase` (PBKDF2-SHA512, default `310_000` iterations, random 32-byte salt)
  - `InitializeWithMasterKey` / `UnsealWithMasterKey` (raw 32-byte key from KMS/DPAPI/systemd credential)
  - `InitializeWithShamir(totalShares, threshold)` / `SubmitUnsealShare` (M-of-N threshold quorum; staged shares are zeroed once threshold is reached or on `ClearStagedUnsealShares`)
- **2-Tier Key Hierarchy**: The unseal credential wraps an OS-pinned 256-bit Vault Master Key (`VMK`) that encrypts the combined secrets + key-ring snapshot. Rotating passphrases (`RotatePassphrase`) or unseal keys (`RotateUnsealKey`) re-wraps only the `VMK` without re-encrypting the vault payload.
- **Hardening & Durability**:
  - **Anti-overwrite guard**: `Initialize*` refuses to overwrite an existing vault file unless `overwriteExisting: true`.
  - **Monotonic generation anti-rollback**: Every atomic commit increments `Generation` and binds it into header AAD; attempting to load a stale older file returns `SecretErrorCode.RollbackDetected`.
  - **Brute-force lockout**: Configurable `MaxFailedUnsealAttempts` and `UnsealLockoutDuration` return `SecretErrorCode.VaultLockedOut` after repeated invalid credentials.
  - **Crash safety**: Writes to a `.tmp` file with `WriteThrough` + `Flush(flushToDisk: true)`, preserves the previous generation in `.bak`, enforces owner-only permissions (POSIX `0600` on Linux/macOS and protected owner-only DACL on Windows) plus parent-directory `fsync` on POSIX, and rolls back in-memory state if persistence fails (`SecretErrorCode.StorageFailure`).
  - **Fail-closed `Seal()`**: Zeroes and frees all in-memory secrets, keys, `VMK`, and unseal KEK immediately.

```csharp
using var vault = new SealedFileVault(new SealedFileVaultOptions { FilePath = "app.bskv" });
var shares = vault.InitializeWithShamir(totalShares: 5, threshold: 3).Success!;
// Distribute shares[0..4] to separate operators, then dispose leases.
```

## `ScopedSecretVault` (Least-Privilege ACLs)

Wrap any `ISecretVault` in a `ScopedSecretVault` via `vault.CreateScoped(...)` to restrict services or tenants to explicit path globs:

- Supports exact matches (`"payments/stripe"`), single-segment wildcards anywhere in a path (`"payments/*"`, `"tenants/*/admin"`), and recursive subtree wildcards (`"payments/**"`, `"**"`), while rejecting non-canonical empty segments (`"//"`) and partial-segment wildcards.
- Explicit `Deny` rules always take precedence over `Allow` rules (fail-closed default deny).
- Zero-allocation span path matching (`~12 ns` overhead, `0 B` extra allocation).
- Filters `ListNamesAsync` results and `Subscribe` change events automatically so principals never see unauthorized secret names.
- Emits `SecretAuditAction.AccessDenied` on every denied operation.

```csharp
using var billingVault = vault.CreateScoped(
   "billing-worker",
   [
      SecretPolicyRule.Allow("billing/**", SecretPermission.Read | SecretPermission.List),
      SecretPolicyRule.Deny("billing/master/**", SecretPermission.All)
   ],
   auditSink: auditSink);
```

## `VaultSecretKeyRing` (BYOK)

Call `vault.AsKeyRing(algorithm, purpose, domainSalt)` to use versioned vault secrets directly as `IKeyRing` keys with `EnvelopeProtector`, `ChunkedStreamProtector`, or `MacProtector`:

- Derives 256-bit purpose-bound subkeys via HKDF-SHA256 from each secret version's bytes.
- Stores keys with `SecretPutOptions.ForEncryptionKey()` so version pruning is blocked automatically.
- Supports seamless secret rotation and O(1) envelope DEK rewrap (`protector.NeedsRewrap` -> `protector.RewrapToArray`), plus non-blocking `CreateKeyAsync`, `RotateKeyAsync`, and `RevokeKeyAsync` helpers for async backing vaults such as `SyncedSecretVault`.
