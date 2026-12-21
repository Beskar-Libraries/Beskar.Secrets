# Beskar.Secrets Documentation

Concise reference guides for `Beskar.Secrets` (`.NET 11`, NativeAOT-ready).

## Core
* [Primitives & Memory Safety](Core/Primitives-And-Memory-Safety.md) - `SecretLease`, `PinnedSecretBuffer`, `SecretBytes`, `SecretError`, redacted logging, JSON fail-closed protection.
* [Vaults & Access Control](Core/Vaults-And-Access-Control.md) - `InMemorySecretVault`, `SealedFileVault` (`BSKV` v2, Shamir M-of-N, lockout, anti-rollback), `ScopedSecretVault` ACL globs, `VaultSecretKeyRing` BYOK.
* [Envelope Encryption, Streaming & Signing](Core/Envelope-Streaming-And-Signing.md) - `InMemoryKeyRing`, `EnvelopeProtector` (`BSKE` v1, O(1) DEK rewrap), `ChunkedStreamProtector` (`BSKS` v1), `MacProtector`, `AsymmetricSigningKeyRing`, `ShamirSecretSharing`, `KeyDerivation`.
* [Source Generator & Telemetry](Core/Source-Generator-And-Telemetry.md) - `[SecretSection]`, `[SecretProperty]`, diagnostics `BSKSEC001`-`BSKSEC007`, `SecretMetrics`, `ISecretAuditSink`.

## Adapters
* [Synced Cluster Vault (`Beskar.Secrets.Synced`)](Adapters/Synced.md) - `SyncedSecretVault`, `RelationalSecretBackingStore` (SQLite WAL & PostgreSQL), row-AAD-bound encryption, snapshot compaction, 2-phase sealing epoch rotation.
* [MQTT Invalidation Bus (`Beskar.Secrets.Mqtt`)](Adapters/Mqtt.md) - `MqttSecretInvalidationBus`, binary `BSKN` frames, topic-bound HMAC-SHA256 User Property authentication, reconnect watermark catch-up.
* [Auto-Unseal Key Providers (`Beskar.Secrets.KeyProviders`)](Adapters/KeyProviders.md) - `AutoUnsealRootKeyProvider`, `CompositeRootKeyProvider`, Windows DPAPI, Vault Transit, Azure Key Vault, AWS KMS, PBKDF2-SHA512 passphrase wrapping.
* [ASP.NET Core Integration (`Beskar.Secrets.AspNetCore`)](Adapters/AspNetCore.md) - DI registration, `SyncedSecretVaultHostedService`, `BeskarSecretsHealthCheck`, live-reloading `IConfiguration`.
* [Audit Trail Adapter (`Beskar.Secrets.Audit`)](Adapters/Audit.md) - `BeskarSecretsAuditSink`, non-blocking FIFO channel, `FlushAsync`, synchronous actor/scope capture, `Beskar.Audit` SHA-256 hash chain.
