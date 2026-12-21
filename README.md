<p align="center">
   <img src="https://raw.githubusercontent.com/Beskar-Libraries/Beskar.Secrets/main/Resources/banner.png" alt="Beskar.Secrets" width="100%" />
</p>
<p align="center">
   Fast, <code>.NET 11</code> native, zero-allocation secret management, AEAD envelope encryption, and key lifecycle engine.<br/>
   Scales seamlessly from a single-file encrypted vault (<code>.bskv</code>) to a stateless PostgreSQL/SQLite + <code>Beskar.Mqtt</code> cluster with KMS/DPAPI auto-unseal, compile-time source-generated bindings, least-privilege ACLs, and tamper-evident <code>Beskar.Audit</code> trails.<br/>
   NativeAOT-compatible core built on <code>Beskar.Memory</code>.<br/><br/>
   <a href="#about">About</a>
   ·
   <a href="#nuget-packages-overview">NuGet Packages</a>
   ·
   <a href="#quick-start">Quick Start</a>
   ·
   <a href="#roslyn-source-generator">Source Generator</a>
   ·
   <a href="#vaults--adapters-comparison">Vaults &amp; Adapters</a>
   ·
   <a href="#built-in-safety-guards">Safety Guards</a>
   ·
   <a href="#examples">Examples</a>
   ·
   <a href="#documentation">Documentation</a>
   ·
   <a href="#performance-benchmarks">Performance</a>
</p>
<br/>

---
<br/>

![.NET 11](https://img.shields.io/badge/.NET-11.0-blueviolet)
![Code Poetry](https://img.shields.io/badge/code-is_poetry-orange)
![Issues](https://img.shields.io/github/issues/Beskar-Libraries/Beskar.Secrets)
![Repo Size](https://img.shields.io/github/repo-size/Beskar-Libraries/Beskar.Secrets.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://raw.githubusercontent.com/Beskar-Libraries/Beskar.Secrets/main/LICENSE.md)

## About

- Built for **.NET 11**, NativeAOT-ready, and reflection-free on hot paths.
- **Fast**: `38.3 ns` (`0 B`) local L1 key exports, `113 ns` synced cluster L1 RAM vault reads, `1.50 us` ChaCha20-Poly1305 / `1.69 us` AES-256-GCM envelope decrypts, and `2.63 us` O(1) DEK rewraps across key rotations.
- **Memory-safe by default**: `SecretLease` and OS-pinned `PinnedSecretBuffer` deterministically zero key material via `CryptographicOperations.ZeroMemory`, redact `ToString()` and debugger views, and fail closed on JSON serialization.
- **Single-exe to stateless cluster**: Run locally with an atomic Shamir/passphrase-sealed `.bskv` file vault, or scale horizontally with `SyncedSecretVault` (encrypted PostgreSQL/SQLite log + hot L1 RAM cache + HMAC-authenticated `Beskar.Mqtt` v5.0 push invalidations).
- **Zero-reencryption key rotation**: Rotate between `Aes256Gcm` and `ChaCha20Poly1305` and upgrade historical ciphertexts in O(1) time via `EnvelopeProtector.Rewrap` without decrypting the payload, or turn versioned vault secrets into BYOK key rings via `vault.AsKeyRing()`.
- **Enterprise ready**: Auto-unseal key wrappers (Windows DPAPI, Vault Transit, Azure Key Vault, AWS KMS, PBKDF2-SHA512), ASP.NET Core hosted lifecycle, health checks, live-reloading `IConfiguration`, and automatic `Beskar.Audit` SHA-256 hash-chained trails.

---

## NuGet Packages Overview

| Package / Project | Description | NuGet Link |
| :--- | :--- | :--- |
| **Beskar.Secrets** | Core AEAD envelope, chunked stream, HMAC, ECDSA signing, Shamir threshold sharing, `InMemorySecretVault`, `SealedFileVault`, `ScopedSecretVault` ACLs, `VaultSecretKeyRing`, DI extensions, and bundled Roslyn source generator. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.svg)](https://www.nuget.org/packages/Beskar.Secrets/) |
| **Beskar.Secrets.Contracts** | Lightweight zero-reflection contracts: `SecretLease`, `PinnedSecretBuffer`, `SecretBytes`, `SecretError`, `[SecretSection]`, `[SecretProperty]`, ACL policy types, enums, and interfaces. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.Contracts.svg)](https://www.nuget.org/packages/Beskar.Secrets.Contracts/) |
| **Beskar.Secrets.Synced** | Stateless cluster vault (`SyncedSecretVault`) backed by an AEAD row-AAD-bound relational log (SQLite WAL & PostgreSQL), hot L1 RAM cache, encrypted snapshot compaction, and 2-phase sealing epoch rotation. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.Synced.svg)](https://www.nuget.org/packages/Beskar.Secrets.Synced/) |
| **Beskar.Secrets.Mqtt** | Sub-millisecond `Beskar.Mqtt` v5.0 push invalidation bus with optional topic-bound HMAC-SHA256 authentication and automatic reconnect watermark catch-up. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.Mqtt.svg)](https://www.nuget.org/packages/Beskar.Secrets.Mqtt/) |
| **Beskar.Secrets.KeyProviders** | Auto-unseal root-of-trust providers: `AutoUnsealRootKeyProvider`, `CompositeRootKeyProvider`, Windows DPAPI (`crypt32.dll`), HashiCorp Vault Transit, Azure Key Vault, AWS KMS, and PBKDF2-SHA512 passphrase wrapping. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.KeyProviders.svg)](https://www.nuget.org/packages/Beskar.Secrets.KeyProviders/) |
| **Beskar.Secrets.AspNetCore** | ASP.NET Core hosted startup/shutdown (`SyncedSecretVaultHostedService`), readiness/lag `IHealthCheck`, and live-reloading `IConfiguration` provider. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.AspNetCore.svg)](https://www.nuget.org/packages/Beskar.Secrets.AspNetCore/) |
| **Beskar.Secrets.Audit** | Non-blocking `Beskar.Audit` sink bridging secret accesses, key rotations, ACL denials, safety guards, and destructions into tamper-evident SHA-256 hash chains. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Secrets.Audit.svg)](https://www.nuget.org/packages/Beskar.Secrets.Audit/) |

---

## Quick Start

### 1. Declare a Source-Generated `[SecretSection]`

```csharp
using Beskar.Secrets.Contracts.Attributes;
using Beskar.Secrets.Contracts.Primitives;

[SecretSection("payments")]
public sealed partial class PaymentSecrets
{
   [SecretProperty("stripe-api-key")]
   public SecretLease StripeApiKey { get; private set; } = null!;

   [SecretProperty("webhook-secret")]
   public SecretLease WebhookSecret { get; private set; } = null!;

   [SecretProperty("fallback-token", Required = false)]
   public SecretLease? FallbackToken { get; private set; }
}
```

### 2. Single-Exe Encrypted Vault (`SealedFileVault`)

```csharp
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Vault;

using var vault = new SealedFileVault(new SealedFileVaultOptions { FilePath = "vault.bskv" });
vault.InitializeWithPassphrase("strong-operator-passphrase");

await vault.SetUtf8Async("payments/stripe-api-key", "sk_live_...");
await vault.SetUtf8Async("payments/webhook-secret", "whsec_...");

using var paymentSecrets = (await PaymentSecrets.LoadAsync(vault)).Success!;
// paymentSecrets.ToString() -> "PaymentSecrets [REDACTED (3 secret bindings)]"
// Disposing paymentSecrets deterministically zeroes every SecretLease.
```

### 3. Envelope Encryption, Rotation & O(1) DEK Rewrap

```csharp
vault.KeyRing.CreateKey("customer-pii", CipherAlgorithm.Aes256Gcm);

var protector = new EnvelopeProtector(vault.KeyRing);
var aad = "tenant:acme|customer:42"u8;

var ciphertextV1 = protector.EncryptToArray("customer-pii", "DE89-IBAN-SECRET"u8, aad).Success!;

// Rotate key version and switch algorithm seamlessly
vault.KeyRing.RotateKey("customer-pii", CipherAlgorithm.ChaCha20Poly1305);

if (protector.NeedsRewrap(ciphertextV1))
{
   // O(1) DEK rewrap: payload ciphertext is never decrypted or re-encrypted
   var ciphertextV2 = protector.RewrapToArray(ciphertextV1).Success!;
   using var plaintext = protector.DecryptToLease(ciphertextV2, aad).Success!;
}
```

### 4. Stateless Cluster (PostgreSQL / SQLite + `Beskar.Mqtt` + ASP.NET Core)

```csharp
var store = new RelationalSecretBackingStore(() => new NpgsqlConnection(connStr), SecretSqlDialect.PostgreSql);
var bus = new MqttSecretInvalidationBus(mqttClient, new MqttSecretInvalidationBusOptions
{
   Topic = "beskar/secrets/prod/invalidations",
   HmacKey = clusterBusHmacKey
});

var syncedVault = new SyncedSecretVault(store, sealingKeyRing, bus, new SyncedSecretVaultOptions { NodeId = "api-01" });

services.AddBeskarSecretsSynced(syncedVault);
services.AddHealthChecks().AddBeskarSecrets();
services.AddBeskarSecretsAudit();
```

---

## Roslyn Source Generator

`Beskar.Secrets.Generator` targets `netstandard2.0` (self-contained, zero unpackaged runtime dependencies) and runs automatically when you reference `Beskar.Secrets`.

For every `[SecretSection]` partial class it generates:

- `SecretPaths` - compile-time list of all bound vault paths.
- `IsDisposed` and `LoadedVersions` - disposal state and per-path loaded version map.
- `LoadAsync(ISecretVault, CancellationToken)` and `ReloadAsync(...)` - zero-reflection loader that cleans up partial leases on any error and tolerates `NotFound` only for `Required = false` properties.
- Redacted `ToString()` - prevents accidental secret leakage in logs and debuggers.
- Deterministic `Dispose()` - idempotently zeroes and disposes every bound `SecretLease`.
- Compile-time diagnostics **`BSKSEC001`-`BSKSEC009`** catching non-partial classes or enclosing types, non-`SecretLease` property types, missing setters or static/indexer properties, empty secret names, duplicate secret path bindings, unsupported section declarations, non-nullable optional (`Required = false`) properties, and `file`-scoped types.

---

## Vaults & Adapters Comparison

| Component | Best For | Read Path | Durability / Distribution |
| :--- | :--- | :--- | :--- |
| **`InMemorySecretVault`** | Tests, ephemeral services, local L1 engine | In-memory (`~114 ns`) | Process memory |
| **`SealedFileVault`** | Single-exe apps & edge appliances | Unsealed RAM (`~114 ns`) | Atomic `.bskv` v2 file (passphrase / master key / Shamir M-of-N) + `.bak` |
| **`ScopedSecretVault`** | Least-privilege service & tenant isolation | Glob ACL + inner vault (`~126 ns`, `0 B` ACL overhead) | Decorates any `ISecretVault` |
| **`VaultSecretKeyRing`** | BYOK (encrypting data with versioned vault secrets) | HKDF-derived per-version key | Backed by any `ISecretVault` with `beskar.retain-versions` guard |
| **`SyncedSecretVault`** | Multi-node stateless backend clusters | Local L1 RAM (`~113 ns`, `38 ns` key export) | AEAD row-AAD-bound SQLite WAL / PostgreSQL log + encrypted snapshots |
| **`MqttSecretInvalidationBus`** | Sub-millisecond cluster cache invalidation | Push wake + reconnect catch-up | `Beskar.Mqtt` v5.0 binary `BSKN` frames + optional HMAC-SHA256 |
| **`AutoUnsealRootKeyProvider`** | Unattended KMS / DPAPI boot | Unwraps 256-bit root key on boot | Fail-closed cluster mode (`OpenExisting`) or lock-serialized bootstrap (`OpenOrCreateSingleNode`) |
| **`BeskarSecretsAuditSink`** | Compliance & incident forensics | Non-blocking bounded channel | Tamper-evident `Beskar.Audit` SHA-256 hash chain with `FlushAsync` |

---

## Built-In Safety Guards

`Beskar.Secrets` fails closed and actively blocks common footguns that can permanently lose encrypted data:

- **Active primary key revocation guard**: `RevokeKey` refuses to revoke the currently active primary version unless `allowRevokeActive: true` is passed explicitly.
- **BYOK version-retention guard**: Secrets created with `SecretPutOptions.ForEncryptionKey()` (`beskar.retain-versions = true`) refuse `MaxVersions > 0` pruning so historical ciphertexts remain decryptable.
- **Historical expired-key decryption**: `GetHistoricalForDecryptionAsync` and `VaultSecretKeyRing` allow expired (non-destroyed, non-revoked) key versions to decrypt and rewrap existing envelopes while refusing new encryptions.
- **Cluster auto-unseal fail-closed default**: `AutoUnsealRootKeyProvider` defaults to `createIfMissing: false` (`OpenExisting`) so worker pods never mint divergent root keys; single-node bootstrap (`OpenOrCreateSingleNode`) uses an exclusive `.init.lock` and non-overwriting atomic commit.
- **Safe sealing-epoch retirement**: `SyncedSecretVault.RetireSealingEpochSafeAsync(epoch)` queries all uncompacted rows and snapshots and refuses retirement until `CompactAsync()` has migrated every record to a newer epoch.
- **Vault file anti-overwrite, `.bak` & RAM rollback**: `SealedFileVault` refuses to overwrite existing files unless `overwriteExisting: true`, keeps a `.bak` previous generation, enforces monotonic generation anti-rollback, and rolls back RAM state if disk persistence fails.
- **PostgreSQL global log serialization**: `RelationalSecretBackingStore` acquires `pg_advisory_xact_lock` on writes and compactions so monotonic revision visibility matches commit order under concurrent MVCC transactions.

---

## Examples

Runnable end-to-end samples live in [`Examples/`](https://github.com/Beskar-Libraries/Beskar.Secrets/tree/main/Examples):

- [**Core**](https://github.com/Beskar-Libraries/Beskar.Secrets/tree/main/Examples/Beskar.Secrets.Example.Core): Shamir 2-of-3 `SealedFileVault`, `[SecretSection]` hot reload, `EnvelopeProtector` AES-256-GCM -> ChaCha20-Poly1305 O(1) DEK rewrap, `ChunkedStreamProtector`, ECDSA P-256 signing, `ScopedSecretVault` ACL, and BYOK guard.
- [**Synced SQLite WAL + MQTT v5.0**](https://github.com/Beskar-Libraries/Beskar.Secrets/tree/main/Examples/Beskar.Secrets.Example.SyncedMqtt): 3-node stateless cluster over SQLite WAL + embedded `Beskar.Mqtt` v5.0 with HMAC-SHA256 invalidations, ciphertext-only DB check, disconnect/reconnect catch-up, snapshot compaction, and safe sealing-epoch retirement.
- [**ASP.NET Core & KeyProviders**](https://github.com/Beskar-Libraries/Beskar.Secrets/tree/main/Examples/Beskar.Secrets.Example.AspNetCore): `AutoUnsealRootKeyProvider` + `CompositeRootKeyProvider`, validated DI container, `SyncedSecretVaultHostedService`, `BeskarSecretsHealthCheck`, and live-reloading `IConfiguration`.
- [**Beskar.Audit Integration**](https://github.com/Beskar-Libraries/Beskar.Secrets/tree/main/Examples/Beskar.Secrets.Example.Audit): Dynamic actor resolution, `[Security]` ACL denials, `[Warning]` safety-guard blocks, `[Critical]` key revocations and secret destructions, and `AuditChainVerifier` SHA-256 proof.

---

## Documentation

Detailed reference guides live in [`Documentation/`](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/README.md):

- **Core Guides**
  - [Primitives & Memory Safety](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Core/Primitives-And-Memory-Safety.md)
  - [Vaults & Access Control](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Core/Vaults-And-Access-Control.md)
  - [Envelope Encryption, Streaming & Signing](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Core/Envelope-Streaming-And-Signing.md)
  - [Source Generator & Telemetry](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Core/Source-Generator-And-Telemetry.md)
- **Adapter Guides**
  - [Synced Cluster Vault (`Beskar.Secrets.Synced`)](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Adapters/Synced.md)
  - [MQTT Invalidation Bus (`Beskar.Secrets.Mqtt`)](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Adapters/Mqtt.md)
  - [Auto-Unseal Key Providers (`Beskar.Secrets.KeyProviders`)](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Adapters/KeyProviders.md)
  - [ASP.NET Core Integration (`Beskar.Secrets.AspNetCore`)](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Adapters/AspNetCore.md)
  - [Audit Trail Adapter (`Beskar.Secrets.Audit`)](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/Documentation/Adapters/Audit.md)

---

## Performance Benchmarks

Measured on **Windows 11**, **AMD Ryzen 9 9950X3D2 (4.29 GHz)**, **.NET 11.0.0** (`X64 RyuJIT x86-64-v4`), `BenchmarkDotNet v0.16.0-preview.2` (`[MemoryDiagnoser]`):

### Core Crypto, Vault, ACL & Source Generator

| Method | Mean | Allocated |
| :--- | ---: | ---: |
| `InMemoryVaultGet` | 114.2 ns | 136 B |
| `ScopedVaultAclGet` | 126.2 ns | 136 B |
| `GeneratedSectionLoad` | 162.8 ns | 472 B |
| `MacSignHmacSha256` | 816.5 ns | 32 B |
| `MacVerifyHmacSha256` | 1,087.3 ns | 32 B |
| `EnvelopeDecryptChaCha20Poly130564B` | 1,501.2 ns | 112 B |
| `EnvelopeEncryptChaCha20Poly130564B` | 1,617.3 ns | 112 B |
| `EnvelopeDecryptAes256Gcm64B` | 1,687.9 ns | 112 B |
| `EnvelopeEncryptAes256Gcm64B` | 1,885.7 ns | 152 B |
| `EnvelopeEncryptAes256Gcm4KB` | 2,228.9 ns | 152 B |
| `EnvelopeRewrap4KB` | 2,625.0 ns | 192 B |
| `ShamirCombine3Of5` | 14,295.4 ns | 120 B |
| `EcdsaP256Verify` | 92,863.4 ns | 264 B |
| `EcdsaP256Sign` | 112,187.0 ns | 368 B |

### Synced Cluster L1 Cache & Wire Codecs

| Method | Mean | Allocated |
| :--- | ---: | ---: |
| `SyncedKeyRingExportPrimary` | 38.31 ns | 0 B |
| `NotificationCodecDecodeOnly` | 45.69 ns | 120 B |
| `NotificationCodecRoundtrip` | 76.52 ns | 200 B |
| `SyncedVaultL1Get` | 113.15 ns | 136 B |
| `PayloadCodecUnsealRow` | 635.42 ns | 88 B |
| `PayloadCodecSealPutSecret` | 698.45 ns | 168 B |

---

## License

Beskar.Secrets is free and open-source software licensed under the [MIT License](https://github.com/Beskar-Libraries/Beskar.Secrets/blob/main/LICENSE.md).

Disclaimer: Beskar.Secrets is an independent, free, open-source software project and is not affiliated with, endorsed by, or sponsored by The Walt Disney Company or Lucasfilm Ltd.
