# Auto-Unseal Key Providers (`Beskar.Secrets.KeyProviders`)

`Beskar.Secrets.KeyProviders` supplies unattended root-key bootstrap adapters implementing `IRootKeyProvider` and `IKeyWrappingProvider` (from `Beskar.Secrets.Contracts`) for local machines, single-exe servers, and cloud-hosted clusters.

## `AutoUnsealRootKeyProvider`

HashiCorp-Vault-style auto-unseal provider that stores an opaque wrapped 256-bit root key blob on disk and unwraps it through any `IKeyWrappingProvider` at startup:

- **Cluster worker mode (default, fail-closed)**: Use `AutoUnsealRootKeyProvider.OpenExisting(blobPath, wrapper)` (or default `createIfMissing: false`). If the wrapped blob is missing, `LoadRootKeyAsync` fails closed with `SecretErrorCode.NotFound` so cluster nodes never mint divergent local root keys.
- **Single-node / initial bootstrap mode**: Use `AutoUnsealRootKeyProvider.OpenOrCreateSingleNode(blobPath, wrapper)`. On first boot, it acquires an exclusive `.init.lock` file, generates a 256-bit key, wraps it, applies owner-only permissions (POSIX `0600` / Windows owner-only DACL), and commits via `FileMode.CreateNew` + `File.Move(..., overwrite: false)` + POSIX parent-directory `fsync` so concurrent startups never overwrite each other's freshly created root key. Wrapped blob reads are bounded to `64 KiB` and I/O errors map cleanly to `SecretErrorCode.StorageFailure`.

```csharp
using Beskar.Secrets.KeyProviders.Enums;
using Beskar.Secrets.KeyProviders.Providers;

using var dpapi = new WindowsDpapiKeyWrappingProvider(DpapiScope.LocalMachine, optionalEntropy: appEntropy);
var rootProvider = AutoUnsealRootKeyProvider.OpenOrCreateSingleNode("root-key.wrapped", dpapi);

using var rootKeyLease = (await rootProvider.LoadRootKeyAsync()).Success!;
using var sealingKeys = new EpochSealingKeyRing(rootKeyLease.AsSpan(), initialEpoch: 1);
```

## Built-In `IKeyWrappingProvider` Implementations

- **`WindowsDpapiKeyWrappingProvider`**: Zero-dependency NativeAOT wrapper around `crypt32.dll` (`CryptProtectData` / `CryptUnprotectData`) supporting `DpapiScope.CurrentUser` and `DpapiScope.LocalMachine`, optional OS-pinned entropy, and deterministic zeroing of unmanaged output blobs.
- **`PassphraseKeyWrappingProvider`**: Cross-platform PBKDF2-SHA512 + AES-256-GCM key wrapper (`BSPW` v1) holding the passphrase inside `PinnedSecretBuffer`, with iteration upper-bound DoS protection (`1_000`..`10_000_000`).
- **`HttpKmsKeyWrappingProvider`**: NativeAOT HTTP wrapper delegating wire serialization to `IHttpKmsProtocol` and request signing/auth tokens to an async `authenticateRequest` delegate:
  - `VaultTransitKmsProtocol` - HashiCorp Vault Transit (`/v1/{mount}/encrypt|decrypt/{keyName}`)
  - `AzureKeyVaultKmsProtocol` - Azure Key Vault (`/keys/{name}/{version}/wrapkey|unwrapkey`)
  - `AwsKmsRestProtocol` - AWS KMS JSON-RPC (`TrentService.Encrypt` / `TrentService.Decrypt`)
  - All built-in KMS protocols enforce HTTPS by default (pass `allowInsecureHttp: true` explicitly only for local development), validate and escape Vault `transitMount` segments, encode JSON into expandable zeroing pooled buffers with `JavaScriptEncoder.UnsafeRelaxedJsonEscaping`, stream bounded responses (`<= 64 KiB`) with `HttpCompletionOption.ResponseHeadersRead`, map transport/timeout failures to `SecretErrorCode.StorageFailure`, and zero sensitive request and response buffers on disposal.

## Fallback Chains & Core Root Providers

Combine multiple `IRootKeyProvider` sources with `CompositeRootKeyProvider`:

```csharp
var chain = new CompositeRootKeyProvider(
[
   AutoUnsealRootKeyProvider.OpenExisting("/var/lib/app/root.wrapped", kmsWrapper),
   new CredentialFileRootKeyProvider("/run/credentials/app.service/root-key"),
   new EnvironmentRootKeyProvider("BESKAR_ROOT_KEY")
]);
```

`CompositeRootKeyProvider` tries each provider in order and fails closed with the last error if none succeed.
