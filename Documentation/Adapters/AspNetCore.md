# ASP.NET Core Integration (`Beskar.Secrets.AspNetCore`)

`Beskar.Secrets.AspNetCore` wires `Beskar.Secrets` and `Beskar.Secrets.Synced` cleanly into ASP.NET Core dependency injection, hosted application lifetime, health probes, and live-reloading `IConfiguration`.

## Dependency Injection & Hosted Startup

Core non-web DI helpers (`AddBeskarSecrets`, `AddBeskarSecretsFileVault`) live in `Beskar.Secrets.Extensions`. `Beskar.Secrets.AspNetCore.Extensions` adds cluster hosted lifecycle, health checks, and configuration bindings:

```csharp
using Beskar.Secrets.AspNetCore.Extensions;
using Beskar.Secrets.AspNetCore.HealthChecks;

builder.Services.AddBeskarSecretsSynced(syncedVault);

builder.Services.AddHealthChecks()
   .AddBeskarSecrets(
      name: "beskar-secrets",
      options: new BeskarSecretsHealthCheckOptions
      {
         MaxHealthyReplicationLag = 0,
         MaxDegradedReplicationLag = 25
      },
      tags: ["ready"]);
```

`AddBeskarSecretsSynced` registers:

- `SyncedSecretVault` and `ISecretVault`
- `IKeyRing` (`syncedVault.KeyRing`)
- `EnvelopeProtector`, `ChunkedStreamProtector`, and `MacProtector`
- `SyncedSecretVaultHostedService` (`IHostedService`), which runs `await vault.StartAsync()` before Kestrel begins accepting traffic and disposes the vault cleanly on host shutdown (configurable via `disposeOnStop: false`).

## Health Checks (`BeskarSecretsHealthCheck`)

`BeskarSecretsHealthCheck` inspects the registered `ISecretVault` and returns structured metadata without exposing any secret values:

- **`SyncedSecretVault`**: Reports `node_id`, `local_revision`, `store_revision`, `replication_lag`, `sealing_epoch`, `active_secrets`, and `key_versions`. Transitions `Healthy` -> `Degraded` -> `Unhealthy` based on `MaxHealthyReplicationLag` / `MaxDegradedReplicationLag`, short-circuits safely as `Unhealthy` before `StartAsync()` without querying uninitialized tables, and catches store exceptions to return `Unhealthy` instead of throwing.
- **`SealedFileVault`**: Reports `is_sealed` and `generation`; returns `Unhealthy` while sealed and `Healthy` once unsealed.
- **Any other `ISecretVault`**: Probes `ListNamesAsync` and reports `active_secrets`.

## Live-Reloading `IConfiguration` (`BeskarSecretsConfigurationSource`)

Expose vault secrets to standard `IConfiguration`, `IOptions<T>`, and `IOptionsMonitor<T>`:

```csharp
builder.Configuration.AddBeskarSecrets(
   vault,
   prefix: "app/",
   stripPrefix: true,
   reloadOnChange: true);
```

- Translates slash-delimited vault paths (`"app/database/connection"`) into `ConfigurationPath.KeyDelimiter` (`"database:connection"` when `stripPrefix: true`), enforcing segment-boundary `Prefix` matching so `"payments"` never matches `"payments-legacy/old"`.
- Subscribes to `ISecretVault.Subscribe(...)` when `reloadOnChange: true`, populating automatically once `SyncedSecretVault.StartAsync()` completes (including from compacted snapshots), applying O(1) incremental single-key updates under a lock on each change event, invoking `OnReload()`, and clearing `Data` on `Dispose()`.
- Remember: standard `IConfiguration` stores values as managed `string` instances; for high-sensitivity credentials where deterministic memory zeroing is required, prefer `[SecretSection]` (`SecretLease`) directly.
