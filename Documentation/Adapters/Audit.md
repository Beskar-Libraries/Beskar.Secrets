# Audit Trail Adapter (`Beskar.Secrets.Audit`)

`Beskar.Secrets.Audit` bridges `Beskar.Secrets`'s `ISecretAuditSink` into `Beskar.Audit` (`IAuditRecorder`), recording secret accesses, mutations, key rotations, ACL denials, safety-guard blocks, unseal failures, and permanent destructions into a tamper-evident SHA-256 hash chain.

## Non-Blocking Design & Synchronous Identity Capture

`ISecretAuditSink.Record(in SecretAuditEvent)` is invoked synchronously inside vault and key-ring operations. `BeskarSecretsAuditSink` ensures auditing never blocks cryptographic hot paths or risks lock inversion:

1. Snapshots `SecretAuditOptions` immutably on construction and evaluates `ActorResolver` and `ScopeIdResolver` synchronously on the calling thread so ambient `AsyncLocal` or HTTP request principal context is captured accurately.
2. Routes security, failure, and destructive events (`AccessDenied`, `UnsealFailed`, `OperationGuarded`, `SecretDestroyed`, `KeyRevoked`, master/cluster key rotations, and failed operations) into a dedicated priority channel drained ahead of routine read/write/crypto traffic (`MaxQueuedEvents = 8192`) so routine bursts never drop critical security audit entries; optional `OnEventDropped` is notified if a channel is saturated.
3. Drains events asynchronously into `IAuditRecorder.RecordRawAsync(...)` on a single background reader.
4. Supports deterministic completion via `await sink.FlushAsync()`, lossless drain on `await sink.DisposeAsync()`, and bounded waiting (5 seconds) on synchronous `Dispose()`.

## Registration

```csharp
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Secrets.Audit.Extensions;

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddInMemorySink(); // or SQLite / PostgreSQL / File sink from Beskar.Audit

services.AddBeskarSecretsAudit(o =>
{
   o.Category = "Secrets";
   o.ScopeType = "secrets";
   o.ScopeId = "prod-vault";
   o.AuditSuccessfulReads = true;
   o.AuditSuccessfulCryptoOperations = false; // still audits all failures and denials
   o.ActorResolver = _ => currentPrincipalId.Value;
});
```

`AddBeskarSecretsAudit` replaces any default `NullSecretAuditSink` registration so call order relative to `AddBeskarSecrets(...)` does not matter.

## Default Severity Mapping

| `SecretAuditAction` / Condition | Default `AuditSeverity` | Event Code |
| :--- | :--- | :--- |
| `AccessDenied`, `UnsealFailed`, or any failure with `AccessDenied` / `AuthenticationFailed` / `InvalidUnsealKey` / `VaultLockedOut` / `RollbackDetected` | `Security` | `secret.access_denied`, `vault.unseal.failed`, `*.failed` |
| `SecretDestroyed`, `KeyRevoked`, `VaultMasterKeyRotated`, `ClusterKeyRotated` | `Critical` | `secret.destroyed`, `key.revoked`, `vault.master_key.rotated`, `cluster.sealing_epoch.rotated` |
| `OperationGuarded` (blocked active-key revoke, BYOK prune, uncompacted epoch retire, vault overwrite), `SecretDeleted`, or general failures | `Warning` | `secret.operation_guarded`, `secret.deleted`, `*.failed` |
| `SecretWritten`, `SecretUndeleted`, `KeyCreated`, `KeyRotated`, `VaultUnsealed`, `VaultSealed`, `VaultCompacted` | `Notice` | `secret.written`, `key.rotated`, `vault.unsealed`, `cluster.vault.compacted`, ... |
| `SecretRead`, `EnvelopeRewrapped` | `Info` | `secret.read`, `envelope.rewrapped` |
| `EnvelopeEncrypted`, `EnvelopeDecrypted` | `Trace` | `envelope.encrypted`, `envelope.decrypted` |

All recorded extra fields (`action`, `target`, `version`, `succeeded`, `occurredAtUtc`, and optional `errorCode`) are strictly metadata-only - zero secret bytes or key material are ever passed to `Beskar.Audit`.
