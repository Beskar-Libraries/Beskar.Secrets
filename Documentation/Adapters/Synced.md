# Synced Cluster Vault (`Beskar.Secrets.Synced`)

`Beskar.Secrets.Synced` enables stateless horizontal scaling without local vault files or leader election protocols. Every application node keeps a warm L1 RAM cache (`InMemorySecretVault` + `InMemoryKeyRing`) backed by a shared encrypted relational log (`ISecretBackingStore`) and an optional pub/sub invalidation bus (`ISecretInvalidationBus`).

## Architecture

1. **Ciphertext-only database**: `SecretSyncPayloadCodec` (`BSKD` v1) derives a unique per-frame 256-bit AEAD key via HKDF-SHA256 using a 16-byte random salt mixed with the active sealing epoch in `EpochSealingKeyRing`, eliminating direct 96-bit GCM random nonce birthday limits. Each row binds `entity_kind`, `target_name`, `version`, and `epoch` into AEAD AAD so rows cannot be swapped across secrets, keys, or versions inside the database.
2. **Any-node atomic writes**: Any node writes directly to SQLite WAL (`PRAGMA synchronous = FULL` on every write connection, mapping `SQLITE_BUSY`/`SQLITE_LOCKED` to `VersionConflict`) or PostgreSQL inside a serialized transaction with compare-and-swap head versioning (`beskar_secret_heads`) across puts, deletes, undeletes, whole-secret destroys, and key lifecycle mutations.
3. **PostgreSQL global log serialization**: `RelationalSecretBackingStore` acquires `pg_advisory_xact_lock` on `AppendMutationAsync` and `SaveSnapshotAndCompactAsync` so log revision assignment strictly matches transaction commit visibility under concurrent MVCC writers.
4. **Memory-speed local reads**: Reads (`GetAsync`, `KeyRing.ExportPrimaryKey`, `EnvelopeProtector`) hit local L1 RAM at ~113 ns (38 ns / 0 B for key exports) with zero database roundtrips.
5. **Single-flight delta sync**: Incoming invalidation notifications, reconnect callbacks, fallback timer ticks, or explicit `SyncAsync()` calls coalesce into a single sequential delta catch-up loop (`revision > LastAppliedRevision`).
6. **Fail-closed before startup**: Calling any read/write method before `StartAsync()` completes returns `SecretErrorCode.VaultSealed`.

## Setup

```csharp
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;

using var sealingKeys = new EpochSealingKeyRing(rootKeyLease.AsSpan(), initialEpoch: 1);
var store = new RelationalSecretBackingStore(() => new NpgsqlConnection(connStr), SecretSqlDialect.PostgreSql);

await using var vault = new SyncedSecretVault(
   store,
   sealingKeys,
   invalidationBus,
   new SyncedSecretVaultOptions
   {
      NodeId = Environment.MachineName,
      FallbackSyncInterval = TimeSpan.FromSeconds(30)
   });

var start = await vault.StartAsync();
```

## Snapshot Compaction & GDPR Crypto-Shredding

Call `await vault.CompactAsync()` periodically (or after destroying secrets / rotating sealing epochs):

- Synchronizes under `_syncGate`, builds a fresh encrypted full snapshot sealed under the active epoch (`BSKDB-SNAP-V1` AAD bound to `snapshotRevision`), and atomically saves it while deleting all log rows `revision <= snapshotRevision`.
- Physically scrubs destroyed secret values and revoked key bytes from historical database log rows.
- Rejects stale snapshots that would downgrade the stored snapshot revision (`VersionConflict`) or sealing epoch (`OperationGuarded`).
- Nodes that fall behind a compacted gap automatically hydrate from the latest snapshot and dispatch diff-computed `SecretChangeEvent` notifications to registered observers.

## 2-Phase Zero-Downtime Sealing Epoch Rotation

1. **Phase 1 (Deploy new key)**: Register epoch 2 on every node with `promoteToCurrent: false`:
   ```csharp
   sealingKeys.RegisterEpoch(2, epoch2KeyBytes, promoteToCurrent: false);
   ```
2. **Phase 2 (Promote writer epoch)**: Once all nodes have epoch 2 registered, promote it:
   ```csharp
   sealingKeys.PromoteEpoch(2);
   ```
3. **Phase 3 (Compact & safely retire epoch 1)**:
   ```csharp
   await vault.CompactAsync();
   var retire = await vault.RetireSealingEpochSafeAsync(1);
   ```
   `RetireSealingEpochSafeAsync(1)` verifies via `GetReferencedEpochsAsync()` that zero log rows or snapshots in the database still reference epoch 1 before retiring and zeroing the key; otherwise it returns `SecretErrorCode.OperationGuarded`. Always confirm every cluster node has promoted to epoch 2 before compacting and retiring epoch 1 so no lagging peer commits an in-flight row under the retired epoch.

## Health Diagnostics

Call `await vault.GetHealthAsync()` to inspect `NodeId`, `LocalRevision`, `StoreRevision`, `ReplicationLag`, `CurrentSealingEpoch`, `ActiveSecretCount`, `KeyVersionCount`, and `IsHealthy`.
