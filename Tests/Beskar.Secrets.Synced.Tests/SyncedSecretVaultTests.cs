using System.Buffers.Binary;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Tests.Support;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Data.Sqlite;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Synced.Tests;

public sealed class SyncedSecretVaultTests
{
   [Test]
   public async Task ConstructorValidatesAllRequiredDependenciesAndBounds()
   {
      var store = new InMemorySecretBackingStore();
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);

      await Assert.That(() => new SyncedSecretVault(null!, epochs)).Throws<ArgumentNullException>();
      await Assert.That(() => new SyncedSecretVault(store, null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new SyncedSecretVault(store, epochs, options: new SyncedSecretVaultOptions { SyncBatchSize = 0 })).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => new SyncedSecretVault(store, epochs, options: new SyncedSecretVaultOptions { MaxConcurrentWriteRetries = 0 })).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => new SyncedSecretVault(store, epochs, options: new SyncedSecretVaultOptions { SealingAlgorithm = (CipherAlgorithm)99 })).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task FailsClosedBeforeStartRecoversAfterTransientFailureAndDisposesCleanly()
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);

      var innerStore = new InMemorySecretBackingStore();
      var faulty = new FaultySecretBackingStore(innerStore) { FailInitialize = true };
      await using var vault = new SyncedSecretVault(faulty, epochs);

      await Assert.That(vault.IsStarted).IsFalse();
      await Assert.That((await vault.GetAsync("k")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.GetHistoricalForDecryptionAsync("k", 1)).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.SetUtf8Async("k", "v")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.DeleteAsync("k")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.UndeleteAsync("k")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.DestroyAsync("k")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.GetMetadataAsync("k")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.GetVersionsAsync("k")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.ListNamesAsync()).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.CompactAsync()).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.RetireSealingEpochSafeAsync(1)).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That(vault.KeyRing.CreateKey("k").Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);

      var preHealth = await vault.GetHealthAsync();
      await Assert.That(preHealth.IsHealthy).IsFalse();

      await Assert.That(async () => await vault.StartAsync()).Throws<InvalidOperationException>();
      await Assert.That(vault.IsStarted).IsFalse();

      faulty.FailInitialize = false;

      await Assert.That((await vault.StartAsync()).IsSuccess).IsTrue();
      await Assert.That((await vault.StartAsync()).IsSuccess).IsTrue();
      await Assert.That(vault.IsStarted).IsTrue();

      var postHealth = await vault.GetHealthAsync();
      await Assert.That(postHealth.IsHealthy).IsTrue();

      await Assert.That((await vault.CompactAsync()).Success).IsEqualTo(0L);

      await vault.DisposeAsync();
      await Assert.That(async () => await vault.GetAsync("k")).Throws<ObjectDisposedException>();
   }

   [Test]
   [MatrixDataSource]
   public async Task MultiNodeClusterReplicatesSecretsKeysLifecycleGuardsAndCompactionAcrossStoresAndCiphers(
      [Matrix("inmemory", "sqlite")] string storeKind,
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm)
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-sync-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var dbPath = Path.Combine(dir, "cluster.db");

      try
      {
         ISecretBackingStore store = storeKind == "sqlite"
            ? new RelationalSecretBackingStore(() => new SqliteConnection($"Data Source={dbPath}"), SecretSqlDialect.Sqlite)
            : new InMemorySecretBackingStore();

         var epoch1 = new byte[32];
         var epoch2 = new byte[32];
         RandomNumberGenerator.Fill(epoch1);
         RandomNumberGenerator.Fill(epoch2);

         var clock = new SyncedFakeTimeProvider(new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero));
         var auditA = new SyncedRecordingAuditSink();

         using var ringA = new EpochSealingKeyRing(epoch1, 1);
         using var ringB = new EpochSealingKeyRing(epoch1, 1);

         await using var nodeA = new SyncedSecretVault(store, ringA, options: new SyncedSecretVaultOptions { NodeId = "node-a", SealingAlgorithm = algorithm, TimeProvider = clock, AuditSink = auditA });
         await using var nodeB = new SyncedSecretVault(store, ringB, options: new SyncedSecretVaultOptions { NodeId = "node-b", SealingAlgorithm = algorithm, TimeProvider = clock });

         await Assert.That((await nodeA.StartAsync()).IsSuccess).IsTrue();
         await Assert.That((await nodeB.StartAsync()).IsSuccess).IsTrue();

         await Assert.That((await nodeA.SetUtf8Async("payments/stripe", "sk_live_plaintext_never_on_disk", new SecretPutOptions(TimeToLive: TimeSpan.FromMinutes(30), ExpectedVersion: 0, Tags: new Dictionary<string, string> { ["tier"] = "gold" }))).IsSuccess).IsTrue();
         await Assert.That((await nodeA.SetUtf8Async("payments/stripe", "conflict", new SecretPutOptions(ExpectedVersion: 0))).Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

         await Assert.That((await nodeA.SetUtf8Async("byok/tenant", "byok-key-v1", SecretPutOptions.ForEncryptionKey())).IsSuccess).IsTrue();
         await Assert.That((await nodeA.SetUtf8Async("byok/tenant", "byok-key-v2", new SecretPutOptions(MaxVersions: 1))).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         await Assert.That(nodeA.KeyRing.CreateKey("orders", algorithm).IsSuccess).IsTrue();
         var protectorA = new EnvelopeProtector(nodeA.KeyRing);
         var envV1 = protectorA.EncryptToArray("orders", "cluster-encrypted-doc"u8).Success!;
         await Assert.That(nodeA.KeyRing.RotateKey("orders").IsSuccess).IsTrue();
         await Assert.That(nodeA.KeyRing.RevokeKey("orders", 2).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         var lagBeforeSync = await nodeB.GetHealthAsync();
         await Assert.That(lagBeforeSync.ReplicationLag).IsGreaterThan(0L);

         await Assert.That((await nodeB.SyncAsync()).IsSuccess).IsTrue();
         var lagAfterSync = await nodeB.GetHealthAsync();
         await Assert.That(lagAfterSync.ReplicationLag).IsEqualTo(0L);
         await Assert.That(lagAfterSync.ActiveSecretCount).IsEqualTo(2);
         await Assert.That(lagAfterSync.KeyVersionCount).IsEqualTo(2);

         using var readB = (await nodeB.GetAsync("payments/stripe")).Success!;
         await Assert.That(readB.Lease.ExposeUtf8String()).IsEqualTo("sk_live_plaintext_never_on_disk");
         await Assert.That(readB.Metadata.Tags!["tier"]).IsEqualTo("gold");

         var protectorB = new EnvelopeProtector(nodeB.KeyRing);
         await Assert.That(protectorB.NeedsRewrap(envV1)).IsTrue();
         using var decB = protectorB.DecryptToLease(envV1).Success!;
         await Assert.That(decB.ExposeUtf8String()).IsEqualTo("cluster-encrypted-doc");

         await Assert.That((await nodeB.DeleteAsync("payments/stripe")).IsSuccess).IsTrue();
         await Assert.That((await nodeA.SyncAsync()).IsSuccess).IsTrue();
         await Assert.That((await nodeA.GetAsync("payments/stripe")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
         await Assert.That((await nodeA.UndeleteAsync("payments/stripe")).IsSuccess).IsTrue();
         await Assert.That((await nodeB.SyncAsync()).IsSuccess).IsTrue();

         using var undeletedB = (await nodeB.GetAsync("payments/stripe")).Success!;
         await Assert.That(undeletedB.Lease.ExposeUtf8String()).IsEqualTo("sk_live_plaintext_never_on_disk");

         if (storeKind == "sqlite")
         {
            SqliteConnection.ClearAllPools();
            var dbBytes = await File.ReadAllBytesAsync(dbPath);
            await Assert.That(dbBytes.AsSpan().IndexOf("sk_live_plaintext_never_on_disk"u8)).IsEqualTo(-1);
            await Assert.That(dbBytes.AsSpan().IndexOf("byok-key-v1"u8)).IsEqualTo(-1);
         }

         ringA.RegisterEpoch(2, epoch2, promoteToCurrent: false);
         ringB.RegisterEpoch(2, epoch2, promoteToCurrent: false);
         ringA.PromoteEpoch(2);
         ringB.PromoteEpoch(2);

         await Assert.That((await nodeA.RetireSealingEpochSafeAsync(1)).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         var compactedRev = await nodeA.CompactAsync();
         await Assert.That(compactedRev.IsSuccess).IsTrue();
         await Assert.That(compactedRev.Success).IsGreaterThan(0L);

         await Assert.That((await nodeA.RetireSealingEpochSafeAsync(1)).IsSuccess).IsTrue();
         await Assert.That((await nodeA.RetireSealingEpochSafeAsync(2)).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         using var ringC = new EpochSealingKeyRing(epoch2, 2);
         await using var coldNode = new SyncedSecretVault(store, ringC, options: new SyncedSecretVaultOptions { NodeId = "node-cold", SealingAlgorithm = algorithm, TimeProvider = clock });
         await Assert.That((await coldNode.StartAsync()).IsSuccess).IsTrue();

         using var coldRead = (await coldNode.GetAsync("payments/stripe")).Success!;
         await Assert.That(coldRead.Lease.ExposeUtf8String()).IsEqualTo("sk_live_plaintext_never_on_disk");
         await Assert.That(auditA.Snapshot().Any(e => e.Action == SecretAuditAction.VaultCompacted && e.Succeeded)).IsTrue();
         await Assert.That(auditA.Snapshot().Any(e => e.Action == SecretAuditAction.ClusterKeyRotated && e.Succeeded)).IsTrue();
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task CompactionGapObserverDiffAndConcurrentMultiNodeWritesMaintainConsistency()
   {
      var store = new InMemorySecretBackingStore();
      var epoch1 = new byte[32];
      RandomNumberGenerator.Fill(epoch1);

      using var ringWriter = new EpochSealingKeyRing(epoch1, 1);
      using var ringLagging = new EpochSealingKeyRing(epoch1, 1);
      using var ringCold = new EpochSealingKeyRing(epoch1, 1);

      await using var writer = new SyncedSecretVault(store, ringWriter, options: new SyncedSecretVaultOptions { NodeId = "writer", SyncBatchSize = 4 });
      await using var lagging = new SyncedSecretVault(store, ringLagging, options: new SyncedSecretVaultOptions { NodeId = "lagging", SyncBatchSize = 4 });

      await writer.StartAsync();
      await lagging.StartAsync();

      await writer.SetUtf8Async("cfg/keep", "v1");
      await writer.SetUtf8Async("cfg/remove", "v1");
      await lagging.SyncAsync();

      var observer = new SyncedRecordingChangeObserver();
      using var sub = lagging.Subscribe(observer);

      await writer.SetUtf8Async("cfg/keep", "v2");
      await writer.SetUtf8Async("cfg/added", "v1");
      await writer.DestroyAsync("cfg/remove");
      await writer.CompactAsync();

      await lagging.SyncAsync();

      var events = observer.Snapshot();
      await Assert.That(events.Any(e => e.SecretName == "cfg/keep" && e.Kind == SecretChangeKind.Written)).IsTrue();
      await Assert.That(events.Any(e => e.SecretName == "cfg/added" && e.Kind == SecretChangeKind.Written)).IsTrue();
      await Assert.That(events.Any(e => e.SecretName == "cfg/remove" && e.Kind == SecretChangeKind.Destroyed)).IsTrue();

      var writeTasks = Enumerable.Range(0, 12).Select(async idx =>
      {
         var res = await writer.SetUtf8Async($"batch/item-{idx}", $"value-{idx}");
         await Assert.That(res.IsSuccess).IsTrue();
      });

      var compactTask = Task.Run(async () =>
      {
         for (var i = 0; i < 4; i++)
         {
            _ = await writer.CompactAsync();
         }
      });

      await Task.WhenAll(writeTasks.Append(compactTask));

      await using var cold = new SyncedSecretVault(store, ringCold, options: new SyncedSecretVaultOptions { NodeId = "cold" });
      await Assert.That((await cold.StartAsync()).IsSuccess).IsTrue();

      for (var idx = 0; idx < 12; idx++)
      {
         using var entry = (await cold.GetAsync($"batch/item-{idx}")).Success!;
         await Assert.That(entry.Lease.ExposeUtf8String()).IsEqualTo($"value-{idx}");
      }
   }

   [Test]
   public async Task DeleteRaceAgainstConcurrentRotationConflictsInsteadOfDeletingNewVersion()
   {
      var innerStore = new InMemorySecretBackingStore();
      var interceptStore = new InterceptingAppendStore(innerStore);
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      using var ring1 = new EpochSealingKeyRing(key, 1);
      using var ring2 = new EpochSealingKeyRing(key, 1);
      await using var node1 = new SyncedSecretVault(interceptStore, ring1, options: new SyncedSecretVaultOptions { NodeId = "node-1" });
      await using var node2 = new SyncedSecretVault(innerStore, ring2, options: new SyncedSecretVaultOptions { NodeId = "node-2" });

      await node1.StartAsync();
      await node2.StartAsync();

      await node1.SetUtf8Async("api/key", "v1-compromised");
      await node2.SyncAsync();

      var enteredDeleteAppend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var allowDeleteAppend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      interceptStore.OnAppend = async (advancesHead, _) =>
      {
         if (!advancesHead)
         {
            enteredDeleteAppend.TrySetResult();
            await allowDeleteAppend.Task.ConfigureAwait(false);
         }
      };

      var staleDeleteTask = node1.DeleteAsync("api/key").AsTask();
      await enteredDeleteAppend.Task;

      var rotateResult = await node2.SetUtf8Async("api/key", "v2-fresh-rotation");
      await Assert.That(rotateResult.IsSuccess).IsTrue();
      await Assert.That(rotateResult.Success.Version).IsEqualTo(2u);

      allowDeleteAppend.SetResult();
      var deleteResult = await staleDeleteTask;

      await Assert.That(deleteResult.Failed).IsTrue();
      await Assert.That(deleteResult.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

      await node1.SyncAsync();
      using var afterRead = (await node1.GetAsync("api/key")).Success!;
      await Assert.That(afterRead.Metadata.Version).IsEqualTo(2u);
      await Assert.That(afterRead.Lease.ExposeUtf8String()).IsEqualTo("v2-fresh-rotation");
   }

   [Test]
   public async Task UnstartedSqliteVaultHealthCheckReturnsUnhealthyWithoutQueryingMissingTables()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-unstarted-hc-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var dbPath = Path.Combine(dir, "fresh.db");

      try
      {
         var key = new byte[32];
         RandomNumberGenerator.Fill(key);
         using var ring = new EpochSealingKeyRing(key, 1);
         var store = new RelationalSecretBackingStore(() => new SqliteConnection($"Data Source={dbPath}"), SecretSqlDialect.Sqlite);
         await using var vault = new SyncedSecretVault(store, ring);

         var health = await vault.GetHealthAsync();
         await Assert.That(health.IsHealthy).IsFalse();
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task BackgroundSyncHandlesTransientStoreErrorsAndCorruptSnapshotRestorePreservesPriorState()
   {
      var innerStore = new InMemorySecretBackingStore();
      var faulty = new ThrowingReadStore(innerStore);
      var bus = new ManualInvalidationBus();
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      using var ring = new EpochSealingKeyRing(key, 1);
      await using var vault = new SyncedSecretVault(faulty, ring, bus);
      await vault.StartAsync();

      await vault.SetUtf8Async("live/secret", "intact-value");

      faulty.ThrowOnRead = true;
      await bus.DeliverAsync(new SecretSyncNotification(99, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "live/secret", "peer"));
      faulty.ThrowOnRead = false;

      using var altVault = new InMemorySecretVault();
      await altVault.SetUtf8Async("live/secret", "overwritten-if-not-rolled-back");
      using var validSecretsSnap = altVault.ExportBinarySnapshot();
      byte[] badKeyRingSnap = [0xDE, 0xAD, 0xBE, 0xEF];
      var combined = new byte[8 + validSecretsSnap.Length + badKeyRingSnap.Length];
      BinaryPrimitives.WriteInt32BigEndian(combined.AsSpan(0, 4), validSecretsSnap.Length);
      BinaryPrimitives.WriteInt32BigEndian(combined.AsSpan(4, 4), badKeyRingSnap.Length);
      validSecretsSnap.AsSpan().CopyTo(combined.AsSpan(8));
      badKeyRingSnap.CopyTo(combined.AsSpan(8 + validSecretsSnap.Length));

      var sealedCorruptSnap = SecretSyncPayloadCodec.SealSnapshot(ring, CipherAlgorithm.Aes256Gcm, 50, combined).Success;
      await innerStore.SaveSnapshotAndCompactAsync(50, sealedCorruptSnap.Epoch, 1000, sealedCorruptSnap.Ciphertext);

      var syncRes = await vault.SyncAsync();
      await Assert.That(syncRes.Failed).IsTrue();

      using var preserved = (await vault.GetAsync("live/secret")).Success!;
      await Assert.That(preserved.Lease.ExposeUtf8String()).IsEqualTo("intact-value");
   }

   private sealed class InterceptingAppendStore : ISecretBackingStore
   {
      private readonly ISecretBackingStore _inner;

      public InterceptingAppendStore(ISecretBackingStore inner)
      {
         _inner = inner;
      }

      public Func<bool, CancellationToken, Task>? OnAppend { get; set; }

      public ValueTask EnsureInitializedAsync(CancellationToken ct = default)
         => _inner.EnsureInitializedAsync(ct);

      public async ValueTask<Result<long, SecretError>> AppendMutationAsync(
         SyncedEntityKind entityKind,
         string targetName,
         uint recordVersion,
         uint epoch,
         long createdAtUtcTicks,
         byte[] encryptedPayload,
         bool advancesHeadVersion,
         uint? expectedHeadVersion,
         CancellationToken ct = default)
      {
         if (OnAppend is not null)
         {
            await OnAppend(advancesHeadVersion, ct).ConfigureAwait(false);
         }

         return await _inner.AppendMutationAsync(
            entityKind,
            targetName,
            recordVersion,
            epoch,
            createdAtUtcTicks,
            encryptedPayload,
            advancesHeadVersion,
            expectedHeadVersion,
            ct).ConfigureAwait(false);
      }

      public ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(long afterRevision, int maxCount, CancellationToken ct = default)
         => _inner.ReadChangesSinceAsync(afterRevision, maxCount, ct);

      public ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default)
         => _inner.GetLatestRevisionAsync(ct);

      public ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default)
         => _inner.ReadLatestSnapshotAsync(ct);

      public ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(long snapshotRevision, uint epoch, long createdAtUtcTicks, byte[] encryptedSnapshot, CancellationToken ct = default)
         => _inner.SaveSnapshotAndCompactAsync(snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot, ct);

      public ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default)
         => _inner.GetReferencedEpochsAsync(ct);
   }

   private sealed class ThrowingReadStore : ISecretBackingStore
   {
      private readonly ISecretBackingStore _inner;

      public ThrowingReadStore(ISecretBackingStore inner)
      {
         _inner = inner;
      }

      public bool ThrowOnRead { get; set; }

      public ValueTask EnsureInitializedAsync(CancellationToken ct = default)
         => _inner.EnsureInitializedAsync(ct);

      public ValueTask<Result<long, SecretError>> AppendMutationAsync(
         SyncedEntityKind entityKind,
         string targetName,
         uint recordVersion,
         uint epoch,
         long createdAtUtcTicks,
         byte[] encryptedPayload,
         bool advancesHeadVersion,
         uint? expectedHeadVersion,
         CancellationToken ct = default)
         => _inner.AppendMutationAsync(entityKind, targetName, recordVersion, epoch, createdAtUtcTicks, encryptedPayload, advancesHeadVersion, expectedHeadVersion, ct);

      public ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(long afterRevision, int maxCount, CancellationToken ct = default)
      {
         if (ThrowOnRead)
         {
            throw new IOException("simulated transient backing store failure");
         }

         return _inner.ReadChangesSinceAsync(afterRevision, maxCount, ct);
      }

      public ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default)
         => _inner.GetLatestRevisionAsync(ct);

      public ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default)
         => _inner.ReadLatestSnapshotAsync(ct);

      public ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(long snapshotRevision, uint epoch, long createdAtUtcTicks, byte[] encryptedSnapshot, CancellationToken ct = default)
         => _inner.SaveSnapshotAndCompactAsync(snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot, ct);

      public ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default)
         => _inner.GetReferencedEpochsAsync(ct);
   }

   private sealed class ManualInvalidationBus : ISecretInvalidationBus
   {
      private Func<SecretSyncNotification, ValueTask>? _onNotification;

      public ValueTask PublishAsync(SecretSyncNotification notification, CancellationToken ct = default)
         => ValueTask.CompletedTask;

      public ValueTask<IDisposable> SubscribeAsync(
         Func<SecretSyncNotification, ValueTask> onNotification,
         Func<ValueTask> onReconnected,
         CancellationToken ct = default)
      {
         _onNotification = onNotification;
         return ValueTask.FromResult<IDisposable>(new EmptyDisposable());
      }

      public ValueTask DeliverAsync(SecretSyncNotification notification)
         => _onNotification is not null ? _onNotification(notification) : ValueTask.CompletedTask;

      public ValueTask DisposeAsync()
         => ValueTask.CompletedTask;

      private sealed class EmptyDisposable : IDisposable
      {
         public void Dispose()
         {
         }
      }
   }
}
