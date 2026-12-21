using System.Globalization;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Tests.Support;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Data.Sqlite;

namespace Beskar.Secrets.Synced.Tests;

public sealed class SyncedSecretVaultTests
{
   [Test]
   public async Task FailsClosedBeforeStartAndRecoversAfterTransientStartupFailure()
   {
      var backing = new InMemorySecretBackingStore();
      var faulty = new FaultySecretBackingStore(backing) { FailInitialize = true };

      using var rootKey = SecretLease.CreateRandom(32);
      using var seedRing = new EpochSealingKeyRing(rootKey.AsSpan());
      await using (var seeder = new SyncedSecretVault(backing, seedRing))
      {
         await seeder.StartAsync();
         await seeder.SetUtf8Async("boot/token", "seeded-value");
      }

      using var nodeRing = new EpochSealingKeyRing(rootKey.AsSpan());
      await using var vault = new SyncedSecretVault(faulty, nodeRing);

      await Assert.That((await vault.GetAsync("boot/token")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.SetUtf8Async("boot/token", "blocked")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That((await vault.CompactAsync()).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
      await Assert.That(vault.KeyRing.GetPrimaryKeyInfo("any").Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);

      var threw = false;

      try
      {
         await vault.StartAsync();
      }
      catch (InvalidOperationException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
      await Assert.That(vault.IsStarted).IsFalse();

      faulty.FailInitialize = false;
      await Assert.That((await vault.StartAsync()).IsSuccess).IsTrue();
      await Assert.That(vault.IsStarted).IsTrue();

      using var read = (await vault.GetAsync("boot/token")).Success!;
      await Assert.That(read.Lease.ExposeUtf8String()).IsEqualTo("seeded-value");
   }

   [Test]
   public async Task SqliteBackingStoreStaysCiphertextOnlyGuardsByokEpochRetirementAndNotifiesAcrossCompactionGap()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-synced-sqlite-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var clock = new SyncedFakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
         var audit1 = new SyncedRecordingAuditSink();
         var dbPath = Path.Combine(tempDir, "vault.db");
         var connStr = new SqliteConnectionStringBuilder
         {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = false
         }.ToString();

         var store = new RelationalSecretBackingStore(() => new SqliteConnection(connStr), SecretSqlDialect.Sqlite);
         using var epoch1 = SecretLease.CreateRandom(32);
         using var epoch2 = SecretLease.CreateRandom(32);
         using var ring1 = new EpochSealingKeyRing(epoch1.AsSpan(), initialEpoch: 1);
         using var ring2 = new EpochSealingKeyRing(epoch1.AsSpan(), initialEpoch: 1);

         await using var node1 = new SyncedSecretVault(store, ring1, options: new SyncedSecretVaultOptions { NodeId = "n1", TimeProvider = clock, AuditSink = audit1 });
         await using var node2 = new SyncedSecretVault(store, ring2, options: new SyncedSecretVaultOptions { NodeId = "n2", TimeProvider = clock });

         await Assert.That((await node1.StartAsync()).IsSuccess).IsTrue();
         await Assert.That((await node2.StartAsync()).IsSuccess).IsTrue();

         var observer2 = new SyncedRecordingChangeObserver();
         using var sub2 = node2.Subscribe(observer2);

         await Assert.That((await node1.SetUtf8Async("payments/secret", "super-sensitive-plaintext-v1", SecretPutOptions.ForEncryptionKey())).IsSuccess).IsTrue();
         await Assert.That((await node1.SetUtf8Async("payments/secret", "prune-bad", new SecretPutOptions { MaxVersions = 1 })).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         await Assert.That((await node1.CreateKeyAsync("pii", CipherAlgorithm.Aes256Gcm)).IsSuccess).IsTrue();
         await Assert.That((await node1.RevokeKeyAsync("pii", 1)).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         await Assert.That((await node2.SyncAsync()).IsSuccess).IsTrue();

         await using (var rawConn = new SqliteConnection(connStr))
         {
            await rawConn.OpenAsync();
            await using var cmd = rawConn.CreateCommand();
            cmd.CommandText = "SELECT payload_blob FROM beskar_secret_log;";
            await using var reader = await cmd.ExecuteReaderAsync();

            var count = 0;

            while (await reader.ReadAsync())
            {
               count++;
               var blob = (byte[])reader.GetValue(0);
               await Assert.That(Encoding.Latin1.GetString(blob).Contains("super-sensitive-plaintext", StringComparison.Ordinal)).IsFalse();
            }

            await Assert.That(count).IsGreaterThanOrEqualTo(2);
         }

         ring1.RegisterEpoch(2, epoch2.AsSpan(), promoteToCurrent: false);
         ring2.RegisterEpoch(2, epoch2.AsSpan(), promoteToCurrent: false);
         ring1.PromoteEpoch(2);
         ring2.PromoteEpoch(2);

         await Assert.That((await node1.RetireSealingEpochSafeAsync(1)).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         await Assert.That((await node1.SetUtf8Async("payments/secret", "super-sensitive-plaintext-v2")).IsSuccess).IsTrue();
         await Assert.That((await node1.SetUtf8Async("payments/extra", "added-before-compact")).IsSuccess).IsTrue();

         var compacted = await node1.CompactAsync();
         await Assert.That(compacted.IsSuccess).IsTrue();

         var downgradeEpoch = await store.SaveSnapshotAndCompactAsync(compacted.Success, epoch: 1, clock.GetUtcNow().UtcTicks, [1, 2, 3]);
         var downgradeRev = await store.SaveSnapshotAndCompactAsync(compacted.Success - 1, epoch: 2, clock.GetUtcNow().UtcTicks, [1, 2, 3]);

         await Assert.That(downgradeEpoch.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
         await Assert.That(downgradeRev.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

         await Assert.That((await node1.RetireSealingEpochSafeAsync(1)).IsSuccess).IsTrue();

         var eventsBefore = observer2.Snapshot().Count;
         await Assert.That((await node2.SyncAsync()).IsSuccess).IsTrue();

         var eventsAfter = observer2.Snapshot();
         var sawV2 = false;
         var sawExtra = false;

         for (var i = eventsBefore; i < eventsAfter.Count; i++)
         {
            if (eventsAfter[i].SecretName == "payments/secret" && eventsAfter[i].Version == 2u)
            {
               sawV2 = true;
            }

            if (eventsAfter[i].SecretName == "payments/extra" && eventsAfter[i].Version == 1u)
            {
               sawExtra = true;
            }
         }

         await Assert.That(sawV2).IsTrue();
         await Assert.That(sawExtra).IsTrue();

         var auditEvents = audit1.Snapshot();
         await Assert.That(auditEvents.Any(static e => e.Action == SecretAuditAction.VaultCompacted && e.Succeeded)).IsTrue();
         await Assert.That(auditEvents.Any(static e => e.Action == SecretAuditAction.ClusterKeyRotated && e.Succeeded)).IsTrue();
         await Assert.That(auditEvents.Any(static e => e.Action == SecretAuditAction.OperationGuarded && !e.Succeeded)).IsTrue();
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task ConcurrentCompactionAndWritesRemainConsistentForColdNodeBoot()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-synced-concurrent-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var dbPath = Path.Combine(tempDir, "concurrent.db");
         var connStr = new SqliteConnectionStringBuilder
         {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = false
         }.ToString();

         var store = new RelationalSecretBackingStore(() => new SqliteConnection(connStr), SecretSqlDialect.Sqlite);
         using var key = SecretLease.CreateRandom(32);
         using var ring1 = new EpochSealingKeyRing(key.AsSpan());
         using var ring2 = new EpochSealingKeyRing(key.AsSpan());

         await using var writerNode = new SyncedSecretVault(store, ring1, options: new SyncedSecretVaultOptions { NodeId = "writer" });
         await using var compactorNode = new SyncedSecretVault(store, ring2, options: new SyncedSecretVaultOptions { NodeId = "compactor" });

         await writerNode.StartAsync();
         await compactorNode.StartAsync();

         var writerTask = Task.Run(async () =>
         {
            for (var i = 0; i < 15; i++)
            {
               var idx = i.ToString(CultureInfo.InvariantCulture);
               await writerNode.CreateKeyAsync($"k-{idx}");
               await writerNode.SetUtf8Async($"s/{idx}", $"val-{idx}");
            }
         });

         var compactorTask = Task.Run(async () =>
         {
            for (var i = 0; i < 8; i++)
            {
               await compactorNode.CompactAsync();
               await Task.Yield();
            }
         });

         await Task.WhenAll(writerTask, compactorTask);

         using var coldRing = new EpochSealingKeyRing(key.AsSpan());
         await using var coldNode = new SyncedSecretVault(store, coldRing, options: new SyncedSecretVaultOptions { NodeId = "cold" });
         await Assert.That((await coldNode.StartAsync()).IsSuccess).IsTrue();

         var protector = new EnvelopeProtector(coldNode.KeyRing);

         for (var i = 0; i < 15; i++)
         {
            var idx = i.ToString(CultureInfo.InvariantCulture);
            await Assert.That(coldNode.KeyRing.GetPrimaryKeyInfo($"k-{idx}").IsSuccess).IsTrue();

            using var entry = (await coldNode.GetAsync($"s/{idx}")).Success!;
            await Assert.That(entry.Lease.ExposeUtf8String()).IsEqualTo($"val-{idx}");
         }

         var env = protector.EncryptToArray("k-0", "cold-check"u8).Success!;
         using var opened = protector.DecryptToLease(env).Success!;
         await Assert.That(opened.ExposeUtf8String()).IsEqualTo("cold-check");
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }
}
