using System.Security.Cryptography;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Stores;
using Microsoft.Data.Sqlite;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Synced.Tests;

public sealed class RelationalStoreEdgeCaseTests
{
   [Test]
   public async Task ConstructorAndDialectGuardsRejectInvalidInputs()
   {
      await Assert.That(() => new RelationalSecretBackingStore((Func<System.Data.Common.DbConnection>)null!, SecretSqlDialect.Sqlite)).Throws<ArgumentNullException>();
      await Assert.That(() => new RelationalSecretBackingStore((Func<CancellationToken, ValueTask<System.Data.Common.DbConnection>>)null!, SecretSqlDialect.Sqlite)).Throws<ArgumentNullException>();
      await Assert.That(() => new RelationalSecretBackingStore(() => new SqliteConnection("Data Source=:memory:"), (SecretSqlDialect)99)).Throws<ArgumentOutOfRangeException>();

      await Assert.That(SecretSqlDialect.Sqlite.IsFastDefined()).IsTrue();
      await Assert.That(SecretSqlDialect.PostgreSql.IsFastDefined()).IsTrue();
      await Assert.That(((SecretSqlDialect)99).IsFastDefined()).IsFalse();
      await Assert.That(SyncedEntityKind.Secret.IsFastDefined()).IsTrue();
      await Assert.That(SyncedEntityKind.Key.IsFastDefined()).IsTrue();
      await Assert.That(((SyncedEntityKind)99).IsFastDefined()).IsFalse();
   }

   [Test]
   [Arguments("inmemory")]
   [Arguments("sqlite")]
   public async Task BackingStoreEnforcesHeadCasPaginationSnapshotDowngradeGuardsAndEpochTracking(string storeKind)
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-store-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var dbPath = Path.Combine(dir, "store.db");

      try
      {
         ISecretBackingStore store = storeKind == "sqlite"
            ? new RelationalSecretBackingStore(() => new SqliteConnection($"Data Source={dbPath}"), SecretSqlDialect.Sqlite)
            : new InMemorySecretBackingStore();

         await store.EnsureInitializedAsync();
         await store.EnsureInitializedAsync();

         await Assert.That(await store.GetLatestRevisionAsync()).IsEqualTo(0L);
         await Assert.That(await store.ReadLatestSnapshotAsync()).IsNull();
         await Assert.That((await store.GetReferencedEpochsAsync()).Count).IsEqualTo(0);
         await Assert.That(async () => await store.ReadChangesSinceAsync(0, 0)).Throws<ArgumentOutOfRangeException>();

         var payload = new byte[32];
         RandomNumberGenerator.Fill(payload);

         var r1 = await store.AppendMutationAsync(SyncedEntityKind.Secret, "s/a", 1, 1, 100, payload, advancesHeadVersion: true, expectedHeadVersion: 0);
         await Assert.That(r1.IsSuccess).IsTrue();
         await Assert.That(r1.Success).IsEqualTo(1L);

         var wrongCas = await store.AppendMutationAsync(SyncedEntityKind.Secret, "s/a", 2, 1, 101, payload, advancesHeadVersion: true, expectedHeadVersion: 0);
         await Assert.That(wrongCas.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

         var wrongNextVer = await store.AppendMutationAsync(SyncedEntityKind.Secret, "s/a", 5, 1, 101, payload, advancesHeadVersion: true, expectedHeadVersion: 1);
         await Assert.That(wrongNextVer.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

         var nonAdvancing = await store.AppendMutationAsync(SyncedEntityKind.Secret, "s/a", 1, 1, 102, payload, advancesHeadVersion: false, expectedHeadVersion: 1);
         await Assert.That(nonAdvancing.IsSuccess).IsTrue();

         for (uint v = 2; v <= 6; v++)
         {
            var epoch = v >= 5 ? 2u : 1u;
            var res = await store.AppendMutationAsync(SyncedEntityKind.Secret, "s/a", v, epoch, 100 + v, payload, advancesHeadVersion: true, expectedHeadVersion: v - 1);
            await Assert.That(res.IsSuccess).IsTrue();
         }

         var epochsBefore = await store.GetReferencedEpochsAsync();
         await Assert.That(epochsBefore.SequenceEqual([1u, 2u])).IsTrue();

         var collected = new List<long>();
         long cursor = 0;

         while (true)
         {
            var batch = await store.ReadChangesSinceAsync(cursor, 2);

            if (batch.Count == 0)
            {
               break;
            }

            foreach (var row in batch)
            {
               collected.Add(row.Revision);
               cursor = row.Revision;
            }
         }

         await Assert.That(collected.Count).IsEqualTo(7);
         await Assert.That(collected.SequenceEqual([1L, 2L, 3L, 4L, 5L, 6L, 7L])).IsTrue();

         await Assert.That((await store.SaveSnapshotAndCompactAsync(7, 2, 200, payload)).IsSuccess).IsTrue();
         await Assert.That((await store.SaveSnapshotAndCompactAsync(7, 2, 200, payload)).IsSuccess).IsTrue();
         await Assert.That((await store.SaveSnapshotAndCompactAsync(6, 2, 201, payload)).Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);
         await Assert.That((await store.SaveSnapshotAndCompactAsync(8, 1, 202, payload)).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

         var epochsAfter = await store.GetReferencedEpochsAsync();
         await Assert.That(epochsAfter.SequenceEqual([2u])).IsTrue();

         var snap = await store.ReadLatestSnapshotAsync();
         await Assert.That(snap.HasValue).IsTrue();
         await Assert.That(snap!.Value.SnapshotRevision).IsEqualTo(7L);
         await Assert.That(snap.Value.Epoch).IsEqualTo(2u);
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
   public async Task SqliteStoreHandlesConcurrentMultiConnectionWritesWithoutBusyErrors()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-sqlite-conc-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var dbPath = Path.Combine(dir, "concurrent.db");

      try
      {
         var store = new RelationalSecretBackingStore(() => new SqliteConnection($"Data Source={dbPath}"), SecretSqlDialect.Sqlite);
         await store.EnsureInitializedAsync();

         var tasks = Enumerable.Range(0, 8).Select(async worker =>
         {
            var blob = new byte[24];
            RandomNumberGenerator.Fill(blob);

            for (uint i = 1; i <= 5; i++)
            {
               var res = await store.AppendMutationAsync(
                  SyncedEntityKind.Secret,
                  $"worker/{worker}",
                  i,
                  1,
                  i,
                  blob,
                  advancesHeadVersion: true,
                  expectedHeadVersion: i - 1);

               await Assert.That(res.IsSuccess).IsTrue();
            }
         });

         await Task.WhenAll(tasks);

         await Assert.That(await store.GetLatestRevisionAsync()).IsEqualTo(40L);
         var all = await store.ReadChangesSinceAsync(0, 100);
         await Assert.That(all.Count).IsEqualTo(40);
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
}
