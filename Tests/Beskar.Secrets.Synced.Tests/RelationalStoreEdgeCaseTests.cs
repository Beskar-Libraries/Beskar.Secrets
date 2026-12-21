using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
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

   [Test]
   public async Task SqliteStoreEnforcesFullSynchronousOnWriteConnectionsAndMapsBusyLocks()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-sqlite-sync-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var dbPath = Path.Combine(dir, "durable.db");

      try
      {
         var observedSyncModes = new List<long>();
         var store = new RelationalSecretBackingStore(
            () => new SynchronousObservingConnection(new SqliteConnection($"Data Source={dbPath}"), observedSyncModes),
            SecretSqlDialect.Sqlite);

         await store.EnsureInitializedAsync();
         observedSyncModes.Clear();

         var res = await store.AppendMutationAsync(
            SyncedEntityKind.Secret,
            "s/durable",
            1,
            1,
            100,
            new byte[32],
            advancesHeadVersion: true,
            expectedHeadVersion: 0);

         await Assert.That(res.IsSuccess).IsTrue();
         await Assert.That(observedSyncModes.Count).IsGreaterThan(0);
         await Assert.That(observedSyncModes[^1]).IsEqualTo(2L);

         var busyStore = new RelationalSecretBackingStore(() => new BusyThrowingConnection(), SecretSqlDialect.Sqlite);
         var busyResult = await busyStore.AppendMutationAsync(
            SyncedEntityKind.Secret,
            "s/busy",
            1,
            1,
            100,
            new byte[32],
            advancesHeadVersion: true,
            expectedHeadVersion: 0);

         await Assert.That(busyResult.Failed).IsTrue();
         await Assert.That(busyResult.Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);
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

   private sealed class SynchronousObservingConnection : DbConnection
   {
      private readonly SqliteConnection _inner;
      private readonly List<long> _observedSyncModes;

      public SynchronousObservingConnection(SqliteConnection inner, List<long> observedSyncModes)
      {
         _inner = inner;
         _observedSyncModes = observedSyncModes;
      }

      [AllowNull]
      public override string ConnectionString
      {
         get => _inner.ConnectionString;
         set => _inner.ConnectionString = value ?? string.Empty;
      }

      public override string Database => _inner.Database;

      public override string DataSource => _inner.DataSource;

      public override string ServerVersion => _inner.ServerVersion;

      public override ConnectionState State => _inner.State;

      public override void ChangeDatabase(string databaseName) => _inner.ChangeDatabase(databaseName);

      public override void Close()
      {
         if (_inner.State == ConnectionState.Open)
         {
            using var cmd = _inner.CreateCommand();
            cmd.CommandText = "PRAGMA synchronous;";
            var mode = Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
            _observedSyncModes.Add(mode);
         }

         _inner.Close();
      }

      public override void Open() => _inner.Open();

      public override Task OpenAsync(CancellationToken cancellationToken) => _inner.OpenAsync(cancellationToken);

      protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
         => _inner.BeginTransaction(isolationLevel);

      protected override DbCommand CreateDbCommand() => _inner.CreateCommand();

      protected override void Dispose(bool disposing)
      {
         if (disposing)
         {
            Close();
            _inner.Dispose();
         }

         base.Dispose(disposing);
      }

      public override async ValueTask DisposeAsync()
      {
         Close();
         await _inner.DisposeAsync().ConfigureAwait(false);
         await base.DisposeAsync().ConfigureAwait(false);
      }
   }

   private sealed class BusyThrowingConnection : DbConnection
   {
      private ConnectionState _state = ConnectionState.Closed;

      [AllowNull]
      public override string ConnectionString { get; set; } = string.Empty;

      public override string Database => "busy";

      public override string DataSource => "busy";

      public override string ServerVersion => "1.0";

      public override ConnectionState State => _state;

      public override void ChangeDatabase(string databaseName)
      {
      }

      public override void Close() => _state = ConnectionState.Closed;

      public override void Open() => _state = ConnectionState.Open;

      protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
         => throw new NotSupportedException();

      protected override DbCommand CreateDbCommand() => new BusyThrowingCommand(this);
   }

   private sealed class BusyThrowingCommand : DbCommand
   {
      private readonly BusyThrowingConnection _conn;
      private readonly EmptyParameterCollection _parameters = new();

      public BusyThrowingCommand(BusyThrowingConnection conn)
      {
         _conn = conn;
      }

      [AllowNull]
      public override string CommandText { get; set; } = string.Empty;

      public override int CommandTimeout { get; set; }

      public override CommandType CommandType { get; set; }

      public override bool DesignTimeVisible { get; set; }

      public override UpdateRowSource UpdatedRowSource { get; set; }

      protected override DbConnection? DbConnection { get => _conn; set { } }

      protected override DbParameterCollection DbParameterCollection => _parameters;

      protected override DbTransaction? DbTransaction { get; set; }

      public override void Cancel()
      {
      }

      public override int ExecuteNonQuery()
      {
         if (CommandText.Contains("BEGIN IMMEDIATE", StringComparison.OrdinalIgnoreCase))
         {
            throw new SqliteException("database is locked", 5);
         }

         return 0;
      }

      public override object? ExecuteScalar() => throw new SqliteException("database is locked", 5);

      public override void Prepare()
      {
      }

      protected override DbParameter CreateDbParameter() => new SqliteParameter();

      protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
         => throw new SqliteException("database is locked", 5);
   }

   private sealed class EmptyParameterCollection : DbParameterCollection
   {
      private readonly List<object> _items = [];

      public override int Count => _items.Count;

      public override object SyncRoot => this;

      public override int Add(object value)
      {
         _items.Add(value);
         return _items.Count - 1;
      }

      public override void AddRange(Array values)
      {
      }

      public override void Clear() => _items.Clear();

      public override bool Contains(object value) => _items.Contains(value);

      public override bool Contains(string value) => false;

      public override void CopyTo(Array array, int index)
      {
      }

      public override IEnumerator GetEnumerator() => _items.GetEnumerator();

      public override int IndexOf(object value) => _items.IndexOf(value);

      public override int IndexOf(string parameterName) => -1;

      public override void Insert(int index, object value) => _items.Insert(index, value);

      public override void Remove(object value) => _items.Remove(value);

      public override void RemoveAt(int index) => _items.RemoveAt(index);

      public override void RemoveAt(string parameterName)
      {
      }

      protected override DbParameter GetParameter(int index) => (DbParameter)_items[index];

      protected override DbParameter GetParameter(string parameterName) => throw new NotSupportedException();

      protected override void SetParameter(int index, DbParameter value) => _items[index] = value;

      protected override void SetParameter(string parameterName, DbParameter value)
      {
      }
   }
}
