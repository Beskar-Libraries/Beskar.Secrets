using System.Data;
using System.Data.Common;
using System.Globalization;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Stores;

/// <summary>
/// NativeAOT-compatible ADO.NET <see cref="ISecretBackingStore"/> supporting SQLite (single-exe or local WAL)
/// and PostgreSQL (stateless production clusters). Stores only AEAD-encrypted payloads and enforces atomic
/// compare-and-swap head versioning and strict monotonic log ordering inside database transactions.
/// </summary>
public sealed class RelationalSecretBackingStore : ISecretBackingStore
{
   private readonly Func<CancellationToken, ValueTask<DbConnection>> _connectionFactory;
   private readonly SecretSqlDialect _dialect;

   /// <summary>Initializes a new <see cref="RelationalSecretBackingStore"/> using an async connection factory.</summary>
   public RelationalSecretBackingStore(
      Func<CancellationToken, ValueTask<DbConnection>> connectionFactory,
      SecretSqlDialect dialect)
   {
      ArgumentNullException.ThrowIfNull(connectionFactory);

      if (!dialect.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(dialect), "Unsupported SQL dialect.");
      }

      _connectionFactory = connectionFactory;
      _dialect = dialect;
   }

   /// <summary>Initializes a new <see cref="RelationalSecretBackingStore"/> using a synchronous connection factory.</summary>
   public RelationalSecretBackingStore(
      Func<DbConnection> connectionFactory,
      SecretSqlDialect dialect)
      : this(
         async ct =>
         {
            var conn = connectionFactory();

            if (conn.State != ConnectionState.Open)
            {
               await conn.OpenAsync(ct).ConfigureAwait(false);
            }

            return conn;
         },
         dialect)
   {
      ArgumentNullException.ThrowIfNull(connectionFactory);
   }

   /// <inheritdoc />
   public async ValueTask EnsureInitializedAsync(CancellationToken ct = default)
   {
      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         await ExecuteNonQueryAsync(connection, null, "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);

         var sqliteSchema = """
            CREATE TABLE IF NOT EXISTS beskar_secret_heads (
               entity_kind INTEGER NOT NULL,
               target_name TEXT NOT NULL,
               current_version INTEGER NOT NULL,
               last_revision INTEGER NOT NULL,
               PRIMARY KEY (entity_kind, target_name)
            );
            CREATE TABLE IF NOT EXISTS beskar_secret_log (
               revision INTEGER PRIMARY KEY AUTOINCREMENT,
               entity_kind INTEGER NOT NULL,
               target_name TEXT NOT NULL,
               version INTEGER NOT NULL,
               epoch INTEGER NOT NULL,
               created_at_ticks INTEGER NOT NULL,
               payload_blob BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_beskar_secret_log_target ON beskar_secret_log (entity_kind, target_name, version);
            CREATE TABLE IF NOT EXISTS beskar_secret_snapshots (
               snapshot_revision INTEGER PRIMARY KEY,
               epoch INTEGER NOT NULL,
               created_at_ticks INTEGER NOT NULL,
               snapshot_blob BLOB NOT NULL
            );
            """;

         await ExecuteNonQueryAsync(connection, null, sqliteSchema, ct).ConfigureAwait(false);
      }
      else
      {
         var pgSchema = """
            CREATE TABLE IF NOT EXISTS beskar_secret_heads (
               entity_kind SMALLINT NOT NULL,
               target_name TEXT NOT NULL,
               current_version BIGINT NOT NULL,
               last_revision BIGINT NOT NULL,
               PRIMARY KEY (entity_kind, target_name)
            );
            CREATE TABLE IF NOT EXISTS beskar_secret_log (
               revision BIGSERIAL PRIMARY KEY,
               entity_kind SMALLINT NOT NULL,
               target_name TEXT NOT NULL,
               version BIGINT NOT NULL,
               epoch BIGINT NOT NULL,
               created_at_ticks BIGINT NOT NULL,
               payload_blob BYTEA NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_beskar_secret_log_target ON beskar_secret_log (entity_kind, target_name, version);
            CREATE TABLE IF NOT EXISTS beskar_secret_snapshots (
               snapshot_revision BIGINT PRIMARY KEY,
               epoch BIGINT NOT NULL,
               created_at_ticks BIGINT NOT NULL,
               snapshot_blob BYTEA NOT NULL
            );
            """;

         await ExecuteNonQueryAsync(connection, null, pgSchema, ct).ConfigureAwait(false);
      }
   }

   /// <inheritdoc />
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
      ArgumentNullException.ThrowIfNull(encryptedPayload);

      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         var txStarted = false;

         try
         {
            await ExecuteNonQueryAsync(connection, null, "PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);
            await ExecuteNonQueryAsync(connection, null, "BEGIN IMMEDIATE;", ct).ConfigureAwait(false);
            txStarted = true;

            var result = await AppendWithinOpenTransactionAsync(
               connection,
               transaction: null,
               entityKind,
               targetName,
               recordVersion,
               epoch,
               createdAtUtcTicks,
               encryptedPayload,
               advancesHeadVersion,
               expectedHeadVersion,
               ct).ConfigureAwait(false);

            if (result.IsSuccess)
            {
               await ExecuteNonQueryAsync(connection, null, "COMMIT;", ct).ConfigureAwait(false);
               txStarted = false;
            }
            else
            {
               await TryRollbackSqliteAsync(connection).ConfigureAwait(false);
               txStarted = false;
            }

            return result;
         }
         catch (DbException ex) when (IsSqliteBusyOrLocked(ex))
         {
            if (txStarted)
            {
               await TryRollbackSqliteAsync(connection).ConfigureAwait(false);
            }

            return new(SecretError.VersionConflict(
               $"SQLite database lock contention for '{targetName}' (ErrorCode {ex.ErrorCode.ToString(CultureInfo.InvariantCulture)})."));
         }
         catch
         {
            if (txStarted)
            {
               await TryRollbackSqliteAsync(connection).ConfigureAwait(false);
            }

            throw;
         }
      }

      await using var tx = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);

      try
      {
         await AcquirePostgreSqlGlobalLogLockAsync(connection, tx, ct).ConfigureAwait(false);

         var result = await AppendWithinOpenTransactionAsync(
            connection,
            tx,
            entityKind,
            targetName,
            recordVersion,
            epoch,
            createdAtUtcTicks,
            encryptedPayload,
            advancesHeadVersion,
            expectedHeadVersion,
            ct).ConfigureAwait(false);

         if (result.IsSuccess)
         {
            await tx.CommitAsync(ct).ConfigureAwait(false);
         }
         else
         {
            await TryRollbackTransactionAsync(tx).ConfigureAwait(false);
         }

         return result;
      }
      catch (DbException ex) when (ex.SqlState is "40001" or "23505" or "40P01")
      {
         await TryRollbackTransactionAsync(tx).ConfigureAwait(false);
         return new(SecretError.VersionConflict(
            $"Database serialization conflict for '{targetName}' (SqlState {ex.SqlState})."));
      }
      catch
      {
         await TryRollbackTransactionAsync(tx).ConfigureAwait(false);
         throw;
      }
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(
      long afterRevision,
      int maxCount,
      CancellationToken ct = default)
   {
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCount);

      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         await ExecuteNonQueryAsync(connection, null, "PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);
      }

      await using var cmd = connection.CreateCommand();
      cmd.CommandText = """
         SELECT revision, entity_kind, target_name, version, epoch, created_at_ticks, payload_blob
         FROM beskar_secret_log
         WHERE revision > @afterRevision
         ORDER BY revision ASC
         LIMIT @maxCount;
         """;

      AddParameter(cmd, "@afterRevision", afterRevision);
      AddParameter(cmd, "@maxCount", maxCount);

      var records = new List<EncryptedBackingRecord>();
      await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

      while (await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         var revision = reader.GetInt64(0);
         var entityKind = (SyncedEntityKind)checked((byte)reader.GetInt32(1));
         var targetName = reader.GetString(2);
         var version = checked((uint)reader.GetInt64(3));
         var epoch = checked((uint)reader.GetInt64(4));
         var createdTicks = reader.GetInt64(5);
         var payload = (byte[])reader.GetValue(6);

         records.Add(new EncryptedBackingRecord(revision, entityKind, targetName, version, epoch, createdTicks, payload));
      }

      return records;
   }

   /// <inheritdoc />
   public async ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default)
   {
      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         await ExecuteNonQueryAsync(connection, null, "PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);
      }

      await using var cmd = connection.CreateCommand();
      cmd.CommandText = """
         SELECT MAX(rev) FROM (
            SELECT COALESCE(MAX(revision), 0) AS rev FROM beskar_secret_log
            UNION ALL
            SELECT COALESCE(MAX(snapshot_revision), 0) AS rev FROM beskar_secret_snapshots
         ) t;
         """;

      var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
      return value is null or DBNull ? 0L : Convert.ToInt64(value, CultureInfo.InvariantCulture);
   }

   /// <inheritdoc />
   public async ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default)
   {
      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         await ExecuteNonQueryAsync(connection, null, "PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);
      }

      await using var cmd = connection.CreateCommand();
      cmd.CommandText = """
         SELECT snapshot_revision, epoch, created_at_ticks, snapshot_blob
         FROM beskar_secret_snapshots
         ORDER BY snapshot_revision DESC
         LIMIT 1;
         """;

      await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

      if (!await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         return null;
      }

      var revision = reader.GetInt64(0);
      var epoch = checked((uint)reader.GetInt64(1));
      var createdTicks = reader.GetInt64(2);
      var payload = (byte[])reader.GetValue(3);

      return new EncryptedBackingSnapshot(revision, epoch, createdTicks, payload);
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(
      long snapshotRevision,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedSnapshot,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(encryptedSnapshot);

      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         var txStarted = false;

         try
         {
            await ExecuteNonQueryAsync(connection, null, "PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);
            await ExecuteNonQueryAsync(connection, null, "BEGIN IMMEDIATE;", ct).ConfigureAwait(false);
            txStarted = true;

            var saveResult = await SaveSnapshotWithinTxAsync(connection, null, snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot, ct).ConfigureAwait(false);

            if (saveResult.IsSuccess)
            {
               await ExecuteNonQueryAsync(connection, null, "COMMIT;", ct).ConfigureAwait(false);
               txStarted = false;
            }
            else
            {
               await TryRollbackSqliteAsync(connection).ConfigureAwait(false);
               txStarted = false;
            }

            return saveResult;
         }
         catch (DbException ex) when (IsSqliteBusyOrLocked(ex))
         {
            if (txStarted)
            {
               await TryRollbackSqliteAsync(connection).ConfigureAwait(false);
            }

            return new(SecretError.VersionConflict(
               $"SQLite database lock contention during snapshot compaction at revision {snapshotRevision.ToString(CultureInfo.InvariantCulture)} (ErrorCode {ex.ErrorCode.ToString(CultureInfo.InvariantCulture)})."));
         }
         catch
         {
            if (txStarted)
            {
               await TryRollbackSqliteAsync(connection).ConfigureAwait(false);
            }

            throw;
         }
      }

      await using var tx = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);

      try
      {
         await AcquirePostgreSqlGlobalLogLockAsync(connection, tx, ct).ConfigureAwait(false);
         var saveResult = await SaveSnapshotWithinTxAsync(connection, tx, snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot, ct).ConfigureAwait(false);

         if (saveResult.IsSuccess)
         {
            await tx.CommitAsync(ct).ConfigureAwait(false);
         }
         else
         {
            await TryRollbackTransactionAsync(tx).ConfigureAwait(false);
         }

         return saveResult;
      }
      catch (DbException ex) when (ex.SqlState is "40001" or "23505" or "40P01")
      {
         await TryRollbackTransactionAsync(tx).ConfigureAwait(false);
         return new(SecretError.VersionConflict(
            $"Database serialization conflict during snapshot compaction at revision {snapshotRevision.ToString(CultureInfo.InvariantCulture)} (SqlState {ex.SqlState})."));
      }
      catch
      {
         await TryRollbackTransactionAsync(tx).ConfigureAwait(false);
         throw;
      }
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default)
   {
      await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

      if (_dialect == SecretSqlDialect.Sqlite)
      {
         await ExecuteNonQueryAsync(connection, null, "PRAGMA busy_timeout = 5000;", ct).ConfigureAwait(false);
      }

      await using var cmd = connection.CreateCommand();
      cmd.CommandText = """
         SELECT epoch FROM beskar_secret_log
         UNION
         SELECT epoch FROM beskar_secret_snapshots
         ORDER BY epoch ASC;
         """;

      var epochs = new List<uint>();
      await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

      while (await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         epochs.Add(checked((uint)reader.GetInt64(0)));
      }

      return epochs;
   }

   private static async ValueTask<VoidResult<SecretError>> SaveSnapshotWithinTxAsync(
      DbConnection connection,
      DbTransaction? transaction,
      long snapshotRevision,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedSnapshot,
      CancellationToken ct)
   {
      long? existingRevision = null;
      uint existingEpoch = 0;

      await using (var checkCmd = connection.CreateCommand())
      {
         checkCmd.Transaction = transaction;
         checkCmd.CommandText = """
            SELECT snapshot_revision, epoch
            FROM beskar_secret_snapshots
            ORDER BY snapshot_revision DESC
            LIMIT 1;
            """;

         await using var reader = await checkCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

         if (await reader.ReadAsync(ct).ConfigureAwait(false))
         {
            existingRevision = reader.GetInt64(0);
            existingEpoch = checked((uint)reader.GetInt64(1));
         }
      }

      uint maxLogEpoch = 0;

      await using (var logEpochCmd = connection.CreateCommand())
      {
         logEpochCmd.Transaction = transaction;
         logEpochCmd.CommandText = "SELECT COALESCE(MAX(epoch), 0) FROM beskar_secret_log;";
         var value = await logEpochCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);

         if (value is not null and not DBNull)
         {
            maxLogEpoch = checked((uint)Convert.ToInt64(value, CultureInfo.InvariantCulture));
         }
      }

      var minAllowedEpoch = Math.Max(existingEpoch, maxLogEpoch);

      if (minAllowedEpoch > 0 && epoch < minAllowedEpoch)
      {
         return new(SecretError.OperationGuarded(
            $"Refusing to downgrade snapshot sealing epoch from {minAllowedEpoch.ToString(CultureInfo.InvariantCulture)} to {epoch.ToString(CultureInfo.InvariantCulture)}."));
      }

      if (existingRevision.HasValue)
      {
         if (snapshotRevision < existingRevision.Value)
         {
            return new(SecretError.VersionConflict(
               $"Refusing to save stale snapshot at revision {snapshotRevision.ToString(CultureInfo.InvariantCulture)}; store already has snapshot revision {existingRevision.Value.ToString(CultureInfo.InvariantCulture)}."));
         }

         if (snapshotRevision == existingRevision.Value && epoch == existingEpoch)
         {
            await using var pruneExisting = connection.CreateCommand();
            pruneExisting.Transaction = transaction;
            pruneExisting.CommandText = "DELETE FROM beskar_secret_log WHERE revision <= @rev;";
            AddParameter(pruneExisting, "@rev", snapshotRevision);
            await pruneExisting.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return new();
         }
      }

      await using (var delOldSnaps = connection.CreateCommand())
      {
         delOldSnaps.Transaction = transaction;
         delOldSnaps.CommandText = "DELETE FROM beskar_secret_snapshots WHERE snapshot_revision <= @rev;";
         AddParameter(delOldSnaps, "@rev", snapshotRevision);
         await delOldSnaps.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await using (var insSnap = connection.CreateCommand())
      {
         insSnap.Transaction = transaction;
         insSnap.CommandText = """
            INSERT INTO beskar_secret_snapshots (snapshot_revision, epoch, created_at_ticks, snapshot_blob)
            VALUES (@rev, @epoch, @createdAtTicks, @blob);
            """;

         AddParameter(insSnap, "@rev", snapshotRevision);
         AddParameter(insSnap, "@epoch", (long)epoch);
         AddParameter(insSnap, "@createdAtTicks", createdAtUtcTicks);
         AddParameter(insSnap, "@blob", encryptedSnapshot);
         await insSnap.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await using (var delLog = connection.CreateCommand())
      {
         delLog.Transaction = transaction;
         delLog.CommandText = "DELETE FROM beskar_secret_log WHERE revision <= @rev;";
         AddParameter(delLog, "@rev", snapshotRevision);
         await delLog.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      return new();
   }

   private async ValueTask<Result<long, SecretError>> AppendWithinOpenTransactionAsync(
      DbConnection connection,
      DbTransaction? transaction,
      SyncedEntityKind entityKind,
      string targetName,
      uint recordVersion,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedPayload,
      bool advancesHeadVersion,
      uint? expectedHeadVersion,
      CancellationToken ct)
   {
      var currentHead = await ReadCurrentHeadVersionAsync(connection, transaction, entityKind, targetName, ct).ConfigureAwait(false);

      if (expectedHeadVersion.HasValue && currentHead != expectedHeadVersion.Value)
      {
         return new(SecretError.VersionConflict(
            $"Target '{targetName}' expected head version {expectedHeadVersion.Value.ToString(CultureInfo.InvariantCulture)}, but database is at {currentHead.ToString(CultureInfo.InvariantCulture)}."));
      }

      var newHeadVersion = currentHead;

      if (advancesHeadVersion)
      {
         if (currentHead == uint.MaxValue)
         {
            return new(SecretError.VersionConflict(
               $"Target '{targetName}' has reached the maximum version limit."));
         }

         var expectedNext = currentHead + 1;

         if (recordVersion != expectedNext)
         {
            return new(SecretError.VersionConflict(
               $"Target '{targetName}' version conflict: expected next version {expectedNext.ToString(CultureInfo.InvariantCulture)}, received {recordVersion.ToString(CultureInfo.InvariantCulture)}."));
         }

         newHeadVersion = recordVersion;
      }

      var revision = await InsertLogRecordAsync(
         connection,
         transaction,
         entityKind,
         targetName,
         recordVersion,
         epoch,
         createdAtUtcTicks,
         encryptedPayload,
         ct).ConfigureAwait(false);

      await UpsertHeadVersionAsync(connection, transaction, entityKind, targetName, newHeadVersion, revision, ct).ConfigureAwait(false);
      return new(revision);
   }

   private async ValueTask<uint> ReadCurrentHeadVersionAsync(
      DbConnection connection,
      DbTransaction? transaction,
      SyncedEntityKind entityKind,
      string targetName,
      CancellationToken ct)
   {
      await using var cmd = connection.CreateCommand();
      cmd.Transaction = transaction;
      cmd.CommandText = _dialect == SecretSqlDialect.PostgreSql
         ? "SELECT current_version FROM beskar_secret_heads WHERE entity_kind = @entityKind AND target_name = @targetName FOR UPDATE;"
         : "SELECT current_version FROM beskar_secret_heads WHERE entity_kind = @entityKind AND target_name = @targetName;";

      AddParameter(cmd, "@entityKind", (int)entityKind);
      AddParameter(cmd, "@targetName", targetName);

      var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
      return value is null or DBNull ? 0u : checked((uint)Convert.ToInt64(value, CultureInfo.InvariantCulture));
   }

   private async ValueTask<long> InsertLogRecordAsync(
      DbConnection connection,
      DbTransaction? transaction,
      SyncedEntityKind entityKind,
      string targetName,
      uint recordVersion,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedPayload,
      CancellationToken ct)
   {
      await using var cmd = connection.CreateCommand();
      cmd.Transaction = transaction;
      cmd.CommandText = _dialect == SecretSqlDialect.Sqlite
         ? """
            INSERT INTO beskar_secret_log (entity_kind, target_name, version, epoch, created_at_ticks, payload_blob)
            VALUES (@entityKind, @targetName, @version, @epoch, @createdAtTicks, @payloadBlob);
            SELECT last_insert_rowid();
            """
         : """
            INSERT INTO beskar_secret_log (entity_kind, target_name, version, epoch, created_at_ticks, payload_blob)
            VALUES (@entityKind, @targetName, @version, @epoch, @createdAtTicks, @payloadBlob)
            RETURNING revision;
            """;

      AddParameter(cmd, "@entityKind", (int)entityKind);
      AddParameter(cmd, "@targetName", targetName);
      AddParameter(cmd, "@version", (long)recordVersion);
      AddParameter(cmd, "@epoch", (long)epoch);
      AddParameter(cmd, "@createdAtTicks", createdAtUtcTicks);
      AddParameter(cmd, "@payloadBlob", encryptedPayload);

      var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
      return Convert.ToInt64(value, CultureInfo.InvariantCulture);
   }

   private static async ValueTask UpsertHeadVersionAsync(
      DbConnection connection,
      DbTransaction? transaction,
      SyncedEntityKind entityKind,
      string targetName,
      uint currentVersion,
      long lastRevision,
      CancellationToken ct)
   {
      await using var cmd = connection.CreateCommand();
      cmd.Transaction = transaction;
      cmd.CommandText = """
         INSERT INTO beskar_secret_heads (entity_kind, target_name, current_version, last_revision)
         VALUES (@entityKind, @targetName, @currentVersion, @lastRevision)
         ON CONFLICT (entity_kind, target_name)
         DO UPDATE SET current_version = excluded.current_version, last_revision = excluded.last_revision;
         """;

      AddParameter(cmd, "@entityKind", (int)entityKind);
      AddParameter(cmd, "@targetName", targetName);
      AddParameter(cmd, "@currentVersion", (long)currentVersion);
      AddParameter(cmd, "@lastRevision", lastRevision);

      await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
   }

   private static async ValueTask AcquirePostgreSqlGlobalLogLockAsync(
      DbConnection connection,
      DbTransaction transaction,
      CancellationToken ct)
   {
      const long globalLogLockKey = 0x42534B534C4F4731L;

      await using var cmd = connection.CreateCommand();
      cmd.Transaction = transaction;
      cmd.CommandText = "SELECT pg_advisory_xact_lock(@lockKey);";
      AddParameter(cmd, "@lockKey", globalLogLockKey);
      await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
   }

   private async ValueTask<DbConnection> OpenConnectionAsync(CancellationToken ct)
   {
      var conn = await _connectionFactory(ct).ConfigureAwait(false);

      if (conn.State != ConnectionState.Open)
      {
         await conn.OpenAsync(ct).ConfigureAwait(false);
      }

      return conn;
   }

   private static bool IsSqliteBusyOrLocked(DbException ex)
      => ex.IsTransient
         || ex.ErrorCode is 5 or 6
         || ex.Message.Contains("SQLite Error 5:", StringComparison.OrdinalIgnoreCase)
         || ex.Message.Contains("SQLite Error 6:", StringComparison.OrdinalIgnoreCase)
         || ex.Message.Contains("database is locked", StringComparison.OrdinalIgnoreCase)
         || ex.Message.Contains("database table is locked", StringComparison.OrdinalIgnoreCase);

   private static async ValueTask TryRollbackSqliteAsync(DbConnection connection)
   {
      if (connection.State != ConnectionState.Open)
      {
         return;
      }

      try
      {
         await ExecuteNonQueryAsync(connection, null, "ROLLBACK;", CancellationToken.None).ConfigureAwait(false);
      }
      catch
      {
         // ignored
      }
   }

   private static async ValueTask TryRollbackTransactionAsync(DbTransaction transaction)
   {
      try
      {
         await transaction.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
      }
      catch
      {
         // ignored
      }
   }

   private static async ValueTask ExecuteNonQueryAsync(
      DbConnection connection,
      DbTransaction? transaction,
      string sql,
      CancellationToken ct)
   {
      await using var cmd = connection.CreateCommand();
      cmd.Transaction = transaction;
      cmd.CommandText = sql;
      await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
   }

   private static void AddParameter(DbCommand command, string name, object value)
   {
      var parameter = command.CreateParameter();
      parameter.ParameterName = name;
      parameter.Value = value;
      command.Parameters.Add(parameter);
   }
}
