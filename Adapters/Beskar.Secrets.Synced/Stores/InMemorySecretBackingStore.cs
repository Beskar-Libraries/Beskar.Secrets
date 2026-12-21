using System.Globalization;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Stores;

/// <summary>
/// Thread-safe in-memory <see cref="ISecretBackingStore"/> for local testing, benchmarks, and chaos simulations.
/// </summary>
public sealed class InMemorySecretBackingStore : ISecretBackingStore
{
   private readonly Lock _gate = new();
   private readonly List<EncryptedBackingRecord> _log = [];
   private readonly Dictionary<(SyncedEntityKind Kind, string Name), uint> _heads = [];
   private EncryptedBackingSnapshot? _latestSnapshot;
   private long _revision;

   /// <inheritdoc />
   public ValueTask EnsureInitializedAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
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
   {
      ct.ThrowIfCancellationRequested();
      ArgumentNullException.ThrowIfNull(encryptedPayload);

      lock (_gate)
      {
         var key = (entityKind, targetName);
         _heads.TryGetValue(key, out var currentHead);

         if (expectedHeadVersion.HasValue && currentHead != expectedHeadVersion.Value)
         {
            return ValueTask.FromResult<Result<long, SecretError>>(new(SecretError.VersionConflict(
               $"Target '{targetName}' expected head version {expectedHeadVersion.Value.ToString(CultureInfo.InvariantCulture)}, but store is at {currentHead.ToString(CultureInfo.InvariantCulture)}.")));
         }

         if (advancesHeadVersion)
         {
            if (currentHead == uint.MaxValue)
            {
               return ValueTask.FromResult<Result<long, SecretError>>(new(SecretError.VersionConflict(
                  $"Target '{targetName}' has reached the maximum version limit.")));
            }

            var expectedNext = currentHead + 1;

            if (recordVersion != expectedNext)
            {
               return ValueTask.FromResult<Result<long, SecretError>>(new(SecretError.VersionConflict(
                  $"Target '{targetName}' version mismatch: expected {expectedNext.ToString(CultureInfo.InvariantCulture)}, got {recordVersion.ToString(CultureInfo.InvariantCulture)}.")));
            }

            _heads[key] = recordVersion;
         }

         var nextRev = ++_revision;
         var record = new EncryptedBackingRecord(
            nextRev,
            entityKind,
            targetName,
            recordVersion,
            epoch,
            createdAtUtcTicks,
            encryptedPayload.ToArray());

         _log.Add(record);
         return ValueTask.FromResult<Result<long, SecretError>>(new(nextRev));
      }
   }

   /// <inheritdoc />
   public ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(
      long afterRevision,
      int maxCount,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCount);

      lock (_gate)
      {
         var results = new List<EncryptedBackingRecord>();

         for (var i = 0; i < _log.Count && results.Count < maxCount; i++)
         {
            if (_log[i].Revision > afterRevision)
            {
               results.Add(_log[i]);
            }
         }

         return ValueTask.FromResult<IReadOnlyList<EncryptedBackingRecord>>(results);
      }
   }

   /// <inheritdoc />
   public ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         return ValueTask.FromResult(_revision);
      }
   }

   /// <inheritdoc />
   public ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         return ValueTask.FromResult(_latestSnapshot);
      }
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(
      long snapshotRevision,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedSnapshot,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ArgumentNullException.ThrowIfNull(encryptedSnapshot);

      lock (_gate)
      {
         uint maxLogEpoch = 0;

         for (var i = 0; i < _log.Count; i++)
         {
            if (_log[i].Epoch > maxLogEpoch)
            {
               maxLogEpoch = _log[i].Epoch;
            }
         }

         var existingEpoch = _latestSnapshot.HasValue ? _latestSnapshot.Value.Epoch : 0u;
         var minAllowedEpoch = Math.Max(existingEpoch, maxLogEpoch);

         if (minAllowedEpoch > 0 && epoch < minAllowedEpoch)
         {
            return ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.OperationGuarded(
               $"Refusing to downgrade snapshot sealing epoch from {minAllowedEpoch.ToString(CultureInfo.InvariantCulture)} to {epoch.ToString(CultureInfo.InvariantCulture)}.")));
         }

         if (_latestSnapshot is { } existing)
         {
            if (snapshotRevision < existing.SnapshotRevision)
            {
               return ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.VersionConflict(
                  $"Refusing to save stale snapshot at revision {snapshotRevision.ToString(CultureInfo.InvariantCulture)}; store already has snapshot revision {existing.SnapshotRevision.ToString(CultureInfo.InvariantCulture)}.")));
            }

            if (snapshotRevision == existing.SnapshotRevision && epoch == existing.Epoch)
            {
               _log.RemoveAll(r => r.Revision <= snapshotRevision);
               return ValueTask.FromResult<VoidResult<SecretError>>(new());
            }
         }

         _latestSnapshot = new EncryptedBackingSnapshot(snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot.ToArray());
         _log.RemoveAll(r => r.Revision <= snapshotRevision);
         return ValueTask.FromResult<VoidResult<SecretError>>(new());
      }
   }

   /// <inheritdoc />
   public ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      lock (_gate)
      {
         var seen = new SortedSet<uint>();

         for (var i = 0; i < _log.Count; i++)
         {
            seen.Add(_log[i].Epoch);
         }

         if (_latestSnapshot is { } snap)
         {
            seen.Add(snap.Epoch);
         }

         return ValueTask.FromResult<IReadOnlyList<uint>>([.. seen]);
      }
   }
}
