using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Interfaces;

/// <summary>
/// Persistence contract for an append-only, monotonically revisioned, AEAD-encrypted secret and key log.
/// </summary>
public interface ISecretBackingStore
{
   /// <summary>Ensures underlying tables, indexes, or storage structures exist.</summary>
   public ValueTask EnsureInitializedAsync(CancellationToken ct = default);

   /// <summary>
   /// Atomically appends an encrypted mutation record, enforcing compare-and-swap on <paramref name="expectedHeadVersion"/>
   /// when <paramref name="advancesHeadVersion"/> is <see langword="true"/>, and returns the assigned monotonic revision.
   /// </summary>
   public ValueTask<Result<long, SecretError>> AppendMutationAsync(
      SyncedEntityKind entityKind,
      string targetName,
      uint recordVersion,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedPayload,
      bool advancesHeadVersion,
      uint? expectedHeadVersion,
      CancellationToken ct = default);

   /// <summary>
   /// Reads up to <paramref name="maxCount"/> committed encrypted records strictly newer than <paramref name="afterRevision"/>
   /// in ascending revision order.
   /// </summary>
   public ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(
      long afterRevision,
      int maxCount,
      CancellationToken ct = default);

   /// <summary>Returns the highest committed revision currently in the backing store (0 if empty).</summary>
   public ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default);

   /// <summary>Reads the most recent compacted encrypted snapshot, or <see langword="null"/> if no snapshot has been taken yet.</summary>
   public ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default);

   /// <summary>
   /// Atomically persists an encrypted snapshot at <paramref name="snapshotRevision"/> and physically deletes
   /// all historical log rows with <c>revision &lt;= snapshotRevision</c>.
   /// Rejects stale snapshots whose revision or sealing epoch would downgrade the existing compacted snapshot.
   /// </summary>
   public ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(
      long snapshotRevision,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedSnapshot,
      CancellationToken ct = default);

   /// <summary>
   /// Returns all distinct sealing epoch identifiers currently referenced by any uncompacted log row
   /// or persisted snapshot, ordered ascending. Used to verify an epoch is unused before retirement.
   /// </summary>
   public ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default);
}
