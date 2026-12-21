using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Tests.Support;

public sealed class FaultySecretBackingStore : ISecretBackingStore
{
   private readonly ISecretBackingStore _inner;

   public FaultySecretBackingStore(ISecretBackingStore inner)
   {
      _inner = inner;
   }

   public bool FailInitialize { get; set; }

   public ValueTask EnsureInitializedAsync(CancellationToken ct = default)
   {
      if (FailInitialize)
      {
         throw new InvalidOperationException("Simulated transient database outage.");
      }

      return _inner.EnsureInitializedAsync(ct);
   }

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
      => _inner.AppendMutationAsync(
         entityKind,
         targetName,
         recordVersion,
         epoch,
         createdAtUtcTicks,
         encryptedPayload,
         advancesHeadVersion,
         expectedHeadVersion,
         ct);

   public ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(
      long afterRevision,
      int maxCount,
      CancellationToken ct = default)
      => _inner.ReadChangesSinceAsync(afterRevision, maxCount, ct);

   public ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default)
      => _inner.GetLatestRevisionAsync(ct);

   public ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default)
      => _inner.ReadLatestSnapshotAsync(ct);

   public ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(
      long snapshotRevision,
      uint epoch,
      long createdAtUtcTicks,
      byte[] encryptedSnapshot,
      CancellationToken ct = default)
      => _inner.SaveSnapshotAndCompactAsync(snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot, ct);

   public ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default)
      => _inner.GetReferencedEpochsAsync(ct);
}
