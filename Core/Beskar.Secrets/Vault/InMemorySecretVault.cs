using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Buffers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;

namespace Beskar.Secrets.Vault;

/// <summary>
/// Thread-safe, enterprise-grade in-memory <see cref="ISecretVault"/> supporting optimistic concurrency,
/// version retention limits with BYOK retention guards, non-sensitive tags, soft-delete/undelete/permanent-destroy,
/// live change observers, deterministic TTL expiration via <see cref="TimeProvider"/>, and binary snapshot serialization.
/// </summary>
public sealed class InMemorySecretVault : ISecretVault
{
   private const uint SnapshotMagic = 0x53454356;
   private const byte SnapshotVersion = 2;

   private readonly Lock _gate = new();
   private readonly Dictionary<string, List<StoredSecretRecord>> _secrets = new(StringComparer.Ordinal);
   private readonly List<ISecretChangeObserver> _observers = [];
   private readonly TimeProvider _timeProvider;
   private readonly ISecretAuditSink _auditSink;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="InMemorySecretVault"/>.</summary>
   public InMemorySecretVault(
      TimeProvider? timeProvider = null,
      ISecretAuditSink? auditSink = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _auditSink = auditSink ?? NullSecretAuditSink.Instance;
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Get(name, version));
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(
      string name,
      uint version,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Get(name, version, includeExpired: true));
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(
      string name,
      ReadOnlyMemory<byte> value,
      SecretPutOptions options = default,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Set(name, value.Span, options));
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Delete(name));
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> UndeleteAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Undelete(name));
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<SecretError>> DestroyAsync(
      string name,
      uint? version = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Destroy(name, version));
   }

   /// <inheritdoc />
   public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(GetMetadata(name));
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(
      string name,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(GetVersions(name));
   }

   /// <inheritdoc />
   public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(
      string? prefix = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult<Result<IReadOnlyList<string>, SecretError>>(new(ListNames(prefix)));
   }

   /// <inheritdoc />
   public IDisposable Subscribe(ISecretChangeObserver observer)
   {
      ArgumentNullException.ThrowIfNull(observer);

      lock (_gate)
      {
         ThrowIfDisposed();
         _observers.Add(observer);
      }

      return new SecretChangeSubscription(() =>
      {
         lock (_gate)
         {
            _observers.Remove(observer);
         }
      });
   }

   /// <summary>Synchronously retrieves a secret version without async overhead.</summary>
   public Result<SecretEntry, SecretError> Get(string name, uint? version = null, bool includeExpired = false)
   {
      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      Result<SecretEntry, SecretError> result;
      SecretAuditEvent? pendingAudit = null;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            SecretMetrics.RecordVaultRead(hit: false);
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, version ?? 0, succeeded: false, SecretErrorCode.NotFound);
            result = new(SecretError.NotFound(name));
         }
         else
         {
            var target = version.HasValue ? FindVersion(versions, version.Value) : versions[^1];

            if (target is null)
            {
               SecretMetrics.RecordVaultRead(hit: false);
               pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, version ?? 0, succeeded: false, SecretErrorCode.NotFound);
               result = new(SecretError.NotFound(name));
            }
            else if (target.Metadata.IsDestroyed)
            {
               SecretMetrics.RecordVaultRead(hit: false);
               pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: false, SecretErrorCode.SecretDestroyed);
               result = new(SecretError.Create(
                  SecretErrorCode.SecretDestroyed,
                  $"Secret '{name}' version {target.Metadata.Version.ToString(CultureInfo.InvariantCulture)} has been permanently destroyed."));
            }
            else if (target.Metadata.IsDeleted || target.Lease is null)
            {
               SecretMetrics.RecordVaultRead(hit: false);
               pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: false, SecretErrorCode.NotFound);
               result = new(SecretError.NotFound(name));
            }
            else
            {
               var now = _timeProvider.GetUtcNow();
               var allowExpiredRead = includeExpired && version.HasValue;

               if (!allowExpiredRead && target.Metadata.ExpiresAt.HasValue && now >= target.Metadata.ExpiresAt.Value)
               {
                  SecretMetrics.RecordVaultRead(hit: false);
                  pendingAudit = CreateAuditEvent(now, SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: false, SecretErrorCode.SecretExpired);
                  result = new(SecretError.Create(
                     SecretErrorCode.SecretExpired,
                     $"Secret '{name}' version {target.Metadata.Version.ToString(CultureInfo.InvariantCulture)} has expired."));
               }
               else
               {
                  var leaseCopy = SecretLease.CopyFrom(target.Lease.AsSpan());
                  SecretMetrics.RecordVaultRead(hit: true);
                  pendingAudit = CreateAuditEvent(now, SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: true);
                  result = new(new SecretEntry(target.Metadata, leaseCopy));
               }
            }
         }
      }

      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>Synchronously stores a secret version with optional TTL, optimistic concurrency, tags, and max-version retention.</summary>
   public Result<SecretMetadata, SecretError> Set(
      string name,
      ReadOnlySpan<byte> value,
      SecretPutOptions options = default)
   {
      var now = _timeProvider.GetUtcNow();

      if (!TryComputeExpiresAt(now, options.TimeToLive, out var expiresAt))
      {
         return new(SecretError.InvalidArgument("TimeToLive must be positive and within the valid timestamp range."));
      }

      return SetDeterministic(name, value, now, expiresAt, options.ExpectedVersion, options.MaxVersions, options.Tags);
   }

   /// <summary>Deterministically writes a secret version using caller-supplied timestamps (used by synced cluster log replay).</summary>
   public Result<SecretMetadata, SecretError> SetDeterministic(
      string name,
      ReadOnlySpan<byte> value,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt,
      uint? expectedVersion = null,
      int maxVersions = 0,
      IReadOnlyDictionary<string, string>? tags = null)
   {
      var result = SetDeterministicCore(name, value, createdAt, expiresAt, expectedVersion, maxVersions, tags, deferSuccessSideEffects: false, out var pendingEvent, out var observersSnapshot, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         NotifyObservers(observersSnapshot, pendingEvent.Value);
      }

      return result;
   }

   /// <summary>Soft-deletes a secret so it can later be recovered via <see cref="Undelete"/> or permanently shredded via <see cref="Destroy"/>.</summary>
   public VoidResult<SecretError> Delete(string name)
      => DeleteDeterministic(name, _timeProvider.GetUtcNow());

   /// <summary>Deterministically soft-deletes a named secret using a caller-supplied timestamp.</summary>
   public VoidResult<SecretError> DeleteDeterministic(string name, DateTimeOffset deletedAt)
   {
      var result = DeleteDeterministicCore(name, deletedAt, deferSuccessSideEffects: false, out var pendingEvent, out var observersSnapshot, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         NotifyObservers(observersSnapshot, pendingEvent.Value);
      }

      return result;
   }

   /// <summary>Restores a previously soft-deleted secret.</summary>
   public VoidResult<SecretError> Undelete(string name)
      => UndeleteDeterministic(name, _timeProvider.GetUtcNow());

   /// <summary>Deterministically restores a previously soft-deleted secret using a caller-supplied timestamp.</summary>
   public VoidResult<SecretError> UndeleteDeterministic(string name, DateTimeOffset restoredAt)
   {
      var result = UndeleteDeterministicCore(name, restoredAt, deferSuccessSideEffects: false, out var pendingEvent, out var observersSnapshot, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         NotifyObservers(observersSnapshot, pendingEvent.Value);
      }

      return result;
   }

   /// <summary>Permanently zeroes and shreds a specific version (or all versions) of a secret.</summary>
   public VoidResult<SecretError> Destroy(string name, uint? version = null)
      => DestroyDeterministic(name, version, _timeProvider.GetUtcNow());

   /// <summary>Deterministically zeroes and destroys one or all versions of a secret.</summary>
   public VoidResult<SecretError> DestroyDeterministic(string name, uint? version, DateTimeOffset destroyedAt)
   {
      var result = DestroyDeterministicCore(name, version, destroyedAt, deferSuccessSideEffects: false, out var pendingEvent, out var observersSnapshot, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);

      if (pendingEvent.HasValue)
      {
         NotifyObservers(observersSnapshot, pendingEvent.Value);
      }

      return result;
   }

   /// <summary>Synchronously retrieves metadata for the latest version of a secret.</summary>
   public Result<SecretMetadata, SecretError> GetMetadata(string name)
   {
      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            return new(SecretError.NotFound(name));
         }

         var latest = versions[^1].Metadata;

         if (latest.IsDestroyed)
         {
            return new(SecretError.Create(SecretErrorCode.SecretDestroyed, $"Secret '{name}' has been permanently destroyed."));
         }

         if (latest.IsDeleted)
         {
            return new(SecretError.NotFound(name));
         }

         return new(latest);
      }
   }

   /// <summary>Synchronously retrieves non-sensitive metadata for all retained versions of a secret.</summary>
   public Result<IReadOnlyList<SecretMetadata>, SecretError> GetVersions(string name)
   {
      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            return new(SecretError.NotFound(name));
         }

         var list = new List<SecretMetadata>(versions.Count);

         for (var i = 0; i < versions.Count; i++)
         {
            list.Add(versions[i].Metadata);
         }

         return new(list);
      }
   }

   /// <summary>Lists all currently active, non-deleted, non-expired secret names optionally filtered by <paramref name="prefix"/>.</summary>
   public IReadOnlyList<string> ListNames(string? prefix = null)
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         var now = _timeProvider.GetUtcNow();
         var names = new List<string>();

         foreach (var pair in _secrets)
         {
            if (pair.Value.Count == 0)
            {
               continue;
            }

            if (!string.IsNullOrEmpty(prefix) && !pair.Key.StartsWith(prefix, StringComparison.Ordinal))
            {
               continue;
            }

            var latest = pair.Value[^1].Metadata;

            if (latest.IsDeleted || latest.IsDestroyed)
            {
               continue;
            }

            if (latest.ExpiresAt.HasValue && now >= latest.ExpiresAt.Value)
            {
               continue;
            }

            names.Add(pair.Key);
         }

         names.Sort(StringComparer.Ordinal);
         return names;
      }
   }

   /// <summary>
   /// Serializes all stored secret versions, flags, and tags into a binary snapshot buffer.
   /// Caller must encrypt this snapshot before storing or transmitting.
   /// </summary>
   public SecretLease ExportBinarySnapshot()
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         var totalCount = 0;
         var exactSize = 9;

         foreach (var list in _secrets.Values)
         {
            totalCount = checked(totalCount + list.Count);

            foreach (var record in list)
            {
               var nameByteCount = Encoding.UTF8.GetByteCount(record.Metadata.Name);
               var valueLen = record.Lease is not null && !record.Lease.IsDisposed ? record.Lease.Length : 0;

               exactSize = checked(exactSize + 4 + nameByteCount + 4 + 8 + 1 + (record.Metadata.ExpiresAt.HasValue ? 8 : 0) + 1 + 1 + 4);

               if (record.Metadata.Tags is not null)
               {
                  foreach (var tag in record.Metadata.Tags)
                  {
                     exactSize = checked(exactSize + 4 + Encoding.UTF8.GetByteCount(tag.Key) + 4 + Encoding.UTF8.GetByteCount(tag.Value));
                  }
               }

               exactSize = checked(exactSize + 4 + valueLen);
            }
         }

         using var buffer = new SpanOwner<byte>(exactSize, clearArray: true);

         try
         {
            using var writer = new ByteWriter(buffer.Span);

            writer.WriteBigEndian(SnapshotMagic);
            writer.WriteByte(SnapshotVersion);
            writer.WriteBigEndian(totalCount);

            foreach (var list in _secrets.Values)
            {
               foreach (var record in list)
               {
                  var nameByteCount = Encoding.UTF8.GetByteCount(record.Metadata.Name);

                  writer.WriteBigEndian(nameByteCount);
                  writer.WriteString(record.Metadata.Name, Encoding.UTF8);
                  writer.WriteBigEndian(record.Metadata.Version);
                  writer.WriteBigEndian(record.Metadata.CreatedAt.UtcTicks);

                  if (record.Metadata.ExpiresAt.HasValue)
                  {
                     writer.WriteByte(1);
                     writer.WriteBigEndian(record.Metadata.ExpiresAt.Value.UtcTicks);
                  }
                  else
                  {
                     writer.WriteByte(0);
                  }

                  writer.WriteByte(record.Metadata.IsDeleted ? (byte)1 : (byte)0);
                  writer.WriteByte(record.Metadata.IsDestroyed ? (byte)1 : (byte)0);

                  if (record.Metadata.Tags is { Count: > 0 } tags)
                  {
                     writer.WriteBigEndian(tags.Count);

                     foreach (var tag in tags)
                     {
                        writer.WriteBigEndian(Encoding.UTF8.GetByteCount(tag.Key));
                        writer.WriteString(tag.Key, Encoding.UTF8);
                        writer.WriteBigEndian(Encoding.UTF8.GetByteCount(tag.Value));
                        writer.WriteString(tag.Value, Encoding.UTF8);
                     }
                  }
                  else
                  {
                     writer.WriteBigEndian(0);
                  }

                  if (record.Lease is not null && !record.Lease.IsDisposed)
                  {
                     var span = record.Lease.AsSpan();
                     writer.WriteBigEndian(span.Length);
                     writer.WriteBytes(span);
                  }
                  else
                  {
                     writer.WriteBigEndian(0);
                  }
               }
            }

            return SecretLease.CopyFrom(writer.WrittenSpan);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(buffer.Span);
         }
      }
   }

   /// <summary>
   /// Replaces all secrets from a binary snapshot produced by <see cref="ExportBinarySnapshot"/>.
   /// When <paramref name="notifyObservers"/> is <see langword="true"/>, diffs changes against the previous
   /// in-memory state and dispatches <see cref="SecretChangeEvent"/> notifications to registered observers.
   /// </summary>
   public VoidResult<SecretError> RestoreBinarySnapshot(ReadOnlySpan<byte> snapshot, bool notifyObservers = false)
   {
      var result = RestoreBinarySnapshotCore(snapshot, notifyObservers, out var pendingEvents, out var observersSnapshot);

      if (result.IsSuccess && pendingEvents is not null)
      {
         for (var i = 0; i < pendingEvents.Count; i++)
         {
            NotifyObservers(observersSnapshot, pendingEvents[i]);
         }
      }

      return result;
   }

   internal VoidResult<SecretError> RestoreBinarySnapshotDeferred(
      ReadOnlySpan<byte> snapshot,
      bool notifyObservers,
      out List<SecretChangeEvent>? pendingEvents)
      => RestoreBinarySnapshotCore(snapshot, notifyObservers, out pendingEvents, out _);

   private VoidResult<SecretError> RestoreBinarySnapshotCore(
      ReadOnlySpan<byte> snapshot,
      bool notifyObservers,
      out List<SecretChangeEvent>? pendingEvents,
      out ISecretChangeObserver[] observersSnapshot)
   {
      pendingEvents = null;
      observersSnapshot = [];

      if (snapshot.Length < 9)
      {
         return new(SecretError.CorruptedData("Vault snapshot is truncated."));
      }

      var reader = new ByteReader(snapshot);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != SnapshotMagic)
      {
         return new(SecretError.CorruptedData("Invalid vault snapshot header."));
      }

      var version = reader.ReadByte();

      if (version != SnapshotVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported vault snapshot version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      var count = reader.ReadBigEndian<int>();

      if (count < 0)
      {
         return new(SecretError.CorruptedData("Invalid secret count in snapshot."));
      }

      var restored = new Dictionary<string, List<StoredSecretRecord>>(StringComparer.Ordinal);
      var committed = false;

      try
      {
         for (var i = 0; i < count; i++)
         {
            if (reader.BytesRemaining < 4)
            {
               return new(SecretError.CorruptedData("Truncated secret entry in snapshot."));
            }

            var nameLen = reader.ReadBigEndian<int>();

            if (nameLen <= 0 || nameLen > reader.BytesRemaining)
            {
               return new(SecretError.CorruptedData("Invalid secret name length in snapshot."));
            }

            var name = Encoding.UTF8.GetString(reader.ReadBytes(nameLen));

            if (string.IsNullOrWhiteSpace(name))
            {
               return new(SecretError.CorruptedData("Secret name in snapshot must not be empty."));
            }

            var secretVersion = reader.ReadBigEndian<uint>();

            if (secretVersion == 0)
            {
               return new(SecretError.CorruptedData("Secret version in snapshot must be greater than zero."));
            }

            var createdTicks = reader.ReadBigEndian<long>();
            var hasExpiryByte = reader.ReadByte();

            if (hasExpiryByte > 1)
            {
               return new(SecretError.CorruptedData("Invalid expiry flag in snapshot."));
            }

            var hasExpiry = hasExpiryByte == 1;
            DateTimeOffset? expiresAt = hasExpiry ? new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero) : null;
            var isDeletedByte = reader.ReadByte();
            var isDestroyedByte = reader.ReadByte();

            if (isDeletedByte > 1 || isDestroyedByte > 1)
            {
               return new(SecretError.CorruptedData("Invalid lifecycle flag in snapshot."));
            }

            var isDeleted = isDeletedByte == 1;
            var isDestroyed = isDestroyedByte == 1;
            var tagCount = reader.ReadBigEndian<int>();

            if (tagCount < 0 || tagCount > reader.BytesRemaining / 8)
            {
               return new(SecretError.CorruptedData("Invalid tag count in snapshot."));
            }

            IReadOnlyDictionary<string, string>? tags = null;

            if (tagCount > 0)
            {
               var tagDict = new Dictionary<string, string>(tagCount, StringComparer.Ordinal);

               for (var t = 0; t < tagCount; t++)
               {
                  var kLen = reader.ReadBigEndian<int>();

                  if (kLen < 0 || kLen > reader.BytesRemaining)
                  {
                     return new(SecretError.CorruptedData("Invalid tag key length in snapshot."));
                  }

                  var k = Encoding.UTF8.GetString(reader.ReadBytes(kLen));
                  var vLen = reader.ReadBigEndian<int>();

                  if (vLen < 0 || vLen > reader.BytesRemaining)
                  {
                     return new(SecretError.CorruptedData("Invalid tag value length in snapshot."));
                  }

                  var v = Encoding.UTF8.GetString(reader.ReadBytes(vLen));
                  tagDict[k] = v;
               }

               tags = new ReadOnlyDictionary<string, string>(tagDict);
            }

            var valueLen = reader.ReadBigEndian<int>();

            if (valueLen < 0 || valueLen > reader.BytesRemaining)
            {
               return new(SecretError.CorruptedData("Invalid secret value length in snapshot."));
            }

            if (isDestroyed && valueLen != 0)
            {
               return new(SecretError.CorruptedData("Destroyed secret entry in snapshot must not contain value bytes."));
            }

            SecretLease? lease = null;

            if (valueLen > 0)
            {
               lease = SecretLease.CopyFrom(reader.ReadBytes(valueLen));
            }
            else if (!isDestroyed)
            {
               lease = SecretLease.CopyFrom([]);
            }

            var metadata = new SecretMetadata(name, secretVersion, new DateTimeOffset(createdTicks, TimeSpan.Zero), expiresAt, isDeleted, isDestroyed, tags);

            if (!restored.TryGetValue(name, out var list))
            {
               list = [];
               restored[name] = list;
            }
            else if (list.Count > 0 && secretVersion <= list[^1].Metadata.Version)
            {
               lease?.Dispose();
               return new(SecretError.CorruptedData("Secret versions in snapshot must be strictly ascending and unique."));
            }

            list.Add(new StoredSecretRecord(metadata, lease));
         }

         if (reader.BytesRemaining != 0)
         {
            return new(SecretError.CorruptedData("Vault snapshot contains unexpected trailing bytes."));
         }

         lock (_gate)
         {
            ThrowIfDisposed();

            if (notifyObservers && _observers.Count > 0)
            {
               var now = _timeProvider.GetUtcNow();
               pendingEvents = ComputeSnapshotDiffEvents(_secrets, restored, now);
               observersSnapshot = SnapshotObserversLocked();
            }

            DisposeDictionary(_secrets);
            _secrets.Clear();

            foreach (var pair in restored)
            {
               _secrets[pair.Key] = pair.Value;
            }

            committed = true;
         }

         return new();
      }
      catch (ObjectDisposedException)
      {
         throw;
      }
      catch
      {
         return new(SecretError.CorruptedData("Vault snapshot failed to decode."));
      }
      finally
      {
         if (!committed)
         {
            DisposeDictionary(restored);
         }
      }
   }

   /// <summary>Clears and securely zeroes all stored secrets in memory.</summary>
   public void ClearAndZero()
   {
      lock (_gate)
      {
         DisposeDictionary(_secrets);
         _secrets.Clear();
      }
   }

   internal void ClearAndZeroDeferred(out List<SecretChangeEvent>? removedEvents)
   {
      removedEvents = null;

      lock (_gate)
      {
         if (_observers.Count > 0 && _secrets.Count > 0)
         {
            var now = _timeProvider.GetUtcNow();
            removedEvents = new List<SecretChangeEvent>(_secrets.Count);

            foreach (var pair in _secrets)
            {
               if (pair.Value.Count == 0)
               {
                  continue;
               }

               var latest = pair.Value[^1].Metadata;

               if (!latest.IsDeleted && !latest.IsDestroyed)
               {
                  removedEvents.Add(new SecretChangeEvent(now, SecretChangeKind.SoftDeleted, pair.Key, latest.Version));
               }
            }
         }

         DisposeDictionary(_secrets);
         _secrets.Clear();
      }
   }

   internal void NotifyActiveSecrets()
   {
      List<SecretChangeEvent> events;
      ISecretChangeObserver[] observersSnapshot;

      lock (_gate)
      {
         ThrowIfDisposed();

         if (_observers.Count == 0 || _secrets.Count == 0)
         {
            return;
         }

         var now = _timeProvider.GetUtcNow();
         observersSnapshot = SnapshotObserversLocked();
         events = new List<SecretChangeEvent>(_secrets.Count);

         foreach (var pair in _secrets)
         {
            if (pair.Value.Count == 0)
            {
               continue;
            }

            var latest = pair.Value[^1].Metadata;

            if (!latest.IsDeleted && !latest.IsDestroyed)
            {
               events.Add(new SecretChangeEvent(now, SecretChangeKind.Written, pair.Key, latest.Version));
            }
         }
      }

      for (var i = 0; i < events.Count; i++)
      {
         NotifyObservers(observersSnapshot, events[i]);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      lock (_gate)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;
         _observers.Clear();
         DisposeDictionary(_secrets);
         _secrets.Clear();
      }
   }

   internal Result<SecretMetadata, SecretError> SetDeferred(
      string name,
      ReadOnlySpan<byte> value,
      SecretPutOptions options,
      out SecretChangeEvent? pendingEvent,
      out SecretAuditEvent? pendingAudit)
   {
      var now = _timeProvider.GetUtcNow();

      if (!TryComputeExpiresAt(now, options.TimeToLive, out var expiresAt))
      {
         pendingEvent = null;
         pendingAudit = null;
         return new(SecretError.InvalidArgument("TimeToLive must be positive and within the valid timestamp range."));
      }

      return SetDeterministicCore(name, value, now, expiresAt, options.ExpectedVersion, options.MaxVersions, options.Tags, deferSuccessSideEffects: true, out pendingEvent, out _, out pendingAudit);
   }

   internal Result<SecretMetadata, SecretError> SetDeterministicDeferred(
      string name,
      ReadOnlySpan<byte> value,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt,
      uint? expectedVersion,
      int maxVersions,
      IReadOnlyDictionary<string, string>? tags,
      out SecretChangeEvent? pendingEvent)
   {
      var result = SetDeterministicCore(name, value, createdAt, expiresAt, expectedVersion, maxVersions, tags, deferSuccessSideEffects: false, out pendingEvent, out _, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal VoidResult<SecretError> DeleteDeferred(
      string name,
      out SecretChangeEvent? pendingEvent,
      out SecretAuditEvent? pendingAudit)
      => DeleteDeterministicCore(name, _timeProvider.GetUtcNow(), deferSuccessSideEffects: true, out pendingEvent, out _, out pendingAudit);

   internal VoidResult<SecretError> DeleteDeterministicDeferred(string name, DateTimeOffset deletedAt, out SecretChangeEvent? pendingEvent)
   {
      var result = DeleteDeterministicCore(name, deletedAt, deferSuccessSideEffects: false, out pendingEvent, out _, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal VoidResult<SecretError> UndeleteDeferred(
      string name,
      out SecretChangeEvent? pendingEvent,
      out SecretAuditEvent? pendingAudit)
      => UndeleteDeterministicCore(name, _timeProvider.GetUtcNow(), deferSuccessSideEffects: true, out pendingEvent, out _, out pendingAudit);

   internal VoidResult<SecretError> UndeleteDeterministicDeferred(string name, DateTimeOffset restoredAt, out SecretChangeEvent? pendingEvent)
   {
      var result = UndeleteDeterministicCore(name, restoredAt, deferSuccessSideEffects: false, out pendingEvent, out _, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal VoidResult<SecretError> DestroyDeferred(
      string name,
      uint? version,
      out SecretChangeEvent? pendingEvent,
      out SecretAuditEvent? pendingAudit)
      => DestroyDeterministicCore(name, version, _timeProvider.GetUtcNow(), deferSuccessSideEffects: true, out pendingEvent, out _, out pendingAudit);

   internal VoidResult<SecretError> DestroyDeterministicDeferred(string name, uint? version, DateTimeOffset destroyedAt, out SecretChangeEvent? pendingEvent)
   {
      var result = DestroyDeterministicCore(name, version, destroyedAt, deferSuccessSideEffects: false, out pendingEvent, out _, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   internal Result<SecretEntry, SecretError> GetDeferredAudit(
      string name,
      uint? version,
      bool includeExpired,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            SecretMetrics.RecordVaultRead(hit: false);
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, version ?? 0, succeeded: false, SecretErrorCode.NotFound);
            return new(SecretError.NotFound(name));
         }

         var target = version.HasValue ? FindVersion(versions, version.Value) : versions[^1];

         if (target is null)
         {
            SecretMetrics.RecordVaultRead(hit: false);
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, version ?? 0, succeeded: false, SecretErrorCode.NotFound);
            return new(SecretError.NotFound(name));
         }

         if (target.Metadata.IsDestroyed)
         {
            SecretMetrics.RecordVaultRead(hit: false);
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: false, SecretErrorCode.SecretDestroyed);
            return new(SecretError.Create(
               SecretErrorCode.SecretDestroyed,
               $"Secret '{name}' version {target.Metadata.Version.ToString(CultureInfo.InvariantCulture)} has been permanently destroyed."));
         }

         if (target.Metadata.IsDeleted || target.Lease is null)
         {
            SecretMetrics.RecordVaultRead(hit: false);
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: false, SecretErrorCode.NotFound);
            return new(SecretError.NotFound(name));
         }

         var now = _timeProvider.GetUtcNow();
         var allowExpiredRead = includeExpired && version.HasValue;

         if (!allowExpiredRead && target.Metadata.ExpiresAt.HasValue && now >= target.Metadata.ExpiresAt.Value)
         {
            SecretMetrics.RecordVaultRead(hit: false);
            pendingAudit = CreateAuditEvent(now, SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: false, SecretErrorCode.SecretExpired);
            return new(SecretError.Create(
               SecretErrorCode.SecretExpired,
               $"Secret '{name}' version {target.Metadata.Version.ToString(CultureInfo.InvariantCulture)} has expired."));
         }

         var leaseCopy = SecretLease.CopyFrom(target.Lease.AsSpan());
         SecretMetrics.RecordVaultRead(hit: true);
         pendingAudit = CreateAuditEvent(now, SecretAuditAction.SecretRead, name, target.Metadata.Version, succeeded: true);
         return new(new SecretEntry(target.Metadata, leaseCopy));
      }
   }

   internal void RecordAuditIfPresent(SecretAuditEvent? auditEvent)
   {
      if (auditEvent.HasValue)
      {
         var evt = auditEvent.Value;
         _auditSink.Record(in evt);
      }
   }

   internal void NotifyDeferred(in SecretChangeEvent changeEvent)
   {
      ISecretChangeObserver[] observersSnapshot;

      lock (_gate)
      {
         if (_disposed)
         {
            return;
         }

         observersSnapshot = SnapshotObserversLocked();
      }

      NotifyObservers(observersSnapshot, changeEvent);
   }

   internal void NotifyDeferredBatch(IReadOnlyList<SecretChangeEvent> changeEvents)
   {
      if (changeEvents.Count == 0)
      {
         return;
      }

      ISecretChangeObserver[] observersSnapshot;

      lock (_gate)
      {
         if (_disposed || _observers.Count == 0)
         {
            return;
         }

         observersSnapshot = SnapshotObserversLocked();
      }

      for (var i = 0; i < changeEvents.Count; i++)
      {
         NotifyObservers(observersSnapshot, changeEvents[i]);
      }
   }

   private Result<SecretMetadata, SecretError> SetDeterministicCore(
      string name,
      ReadOnlySpan<byte> value,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt,
      uint? expectedVersion,
      int maxVersions,
      IReadOnlyDictionary<string, string>? tags,
      bool deferSuccessSideEffects,
      out SecretChangeEvent? pendingEvent,
      out ISecretChangeObserver[] observersSnapshot,
      out SecretAuditEvent? pendingAudit)
   {
      pendingEvent = null;
      observersSnapshot = [];
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      if (maxVersions < 0)
      {
         return new(SecretError.InvalidArgument("MaxVersions must not be negative."));
      }

      if (tags is not null)
      {
         foreach (var pair in tags)
         {
            if (pair.Key is null || pair.Value is null)
            {
               return new(SecretError.InvalidArgument("Secret metadata tag keys and values must not be null."));
            }
         }
      }

      SecretMetadata metadata;

      lock (_gate)
      {
         ThrowIfDisposed();

         _secrets.TryGetValue(name, out var versions);
         var currentVersion = versions is { Count: > 0 } ? versions[^1].Metadata.Version : 0u;

         if (currentVersion == uint.MaxValue)
         {
            return new(SecretError.VersionConflict($"Secret '{name}' has reached the maximum version limit."));
         }

         if (expectedVersion.HasValue && expectedVersion.Value != currentVersion)
         {
            SecretMetrics.RecordVaultWrite(succeeded: false);
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretWritten, name, currentVersion, succeeded: false, SecretErrorCode.VersionConflict);
            return new(SecretError.VersionConflict(
               $"Secret '{name}' expected version {expectedVersion.Value.ToString(CultureInfo.InvariantCulture)}, but current version is {currentVersion.ToString(CultureInfo.InvariantCulture)}."));
         }

         var retainProtected = HasRetainAllVersionsTag(tags)
            || (versions is { Count: > 0 } && HasRetainAllVersionsTag(versions[^1].Metadata.Tags));

         if (retainProtected && maxVersions > 0)
         {
            SecretMetrics.RecordVaultWrite(succeeded: false);
            SecretMetrics.RecordGuardedOperation("byok_max_versions_prune");
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.OperationGuarded, name, currentVersion, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Secret '{name}' is protected by '{SecretPutOptions.RetainAllVersionsTag}'; setting MaxVersions > 0 would permanently prune historical encryption key versions."));
         }

         if (versions is null)
         {
            versions = [];
            _secrets[name] = versions;
         }

         var copiedTags = CopyTags(tags, preserveRetainProtection: retainProtected);
         var nextVersion = currentVersion + 1;
         metadata = new SecretMetadata(name, nextVersion, createdAt, expiresAt, IsDeleted: false, IsDestroyed: false, copiedTags);
         var lease = SecretLease.CopyFrom(value);

         versions.Add(new StoredSecretRecord(metadata, lease));

         if (maxVersions > 0)
         {
            while (versions.Count > maxVersions)
            {
               versions[0].Dispose();
               versions.RemoveAt(0);
            }
         }

         if (!deferSuccessSideEffects)
         {
            SecretMetrics.RecordVaultWrite(succeeded: true);
         }

         pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretWritten, name, nextVersion, succeeded: true);
         observersSnapshot = SnapshotObserversLocked();
         pendingEvent = new SecretChangeEvent(createdAt, SecretChangeKind.Written, name, metadata.Version);
      }

      return new(metadata);
   }

   private VoidResult<SecretError> DeleteDeterministicCore(
      string name,
      DateTimeOffset deletedAt,
      bool deferSuccessSideEffects,
      out SecretChangeEvent? pendingEvent,
      out ISecretChangeObserver[] observersSnapshot,
      out SecretAuditEvent? pendingAudit)
   {
      _ = deferSuccessSideEffects;
      pendingEvent = null;
      observersSnapshot = [];
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            return new(SecretError.NotFound(name));
         }

         var latest = versions[^1];
         var anyNonDestroyed = false;
         var anyActiveNonDeleted = false;

         for (var i = 0; i < versions.Count; i++)
         {
            if (!versions[i].Metadata.IsDestroyed)
            {
               anyNonDestroyed = true;

               if (!versions[i].Metadata.IsDeleted)
               {
                  anyActiveNonDeleted = true;
               }
            }
         }

         if (!anyNonDestroyed)
         {
            return new(SecretError.Create(SecretErrorCode.SecretDestroyed, $"Secret '{name}' has already been destroyed."));
         }

         if (!anyActiveNonDeleted)
         {
            return new(SecretError.NotFound(name));
         }

         for (var i = 0; i < versions.Count; i++)
         {
            if (!versions[i].Metadata.IsDestroyed)
            {
               versions[i].Metadata = versions[i].Metadata with { IsDeleted = true };
            }
         }

         var affectedVersion = latest.Metadata.Version;

         pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretDeleted, name, affectedVersion, succeeded: true);
         observersSnapshot = SnapshotObserversLocked();
         pendingEvent = new SecretChangeEvent(deletedAt, SecretChangeKind.SoftDeleted, name, affectedVersion);
      }

      return new();
   }

   private VoidResult<SecretError> UndeleteDeterministicCore(
      string name,
      DateTimeOffset restoredAt,
      bool deferSuccessSideEffects,
      out SecretChangeEvent? pendingEvent,
      out ISecretChangeObserver[] observersSnapshot,
      out SecretAuditEvent? pendingAudit)
   {
      _ = deferSuccessSideEffects;
      pendingEvent = null;
      observersSnapshot = [];
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            return new(SecretError.NotFound(name));
         }

         var latest = versions[^1];
         var anyRestorable = false;
         var anyDeletedNonDestroyed = false;

         for (var i = 0; i < versions.Count; i++)
         {
            if (!versions[i].Metadata.IsDestroyed && versions[i].Lease is not null)
            {
               anyRestorable = true;

               if (versions[i].Metadata.IsDeleted)
               {
                  anyDeletedNonDestroyed = true;
               }
            }
         }

         if (!anyRestorable)
         {
            return new(SecretError.Create(SecretErrorCode.SecretDestroyed, $"Secret '{name}' has been permanently destroyed and cannot be undeleted."));
         }

         if (!anyDeletedNonDestroyed)
         {
            if (latest.Metadata.IsDestroyed || latest.Lease is null)
            {
               return new(SecretError.Create(SecretErrorCode.SecretDestroyed, $"Secret '{name}' has been permanently destroyed and cannot be undeleted."));
            }

            return new();
         }

         for (var i = 0; i < versions.Count; i++)
         {
            if (!versions[i].Metadata.IsDestroyed && versions[i].Lease is not null)
            {
               versions[i].Metadata = versions[i].Metadata with { IsDeleted = false };
            }
         }

         var affectedVersion = latest.Metadata.Version;

         pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretUndeleted, name, affectedVersion, succeeded: true);
         observersSnapshot = SnapshotObserversLocked();
         pendingEvent = new SecretChangeEvent(restoredAt, SecretChangeKind.Undeleted, name, affectedVersion);
      }

      return new();
   }

   private VoidResult<SecretError> DestroyDeterministicCore(
      string name,
      uint? version,
      DateTimeOffset destroyedAt,
      bool deferSuccessSideEffects,
      out SecretChangeEvent? pendingEvent,
      out ISecretChangeObserver[] observersSnapshot,
      out SecretAuditEvent? pendingAudit)
   {
      _ = deferSuccessSideEffects;
      pendingEvent = null;
      observersSnapshot = [];
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(name))
      {
         return new(SecretError.InvalidArgument("Secret name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_secrets.TryGetValue(name, out var versions) || versions.Count == 0)
         {
            return new(SecretError.NotFound(name));
         }

         if (version.HasValue)
         {
            var target = FindVersion(versions, version.Value);

            if (target is null)
            {
               return new(SecretError.NotFound(name));
            }

            target.DestroyMaterial();
         }
         else
         {
            for (var i = 0; i < versions.Count; i++)
            {
               versions[i].DestroyMaterial();
            }
         }

         pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.SecretDestroyed, name, version ?? 0, succeeded: true);
         observersSnapshot = SnapshotObserversLocked();
         pendingEvent = new SecretChangeEvent(destroyedAt, SecretChangeKind.Destroyed, name, version ?? 0);
      }

      return new();
   }

   private ISecretChangeObserver[] SnapshotObserversLocked()
      => _observers.Count == 0 ? [] : [.. _observers];

   private static void NotifyObservers(ISecretChangeObserver[] observers, SecretChangeEvent changeEvent)
   {
      for (var i = 0; i < observers.Length; i++)
      {
         try
         {
            observers[i].OnChanged(in changeEvent);
         }
         catch
         {
            // ignored
         }
      }
   }

   private static bool HasRetainAllVersionsTag(IReadOnlyDictionary<string, string>? tags)
      => tags is not null
         && tags.TryGetValue(SecretPutOptions.RetainAllVersionsTag, out var flag)
         && string.Equals(flag, "true", StringComparison.OrdinalIgnoreCase);

   private static IReadOnlyDictionary<string, string>? CopyTags(
      IReadOnlyDictionary<string, string>? tags,
      bool preserveRetainProtection = false)
   {
      if ((tags is null || tags.Count == 0) && !preserveRetainProtection)
      {
         return null;
      }

      var copy = new Dictionary<string, string>((tags?.Count ?? 0) + (preserveRetainProtection ? 1 : 0), StringComparer.Ordinal);

      if (tags is not null)
      {
         foreach (var pair in tags)
         {
            copy[pair.Key] = pair.Value;
         }
      }

      if (preserveRetainProtection)
      {
         copy[SecretPutOptions.RetainAllVersionsTag] = "true";
      }

      return new ReadOnlyDictionary<string, string>(copy);
   }

   private static List<SecretChangeEvent> ComputeSnapshotDiffEvents(
      Dictionary<string, List<StoredSecretRecord>> previous,
      Dictionary<string, List<StoredSecretRecord>> next,
      DateTimeOffset now)
   {
      var events = new List<SecretChangeEvent>();

      foreach (var pair in next)
      {
         if (pair.Value.Count == 0)
         {
            continue;
         }

         var newLatest = pair.Value[^1].Metadata;

         if (!previous.TryGetValue(pair.Key, out var oldVersions) || oldVersions.Count == 0)
         {
            var kind = newLatest.IsDestroyed
               ? SecretChangeKind.Destroyed
               : newLatest.IsDeleted
                  ? SecretChangeKind.SoftDeleted
                  : SecretChangeKind.Written;

            events.Add(new SecretChangeEvent(now, kind, pair.Key, newLatest.Version));
            continue;
         }

         var oldLatest = oldVersions[^1].Metadata;

         if (newLatest.Version != oldLatest.Version
            || newLatest.IsDeleted != oldLatest.IsDeleted
            || newLatest.IsDestroyed != oldLatest.IsDestroyed
            || HasAnyNewlyDestroyedVersion(oldVersions, pair.Value))
         {
            var kind = newLatest.IsDestroyed
               ? SecretChangeKind.Destroyed
               : newLatest.IsDeleted
                  ? SecretChangeKind.SoftDeleted
                  : oldLatest.IsDeleted && !newLatest.IsDeleted && newLatest.Version == oldLatest.Version
                     ? SecretChangeKind.Undeleted
                     : newLatest.Version != oldLatest.Version
                        ? SecretChangeKind.Written
                        : SecretChangeKind.Destroyed;

            events.Add(new SecretChangeEvent(now, kind, pair.Key, newLatest.Version));
         }
      }

      foreach (var pair in previous)
      {
         if (!next.ContainsKey(pair.Key) && pair.Value.Count > 0)
         {
            events.Add(new SecretChangeEvent(now, SecretChangeKind.Destroyed, pair.Key, pair.Value[^1].Metadata.Version));
         }
      }

      return events;
   }

   private static bool HasAnyNewlyDestroyedVersion(
      List<StoredSecretRecord> oldVersions,
      List<StoredSecretRecord> newVersions)
   {
      for (var i = 0; i < newVersions.Count; i++)
      {
         if (!newVersions[i].Metadata.IsDestroyed)
         {
            continue;
         }

         var oldMatch = FindVersion(oldVersions, newVersions[i].Metadata.Version);

         if (oldMatch is null || !oldMatch.Metadata.IsDestroyed)
         {
            return true;
         }
      }

      return false;
   }

   private static bool TryComputeExpiresAt(DateTimeOffset now, TimeSpan? ttl, out DateTimeOffset? expiresAt)
   {
      if (!ttl.HasValue)
      {
         expiresAt = null;
         return true;
      }

      if (ttl.Value <= TimeSpan.Zero || ttl.Value > DateTimeOffset.MaxValue - now)
      {
         expiresAt = null;
         return false;
      }

      expiresAt = now.Add(ttl.Value);
      return true;
   }

   private static SecretAuditEvent CreateAuditEvent(
      DateTimeOffset timestamp,
      SecretAuditAction action,
      string target,
      uint version,
      bool succeeded,
      SecretErrorCode errorCode = SecretErrorCode.None)
      => new(timestamp, action, target, version, succeeded, errorCode);

   private void ThrowIfDisposed()
   {
      if (_disposed)
      {
         throw new ObjectDisposedException(nameof(InMemorySecretVault));
      }
   }

   private static StoredSecretRecord? FindVersion(List<StoredSecretRecord> versions, uint version)
   {
      for (var i = 0; i < versions.Count; i++)
      {
         if (versions[i].Metadata.Version == version)
         {
            return versions[i];
         }
      }

      return null;
   }

   private static void DisposeDictionary(Dictionary<string, List<StoredSecretRecord>> dictionary)
   {
      foreach (var list in dictionary.Values)
      {
         for (var i = 0; i < list.Count; i++)
         {
            list[i].Dispose();
         }
      }
   }
}
