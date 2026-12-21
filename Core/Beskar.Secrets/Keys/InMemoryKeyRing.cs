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

namespace Beskar.Secrets.Keys;

/// <summary>
/// Thread-safe, zero-dependency in-memory <see cref="IKeyRing"/> implementation with deterministic <see cref="TimeProvider"/> support,
/// OS-pinned key material, active-key revocation guard, and binary snapshot serialization for sealed vaults and synced cluster caches.
/// </summary>
public sealed class InMemoryKeyRing : IKeyRing
{
   private const uint SnapshotMagic = 0x4B524E47;
   private const byte SnapshotVersion = 1;

   private readonly Lock _gate = new();
   private readonly Dictionary<string, List<KeyRecord>> _keys = new(StringComparer.Ordinal);
   private readonly TimeProvider _timeProvider;
   private readonly ISecretAuditSink _auditSink;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="InMemoryKeyRing"/>.</summary>
   public InMemoryKeyRing(
      TimeProvider? timeProvider = null,
      ISecretAuditSink? auditSink = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _auditSink = auditSink ?? NullSecretAuditSink.Instance;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> CreateKey(
      string keyName,
      CipherAlgorithm algorithm = CipherAlgorithm.Aes256Gcm,
      KeyPurpose purpose = KeyPurpose.EnvelopeEncryption,
      TimeSpan? lifetime = null)
   {
      var result = CreateKeyDeferred(keyName, algorithm, purpose, lifetime, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> RotateKey(
      string keyName,
      CipherAlgorithm? newAlgorithm = null,
      TimeSpan? lifetime = null)
   {
      var result = RotateKeyDeferred(keyName, newAlgorithm, lifetime, deferSuccessSideEffects: false, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <inheritdoc />
   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool allowRevokeActive = false)
   {
      var result = RevokeKeyDeferred(keyName, version, allowRevokeActive, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportPrimaryKey(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      var result = ExportPrimaryKeyDeferredAudit(keyName, expectedPurpose, destination, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      string keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
      => string.IsNullOrWhiteSpace(keyName)
         ? new(SecretError.InvalidArgument("Key name must not be empty."))
         : ExportKeyVersion(keyName.AsSpan(), version, expectedPurpose, destination);

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      var result = ExportKeyVersionDeferredAudit(keyName, version, expectedPurpose, destination, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <inheritdoc />
   public Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfo(string keyName)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var versions))
         {
            return new(SecretError.KeyNotFound(keyName));
         }

         var primary = FindPrimary(versions);

         if (primary is null)
         {
            return new(SecretError.Create(SecretErrorCode.KeyRevoked, $"Key '{keyName}' has no active version."));
         }

         return new(primary.Info);
      }
   }

   /// <inheritdoc />
   public IReadOnlyList<KeyVersionInfo> ListKeys()
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         var results = new List<KeyVersionInfo>();

         foreach (var pair in _keys)
         {
            foreach (var record in pair.Value)
            {
               results.Add(record.Info);
            }
         }

         return results;
      }
   }

   /// <inheritdoc />
   public bool NeedsRewrap(string keyName, uint version)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return false;
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var versions))
         {
            return false;
         }

         var primary = FindPrimary(versions);
         return primary is not null && primary.Info.Version > version;
      }
   }

   /// <summary>Deterministically creates a key family with caller-supplied key material (used by synced cluster log replay).</summary>
   public Result<KeyVersionInfo, SecretError> CreateKeyDeterministic(
      string keyName,
      ReadOnlySpan<byte> rawKeyBytes,
      CipherAlgorithm algorithm,
      KeyPurpose purpose,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm."));
      }

      if (!purpose.IsFastDefined())
      {
         return new(SecretError.InvalidArgument("Unsupported key purpose."));
      }

      var result = ImportKeyVersion(keyName, 1, algorithm, purpose, KeyVersionState.Active, createdAt, expiresAt, rawKeyBytes, emitAudit: true, isRotation: false, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>Deterministically rotates an existing key family with caller-supplied key material (used by synced cluster log replay).</summary>
   public Result<KeyVersionInfo, SecretError> RotateKeyWithMaterial(
      string keyName,
      ReadOnlySpan<byte> rawKeyBytes,
      CipherAlgorithm? newAlgorithm,
      DateTimeOffset createdAt,
      TimeSpan? lifetime)
   {
      var result = RotateKeyWithMaterialCore(keyName, rawKeyBytes, newAlgorithm, createdAt, lifetime, deferSuccessSideEffects: false, out var pendingAudit);
      RecordAuditIfPresent(pendingAudit);
      return result;
   }

   /// <summary>
   /// Serializes all keys and their raw material into a binary snapshot buffer.
   /// Caller must encrypt the resulting bytes before persisting or transmitting.
   /// </summary>
   public SecretLease ExportBinarySnapshot()
   {
      lock (_gate)
      {
         ThrowIfDisposed();

         var totalCount = 0;
         var exactSize = 9;

         foreach (var list in _keys.Values)
         {
            totalCount = checked(totalCount + list.Count);

            foreach (var record in list)
            {
               var nameByteCount = Encoding.UTF8.GetByteCount(record.Info.KeyName);
               exactSize = checked(exactSize + 4 + nameByteCount + 4 + 1 + 1 + 1 + 8 + 1 + (record.Info.ExpiresAt.HasValue ? 8 : 0) + 1);
               exactSize = checked(exactSize + (record.Info.State == KeyVersionState.Revoked || record.Material is null ? 0 : KeyMaterial.KeySizeBytes));
            }
         }

         using var buffer = new SpanOwner<byte>(exactSize, clearArray: true);

         try
         {
            using var writer = new ByteWriter(buffer.Span);

            writer.WriteBigEndian(SnapshotMagic);
            writer.WriteByte(SnapshotVersion);
            writer.WriteBigEndian(totalCount);

            foreach (var list in _keys.Values)
            {
               foreach (var record in list)
               {
                  var nameByteCount = Encoding.UTF8.GetByteCount(record.Info.KeyName);

                  writer.WriteBigEndian(nameByteCount);
                  writer.WriteString(record.Info.KeyName, Encoding.UTF8);
                  writer.WriteBigEndian(record.Info.Version);
                  writer.WriteByte((byte)record.Info.Algorithm);
                  writer.WriteByte((byte)record.Info.Purpose);
                  writer.WriteByte((byte)record.Info.State);
                  writer.WriteBigEndian(record.Info.CreatedAt.UtcTicks);

                  if (record.Info.ExpiresAt.HasValue)
                  {
                     writer.WriteByte(1);
                     writer.WriteBigEndian(record.Info.ExpiresAt.Value.UtcTicks);
                  }
                  else
                  {
                     writer.WriteByte(0);
                  }

                  if (record.Info.State == KeyVersionState.Revoked || record.Material is null)
                  {
                     writer.WriteByte(0);
                  }
                  else
                  {
                     writer.WriteByte((byte)KeyMaterial.KeySizeBytes);
                     writer.WriteBytes(record.Material.AsSpan());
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

   /// <summary>Replaces all keys in the ring from a binary snapshot produced by <see cref="ExportBinarySnapshot"/>.</summary>
   public VoidResult<SecretError> RestoreBinarySnapshot(ReadOnlySpan<byte> snapshot)
   {
      if (snapshot.Length < 9)
      {
         return new(SecretError.CorruptedData("KeyRing snapshot is truncated."));
      }

      var reader = new ByteReader(snapshot);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != SnapshotMagic)
      {
         return new(SecretError.CorruptedData("Invalid KeyRing snapshot header."));
      }

      var version = reader.ReadByte();

      if (version != SnapshotVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported KeyRing snapshot version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      var count = reader.ReadBigEndian<int>();

      if (count < 0)
      {
         return new(SecretError.CorruptedData("Invalid KeyRing entry count."));
      }

      var restored = new Dictionary<string, List<KeyRecord>>(StringComparer.Ordinal);
      var committed = false;

      try
      {
         for (var i = 0; i < count; i++)
         {
            if (reader.BytesRemaining < 4)
            {
               return new(SecretError.CorruptedData("Truncated KeyRing entry."));
            }

            var nameLength = reader.ReadBigEndian<int>();

            if (nameLength <= 0 || nameLength > reader.BytesRemaining)
            {
               return new(SecretError.CorruptedData("Invalid key name length."));
            }

            var keyName = Encoding.UTF8.GetString(reader.ReadBytes(nameLength));

            if (string.IsNullOrWhiteSpace(keyName))
            {
               return new(SecretError.CorruptedData("Key name in snapshot must not be empty."));
            }

            var keyVersion = reader.ReadBigEndian<uint>();

            if (keyVersion == 0)
            {
               return new(SecretError.CorruptedData("Key version in snapshot must be greater than zero."));
            }

            var algorithm = (CipherAlgorithm)reader.ReadByte();
            var purpose = (KeyPurpose)reader.ReadByte();
            var state = (KeyVersionState)reader.ReadByte();

            if (!algorithm.IsFastDefined() || !purpose.IsFastDefined() || !state.IsFastDefined())
            {
               return new(SecretError.CorruptedData("KeyRing snapshot contains an invalid algorithm, purpose, or state."));
            }

            var createdTicks = reader.ReadBigEndian<long>();
            var hasExpiryByte = reader.ReadByte();

            if (hasExpiryByte > 1)
            {
               return new(SecretError.CorruptedData("Invalid expiry flag in KeyRing snapshot."));
            }

            var hasExpiry = hasExpiryByte == 1;
            DateTimeOffset? expiresAt = hasExpiry ? new DateTimeOffset(reader.ReadBigEndian<long>(), TimeSpan.Zero) : null;
            var keyLen = reader.ReadByte();

            KeyMaterial? material;

            if (state == KeyVersionState.Revoked)
            {
               if (keyLen != 0)
               {
                  return new(SecretError.CorruptedData("Revoked key entry in snapshot must not contain key material."));
               }

               material = null;
            }
            else if (keyLen == KeyMaterial.KeySizeBytes && reader.BytesRemaining >= keyLen)
            {
               material = new KeyMaterial(reader.ReadBytes(keyLen));
            }
            else
            {
               return new(SecretError.CorruptedData("Non-revoked key entry in snapshot must contain exactly 32 bytes of key material."));
            }

            var info = new KeyVersionInfo(keyName, keyVersion, algorithm, purpose, state, new DateTimeOffset(createdTicks, TimeSpan.Zero), expiresAt);

            if (!restored.TryGetValue(keyName, out var list))
            {
               list = [];
               restored[keyName] = list;
            }
            else
            {
               if (keyVersion <= list[^1].Info.Version)
               {
                  material?.Dispose();
                  return new(SecretError.CorruptedData("Key versions in snapshot must be strictly ascending and unique."));
               }

               if (list[0].Info.Purpose != purpose)
               {
                  material?.Dispose();
                  return new(SecretError.CorruptedData("Key versions in the same key family must share the same purpose."));
               }

               if (state == KeyVersionState.Active)
               {
                  for (var j = 0; j < list.Count; j++)
                  {
                     if (list[j].Info.State == KeyVersionState.Active)
                     {
                        material?.Dispose();
                        return new(SecretError.CorruptedData("Key family in snapshot contains more than one active key version."));
                     }
                  }
               }
            }

            list.Add(new KeyRecord(info, material));
         }

         if (reader.BytesRemaining != 0)
         {
            return new(SecretError.CorruptedData("KeyRing snapshot contains unexpected trailing bytes."));
         }

         lock (_gate)
         {
            ThrowIfDisposed();

            DisposeDictionary(_keys);
            _keys.Clear();

            foreach (var pair in restored)
            {
               _keys[pair.Key] = pair.Value;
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
         return new(SecretError.CorruptedData("KeyRing snapshot failed to decode."));
      }
      finally
      {
         if (!committed)
         {
            DisposeDictionary(restored);
         }
      }
   }

   /// <summary>Clears and securely zeroes all key material held in memory.</summary>
   public void ClearAndZero()
   {
      lock (_gate)
      {
         DisposeDictionary(_keys);
         _keys.Clear();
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
         DisposeDictionary(_keys);
         _keys.Clear();
      }
   }

   internal Result<KeyVersionInfo, SecretError> CreateKeyDeferred(
      string keyName,
      CipherAlgorithm algorithm,
      KeyPurpose purpose,
      TimeSpan? lifetime,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm."));
      }

      if (!purpose.IsFastDefined())
      {
         return new(SecretError.InvalidArgument("Unsupported key purpose."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!TryComputeExpiresAt(now, lifetime, out var expiresAt))
      {
         return new(SecretError.InvalidArgument("Key lifetime must be positive and within the valid timestamp range."));
      }

      using var material = SecretLease.CreateRandom(KeyMaterial.KeySizeBytes);
      return ImportKeyVersion(keyName, 1, algorithm, purpose, KeyVersionState.Active, now, expiresAt, material.AsSpan(), emitAudit: true, isRotation: false, out pendingAudit);
   }

   internal Result<KeyVersionInfo, SecretError> RotateKeyDeferred(
      string keyName,
      CipherAlgorithm? newAlgorithm,
      TimeSpan? lifetime,
      bool deferSuccessSideEffects,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!TryComputeExpiresAt(now, lifetime, out _))
      {
         return new(SecretError.InvalidArgument("Key lifetime must be positive and within the valid timestamp range."));
      }

      using var material = SecretLease.CreateRandom(KeyMaterial.KeySizeBytes);
      return RotateKeyWithMaterialCore(keyName, material.AsSpan(), newAlgorithm, now, lifetime, deferSuccessSideEffects, out pendingAudit);
   }

   internal VoidResult<SecretError> RevokeKeyDeferred(
      string keyName,
      uint version,
      bool allowRevokeActive,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var versions))
         {
            return new(SecretError.KeyNotFound(keyName, version));
         }

         var record = FindVersion(versions, version);

         if (record is null)
         {
            return new(SecretError.KeyNotFound(keyName, version));
         }

         if (!allowRevokeActive && record.Info.State == KeyVersionState.Active)
         {
            SecretMetrics.RecordGuardedOperation("revoke_active_key");
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.OperationGuarded, keyName, version, succeeded: false, SecretErrorCode.OperationGuarded);
            return new(SecretError.OperationGuarded(
               $"Refusing to revoke active primary key '{keyName}' version {version.ToString(CultureInfo.InvariantCulture)}. Rotate to a new version first, or pass allowRevokeActive: true for emergency revocation."));
         }

         record.RevokeMaterial();
         pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.KeyRevoked, keyName, version, succeeded: true);
         return new();
      }
   }

   internal Result<KeyVersionInfo, SecretError> ExportPrimaryKeyDeferredAudit(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (destination.Length < KeyMaterial.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer must be at least 32 bytes."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var versions))
         {
            return new(SecretError.KeyNotFound(keyName));
         }

         var primary = FindPrimary(versions);

         if (primary is null)
         {
            return new(SecretError.Create(SecretErrorCode.KeyRevoked, $"Key '{keyName}' has no active version."));
         }

         var validation = ValidateRecordForUse(primary, expectedPurpose, allowDecryptOnly: false);

         if (validation.Failed)
         {
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, keyName, primary.Info.Version, succeeded: false, validation.Error.Code);
            return new(validation.Error);
         }

         primary.Material!.AsSpan().CopyTo(destination);
         return new(primary.Info);
      }
   }

   internal Result<KeyVersionInfo, SecretError> ExportKeyVersionDeferredAudit(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (keyName.IsWhiteSpace())
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (destination.Length < KeyMaterial.KeySizeBytes)
      {
         return new(SecretError.Create(SecretErrorCode.BufferTooSmall, "Destination buffer must be at least 32 bytes."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         var lookup = _keys.GetAlternateLookup<ReadOnlySpan<char>>();

         if (!lookup.TryGetValue(keyName, out var versions))
         {
            return new(SecretError.KeyNotFound(keyName.ToString(), version));
         }

         var record = FindVersion(versions, version);

         if (record is null)
         {
            return new(SecretError.KeyNotFound(keyName.ToString(), version));
         }

         var validation = ValidateRecordForUse(record, expectedPurpose, allowDecryptOnly: true);

         if (validation.Failed)
         {
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.AccessDenied, record.Info.KeyName, version, succeeded: false, validation.Error.Code);
            return new(validation.Error);
         }

         record.Material!.AsSpan().CopyTo(destination);
         return new(record.Info);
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

   private Result<KeyVersionInfo, SecretError> RotateKeyWithMaterialCore(
      string keyName,
      ReadOnlySpan<byte> rawKeyBytes,
      CipherAlgorithm? newAlgorithm,
      DateTimeOffset createdAt,
      TimeSpan? lifetime,
      bool deferSuccessSideEffects,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (rawKeyBytes.Length != KeyMaterial.KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("Key material must be exactly 32 bytes."));
      }

      if (!TryComputeExpiresAt(createdAt, lifetime, out var expiresAt))
      {
         return new(SecretError.InvalidArgument("Key lifetime must be positive and within the valid timestamp range."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!_keys.TryGetValue(keyName, out var versions) || versions.Count == 0)
         {
            return new(SecretError.KeyNotFound(keyName));
         }

         var latest = versions[^1];

         if (latest.Info.Version == uint.MaxValue)
         {
            return new(SecretError.VersionConflict($"Key '{keyName}' has reached the maximum version limit."));
         }

         var algorithm = newAlgorithm ?? latest.Info.Algorithm;

         if (!algorithm.IsFastDefined())
         {
            return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm."));
         }

         foreach (var existing in versions)
         {
            if (existing.Info.State == KeyVersionState.Active)
            {
               existing.Info = existing.Info with { State = KeyVersionState.DecryptOnly };
            }
         }

         var nextVersion = latest.Info.Version + 1;
         var info = new KeyVersionInfo(keyName, nextVersion, algorithm, latest.Info.Purpose, KeyVersionState.Active, createdAt, expiresAt);

         versions.Add(new KeyRecord(info, new KeyMaterial(rawKeyBytes)));

         if (!deferSuccessSideEffects)
         {
            SecretMetrics.RecordKeyRotation(keyName);
         }

         pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.KeyRotated, keyName, nextVersion, succeeded: true);
         return new(info);
      }
   }

   private Result<KeyVersionInfo, SecretError> ImportKeyVersion(
      string keyName,
      uint version,
      CipherAlgorithm algorithm,
      KeyPurpose purpose,
      KeyVersionState state,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt,
      ReadOnlySpan<byte> rawBytes,
      bool emitAudit,
      bool isRotation,
      out SecretAuditEvent? pendingAudit)
   {
      pendingAudit = null;

      if (rawBytes.Length != KeyMaterial.KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("Key material must be exactly 32 bytes."));
      }

      lock (_gate)
      {
         ThrowIfDisposed();

         if (!isRotation && _keys.ContainsKey(keyName))
         {
            return new(SecretError.VersionConflict($"Key '{keyName}' already exists."));
         }

         if (!_keys.TryGetValue(keyName, out var list))
         {
            list = [];
            _keys[keyName] = list;
         }

         var info = new KeyVersionInfo(keyName, version, algorithm, purpose, state, createdAt, expiresAt);
         list.Add(new KeyRecord(info, new KeyMaterial(rawBytes)));

         if (emitAudit)
         {
            pendingAudit = CreateAuditEvent(_timeProvider.GetUtcNow(), SecretAuditAction.KeyCreated, keyName, version, succeeded: true);
         }

         return new(info);
      }
   }

   private VoidResult<SecretError> ValidateRecordForUse(KeyRecord record, KeyPurpose expectedPurpose, bool allowDecryptOnly)
   {
      if (record.Info.Purpose != expectedPurpose)
      {
         return new(SecretError.Create(
            SecretErrorCode.InvalidPurpose,
            $"Key '{record.Info.KeyName}' has purpose '{record.Info.Purpose.ToFastString()}', expected '{expectedPurpose.ToFastString()}'."));
      }

      if (record.Info.State == KeyVersionState.Revoked || record.Material is null)
      {
         return new(SecretError.Create(
            SecretErrorCode.KeyRevoked,
            $"Key '{record.Info.KeyName}' version {record.Info.Version.ToString(CultureInfo.InvariantCulture)} has been revoked."));
      }

      if (!allowDecryptOnly && record.Info.State != KeyVersionState.Active)
      {
         return new(SecretError.Create(
            SecretErrorCode.KeyRevoked,
            $"Key '{record.Info.KeyName}' version {record.Info.Version.ToString(CultureInfo.InvariantCulture)} is not active."));
      }

      if (!allowDecryptOnly && record.Info.ExpiresAt.HasValue && _timeProvider.GetUtcNow() >= record.Info.ExpiresAt.Value)
      {
         return new(SecretError.Create(
            SecretErrorCode.KeyExpired,
            $"Key '{record.Info.KeyName}' version {record.Info.Version.ToString(CultureInfo.InvariantCulture)} has expired."));
      }

      return new();
   }

   private static bool TryComputeExpiresAt(DateTimeOffset now, TimeSpan? lifetime, out DateTimeOffset? expiresAt)
   {
      if (!lifetime.HasValue)
      {
         expiresAt = null;
         return true;
      }

      if (lifetime.Value <= TimeSpan.Zero || lifetime.Value > DateTimeOffset.MaxValue - now)
      {
         expiresAt = null;
         return false;
      }

      expiresAt = now.Add(lifetime.Value);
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
         throw new ObjectDisposedException(nameof(InMemoryKeyRing));
      }
   }

   private static KeyRecord? FindPrimary(List<KeyRecord> versions)
   {
      for (var i = versions.Count - 1; i >= 0; i--)
      {
         if (versions[i].Info.State == KeyVersionState.Active)
         {
            return versions[i];
         }
      }

      return null;
   }

   private static KeyRecord? FindVersion(List<KeyRecord> versions, uint version)
   {
      for (var i = 0; i < versions.Count; i++)
      {
         if (versions[i].Info.Version == version)
         {
            return versions[i];
         }
      }

      return null;
   }

   private static void DisposeDictionary(Dictionary<string, List<KeyRecord>> dictionary)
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
