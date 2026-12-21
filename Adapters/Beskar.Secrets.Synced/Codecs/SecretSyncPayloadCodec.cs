using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Buffers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Codecs;

/// <summary>
/// AEAD-encrypts and authenticates database delta-log payloads under an <see cref="EpochSealingKeyRing"/>.
/// Binds entity kind, target name, version, and epoch into row-level AAD so ciphertext blobs cannot be swapped
/// across secrets, keys, or versions inside the backing database.
/// </summary>
public static class SecretSyncPayloadCodec
{
   private const uint WireMagic = 0x42534B44;
   private const byte WireVersion = 1;
   private const int SaltSizeBytes = 16;
   private const int FrameHeaderLength = 4 + 1 + 1 + 4 + AeadCipher.NonceSizeBytes + AeadCipher.TagSizeBytes + SaltSizeBytes + 4;

   /// <summary>Encodes and encrypts a <see cref="SyncedMutationKind.PutSecret"/> row payload.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealPutSecret(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm algorithm,
      string secretName,
      uint version,
      ReadOnlySpan<byte> secretValue,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt,
      int maxVersions,
      IReadOnlyDictionary<string, string>? tags)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);
      ArgumentException.ThrowIfNullOrWhiteSpace(secretName);

      int plainSize;

      try
      {
         plainSize = checked(1 + 8 + 1 + (expiresAt.HasValue ? 8 : 0) + 4 + 4 + 4 + secretValue.Length);
      }
      catch (OverflowException)
      {
         return new(SecretError.InvalidArgument("Secret payload size exceeds maximum buffer length."));
      }

      if (tags is not null)
      {
         foreach (var pair in tags)
         {
            if (pair.Key is null || pair.Value is null)
            {
               return new(SecretError.InvalidArgument("Secret tag keys and values must not be null."));
            }

            try
            {
               plainSize = checked(plainSize + 4 + Encoding.UTF8.GetByteCount(pair.Key) + 4 + Encoding.UTF8.GetByteCount(pair.Value));
            }
            catch (OverflowException)
            {
               return new(SecretError.InvalidArgument("Secret metadata size exceeds maximum buffer length."));
            }
         }
      }

      using var plainOwner = new SpanOwner<byte>(plainSize, clearArray: true);

      try
      {
         using var writer = new ByteWriter(plainOwner.Span);
         writer.WriteByte((byte)SyncedMutationKind.PutSecret);
         writer.WriteBigEndian(createdAt.UtcTicks);

         if (expiresAt.HasValue)
         {
            writer.WriteByte(1);
            writer.WriteBigEndian(expiresAt.Value.UtcTicks);
         }
         else
         {
            writer.WriteByte(0);
         }

         writer.WriteBigEndian(maxVersions);

         if (tags is { Count: > 0 })
         {
            writer.WriteBigEndian(tags.Count);

            foreach (var pair in tags)
            {
               writer.WriteBigEndian(Encoding.UTF8.GetByteCount(pair.Key));
               writer.WriteString(pair.Key, Encoding.UTF8);
               writer.WriteBigEndian(Encoding.UTF8.GetByteCount(pair.Value));
               writer.WriteString(pair.Value, Encoding.UTF8);
            }
         }
         else
         {
            writer.WriteBigEndian(0);
         }

         writer.WriteBigEndian(secretValue.Length);
         writer.WriteBytes(secretValue);

         return SealRow(sealingKeys, algorithm, SyncedEntityKind.Secret, secretName, version, writer.WrittenSpan);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plainOwner.Span);
      }
   }

   /// <summary>Encodes and encrypts a <see cref="SyncedMutationKind.DeleteSecret"/> or <see cref="SyncedMutationKind.UndeleteSecret"/> payload.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealSecretLifecycleMutation(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm algorithm,
      SyncedMutationKind mutationKind,
      string secretName,
      uint version,
      DateTimeOffset timestamp)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);
      ArgumentException.ThrowIfNullOrWhiteSpace(secretName);

      Span<byte> plain = stackalloc byte[9];

      try
      {
         plain[0] = (byte)mutationKind;
         BinaryPrimitives.WriteInt64BigEndian(plain[1..9], timestamp.UtcTicks);
         return SealRow(sealingKeys, algorithm, SyncedEntityKind.Secret, secretName, version, plain);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plain);
      }
   }

   /// <summary>Encodes and encrypts a <see cref="SyncedMutationKind.DestroySecret"/> payload.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealDestroySecret(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm algorithm,
      string secretName,
      uint? targetVersion,
      DateTimeOffset destroyedAt)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);
      ArgumentException.ThrowIfNullOrWhiteSpace(secretName);

      Span<byte> plain = stackalloc byte[14];

      try
      {
         plain[0] = (byte)SyncedMutationKind.DestroySecret;
         plain[1] = targetVersion.HasValue ? (byte)1 : (byte)0;
         BinaryPrimitives.WriteUInt32BigEndian(plain[2..6], targetVersion ?? 0u);
         BinaryPrimitives.WriteInt64BigEndian(plain[6..14], destroyedAt.UtcTicks);

         return SealRow(sealingKeys, algorithm, SyncedEntityKind.Secret, secretName, targetVersion ?? 0u, plain);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plain);
      }
   }

   /// <summary>Encodes and encrypts a <see cref="SyncedMutationKind.CreateKey"/> row payload.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealCreateKey(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm sealingAlgorithm,
      string keyName,
      ReadOnlySpan<byte> rawKeyMaterial,
      CipherAlgorithm keyAlgorithm,
      KeyPurpose purpose,
      DateTimeOffset createdAt,
      DateTimeOffset? expiresAt)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

      if (rawKeyMaterial.Length != AeadCipher.KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("Key material must be exactly 32 bytes."));
      }

      var plainSize = 1 + 1 + 1 + 8 + 1 + (expiresAt.HasValue ? 8 : 0) + AeadCipher.KeySizeBytes;
      using var plainOwner = new SpanOwner<byte>(plainSize, clearArray: true);

      try
      {
         using var writer = new ByteWriter(plainOwner.Span);
         writer.WriteByte((byte)SyncedMutationKind.CreateKey);
         writer.WriteByte((byte)keyAlgorithm);
         writer.WriteByte((byte)purpose);
         writer.WriteBigEndian(createdAt.UtcTicks);

         if (expiresAt.HasValue)
         {
            writer.WriteByte(1);
            writer.WriteBigEndian(expiresAt.Value.UtcTicks);
         }
         else
         {
            writer.WriteByte(0);
         }

         writer.WriteBytes(rawKeyMaterial);

         return SealRow(sealingKeys, sealingAlgorithm, SyncedEntityKind.Key, keyName, version: 1u, writer.WrittenSpan);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plainOwner.Span);
      }
   }

   /// <summary>Encodes and encrypts a <see cref="SyncedMutationKind.RotateKey"/> row payload.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealRotateKey(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm sealingAlgorithm,
      string keyName,
      uint nextVersion,
      ReadOnlySpan<byte> rawKeyMaterial,
      CipherAlgorithm? newAlgorithm,
      DateTimeOffset createdAt,
      TimeSpan? lifetime)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

      if (rawKeyMaterial.Length != AeadCipher.KeySizeBytes)
      {
         return new(SecretError.InvalidArgument("Key material must be exactly 32 bytes."));
      }

      if (lifetime.HasValue && (lifetime.Value <= TimeSpan.Zero || createdAt > DateTimeOffset.MaxValue - lifetime.Value))
      {
         return new(SecretError.InvalidArgument("Key lifetime must be positive and within the valid timestamp range."));
      }

      var plainSize = 1 + 1 + (newAlgorithm.HasValue ? 1 : 0) + 8 + 1 + (lifetime.HasValue ? 8 : 0) + AeadCipher.KeySizeBytes;
      using var plainOwner = new SpanOwner<byte>(plainSize, clearArray: true);

      try
      {
         using var writer = new ByteWriter(plainOwner.Span);
         writer.WriteByte((byte)SyncedMutationKind.RotateKey);

         if (newAlgorithm.HasValue)
         {
            writer.WriteByte(1);
            writer.WriteByte((byte)newAlgorithm.Value);
         }
         else
         {
            writer.WriteByte(0);
         }

         writer.WriteBigEndian(createdAt.UtcTicks);

         if (lifetime.HasValue)
         {
            writer.WriteByte(1);
            writer.WriteBigEndian(lifetime.Value.Ticks);
         }
         else
         {
            writer.WriteByte(0);
         }

         writer.WriteBytes(rawKeyMaterial);

         return SealRow(sealingKeys, sealingAlgorithm, SyncedEntityKind.Key, keyName, nextVersion, writer.WrittenSpan);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plainOwner.Span);
      }
   }

   /// <summary>Encodes and encrypts a <see cref="SyncedMutationKind.RevokeKey"/> row payload.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealRevokeKey(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm sealingAlgorithm,
      string keyName,
      uint version)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

      Span<byte> plain = stackalloc byte[5];

      try
      {
         plain[0] = (byte)SyncedMutationKind.RevokeKey;
         BinaryPrimitives.WriteUInt32BigEndian(plain[1..5], version);
         return SealRow(sealingKeys, sealingAlgorithm, SyncedEntityKind.Key, keyName, version, plain);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plain);
      }
   }

   /// <summary>
   /// Authenticates and decrypts an <see cref="EncryptedBackingRecord"/> into a disposable <see cref="SecretLease"/>,
   /// verifying that the row's entity kind, target name, version, and epoch match the authenticated AAD.
   /// </summary>
   public static Result<SecretLease, SecretError> UnsealRow(
      EpochSealingKeyRing sealingKeys,
      in EncryptedBackingRecord record)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);

      if (string.IsNullOrEmpty(record.TargetName))
      {
         return new(SecretError.CorruptedData("Backing record target name must not be empty."));
      }

      var encrypted = record.EncryptedPayload.AsSpan();

      if (encrypted.Length < FrameHeaderLength)
      {
         return new(SecretError.CorruptedData("Encrypted backing record payload is truncated."));
      }

      var reader = new ByteReader(encrypted);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != WireMagic)
      {
         return new(SecretError.CorruptedData("Invalid backing record payload magic bytes."));
      }

      var version = reader.ReadByte();

      if (version != WireVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported backing record version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      var algorithm = (CipherAlgorithm)reader.ReadByte();

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm in backing record."));
      }

      var epoch = reader.ReadBigEndian<uint>();

      if (epoch != record.Epoch)
      {
         SecretMetrics.RecordAuthFailure("backing_epoch_mismatch");
         return new(SecretError.AuthenticationFailed("Backing record epoch metadata does not match encrypted header."));
      }

      var nonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      var tag = reader.ReadBytes(AeadCipher.TagSizeBytes);
      var salt = reader.ReadBytes(SaltSizeBytes);
      var cipherLen = reader.ReadBigEndian<int>();

      if (cipherLen < 0 || reader.BytesRemaining != cipherLen)
      {
         return new(SecretError.CorruptedData("Backing record ciphertext length mismatch."));
      }

      Span<byte> sealingKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> rowKey = stackalloc byte[AeadCipher.KeySizeBytes];

      try
      {
         var keyResult = sealingKeys.ExportEpochKey(epoch, sealingKey);

         if (keyResult.Failed)
         {
            return new(keyResult.Error);
         }

         var aadLen = GetRowAadLength(record.TargetName);
         Span<byte> aadStack = stackalloc byte[256];
         using var aadOwner = aadLen <= 256
            ? new SpanOwner<byte>(aadStack[..aadLen])
            : new SpanOwner<byte>(aadLen, clearArray: false);

         WriteRowAad(aadOwner.Span, algorithm, epoch, record.EntityKind, record.TargetName, record.Version);
         KeyDerivation.DeriveSubkey(sealingKey, salt, aadOwner.Span, rowKey);

         var ciphertext = encrypted.Slice(FrameHeaderLength, cipherLen);
         using var plainOwner = new SpanOwner<byte>(cipherLen, clearArray: true);

         try
         {
            var decResult = AeadCipher.Decrypt(algorithm, rowKey, nonce, ciphertext, tag, plainOwner.Span, aadOwner.Span);

            if (decResult.Failed)
            {
               return new(decResult.Error);
            }

            return new(SecretLease.CopyFrom(plainOwner.Span));
         }
         finally
         {
            CryptographicOperations.ZeroMemory(plainOwner.Span);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rowKey);
         CryptographicOperations.ZeroMemory(sealingKey);
      }
   }

   /// <summary>Encrypts a compacted vault and key-ring snapshot under the active epoch with snapshot-revision AAD binding.</summary>
   public static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealSnapshot(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm algorithm,
      long snapshotRevision,
      ReadOnlySpan<byte> plaintextSnapshot)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);

      Span<byte> sealingKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> snapshotKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> nonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      Span<byte> salt = stackalloc byte[SaltSizeBytes];
      Span<byte> tag = stackalloc byte[AeadCipher.TagSizeBytes];

      try
      {
         var keyResult = sealingKeys.ExportCurrentKey(sealingKey);

         if (keyResult.Failed)
         {
            return new(keyResult.Error);
         }

         var epoch = keyResult.Success;
         RandomNumberGenerator.Fill(nonce);
         RandomNumberGenerator.Fill(salt);

         Span<byte> aad = stackalloc byte[26];
         WriteSnapshotAad(aad, algorithm, epoch, snapshotRevision);
         KeyDerivation.DeriveSubkey(sealingKey, salt, aad, snapshotKey);

         int frameLength;

         try
         {
            frameLength = checked(FrameHeaderLength + plaintextSnapshot.Length);
         }
         catch (OverflowException)
         {
            return new(SecretError.InvalidArgument("Snapshot size exceeds maximum frame length."));
         }

         var frame = new byte[frameLength];
         var ciphertextSlice = frame.AsSpan(FrameHeaderLength, plaintextSnapshot.Length);
         var encResult = AeadCipher.Encrypt(algorithm, snapshotKey, nonce, plaintextSnapshot, ciphertextSlice, tag, aad);

         if (encResult.Failed)
         {
            return new(encResult.Error);
         }

         WriteFrameHeader(frame.AsSpan(0, FrameHeaderLength), algorithm, epoch, nonce, tag, salt, plaintextSnapshot.Length);
         return new((epoch, frame));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(snapshotKey);
         CryptographicOperations.ZeroMemory(sealingKey);
      }
   }

   /// <summary>Authenticates and decrypts a compacted <see cref="EncryptedBackingSnapshot"/> into a disposable <see cref="SecretLease"/>.</summary>
   public static Result<SecretLease, SecretError> UnsealSnapshot(
      EpochSealingKeyRing sealingKeys,
      in EncryptedBackingSnapshot snapshot)
   {
      ArgumentNullException.ThrowIfNull(sealingKeys);

      var encrypted = snapshot.EncryptedPayload.AsSpan();

      if (encrypted.Length < FrameHeaderLength)
      {
         return new(SecretError.CorruptedData("Encrypted snapshot payload is truncated."));
      }

      var reader = new ByteReader(encrypted);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != WireMagic)
      {
         return new(SecretError.CorruptedData("Invalid encrypted snapshot header."));
      }

      var version = reader.ReadByte();

      if (version != WireVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported encrypted snapshot version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      var algorithm = (CipherAlgorithm)reader.ReadByte();

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported cipher algorithm in encrypted snapshot."));
      }

      var epoch = reader.ReadBigEndian<uint>();

      if (epoch != snapshot.Epoch)
      {
         SecretMetrics.RecordAuthFailure("snapshot_epoch_mismatch");
         return new(SecretError.AuthenticationFailed("Snapshot epoch metadata does not match encrypted header."));
      }

      var nonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      var tag = reader.ReadBytes(AeadCipher.TagSizeBytes);
      var salt = reader.ReadBytes(SaltSizeBytes);
      var cipherLen = reader.ReadBigEndian<int>();

      if (cipherLen < 0 || reader.BytesRemaining != cipherLen)
      {
         return new(SecretError.CorruptedData("Snapshot ciphertext length mismatch."));
      }

      Span<byte> sealingKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> snapshotKey = stackalloc byte[AeadCipher.KeySizeBytes];

      try
      {
         var keyResult = sealingKeys.ExportEpochKey(epoch, sealingKey);

         if (keyResult.Failed)
         {
            return new(keyResult.Error);
         }

         Span<byte> aad = stackalloc byte[26];
         WriteSnapshotAad(aad, algorithm, epoch, snapshot.SnapshotRevision);
         KeyDerivation.DeriveSubkey(sealingKey, salt, aad, snapshotKey);

         var ciphertext = encrypted.Slice(FrameHeaderLength, cipherLen);
         using var plainOwner = new SpanOwner<byte>(cipherLen, clearArray: true);

         try
         {
            var decResult = AeadCipher.Decrypt(algorithm, snapshotKey, nonce, ciphertext, tag, plainOwner.Span, aad);

            if (decResult.Failed)
            {
               return new(decResult.Error);
            }

            return new(SecretLease.CopyFrom(plainOwner.Span));
         }
         finally
         {
            CryptographicOperations.ZeroMemory(plainOwner.Span);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(snapshotKey);
         CryptographicOperations.ZeroMemory(sealingKey);
      }
   }

   private static void WriteSnapshotAad(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      uint epoch,
      long snapshotRevision)
   {
      "BSKDB-SNAP-V1"u8.CopyTo(destination);
      destination[13] = (byte)algorithm;
      BinaryPrimitives.WriteUInt32BigEndian(destination[14..18], epoch);
      BinaryPrimitives.WriteInt64BigEndian(destination[18..26], snapshotRevision);
   }

   private static Result<(uint Epoch, byte[] Ciphertext), SecretError> SealRow(
      EpochSealingKeyRing sealingKeys,
      CipherAlgorithm algorithm,
      SyncedEntityKind entityKind,
      string targetName,
      uint version,
      ReadOnlySpan<byte> plaintext)
   {
      Span<byte> sealingKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> rowKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> nonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      Span<byte> salt = stackalloc byte[SaltSizeBytes];
      Span<byte> tag = stackalloc byte[AeadCipher.TagSizeBytes];

      try
      {
         var keyResult = sealingKeys.ExportCurrentKey(sealingKey);

         if (keyResult.Failed)
         {
            return new(keyResult.Error);
         }

         var epoch = keyResult.Success;
         RandomNumberGenerator.Fill(nonce);
         RandomNumberGenerator.Fill(salt);

         var aadLen = GetRowAadLength(targetName);
         Span<byte> aadStack = stackalloc byte[256];
         using var aadOwner = aadLen <= 256
            ? new SpanOwner<byte>(aadStack[..aadLen])
            : new SpanOwner<byte>(aadLen, clearArray: false);

         WriteRowAad(aadOwner.Span, algorithm, epoch, entityKind, targetName, version);
         KeyDerivation.DeriveSubkey(sealingKey, salt, aadOwner.Span, rowKey);

         int frameLength;

         try
         {
            frameLength = checked(FrameHeaderLength + plaintext.Length);
         }
         catch (OverflowException)
         {
            return new(SecretError.InvalidArgument("Row payload size exceeds maximum frame length."));
         }

         var frame = new byte[frameLength];
         var ciphertextSlice = frame.AsSpan(FrameHeaderLength, plaintext.Length);
         var encResult = AeadCipher.Encrypt(algorithm, rowKey, nonce, plaintext, ciphertextSlice, tag, aadOwner.Span);

         if (encResult.Failed)
         {
            return new(encResult.Error);
         }

         WriteFrameHeader(frame.AsSpan(0, FrameHeaderLength), algorithm, epoch, nonce, tag, salt, plaintext.Length);
         return new((epoch, frame));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rowKey);
         CryptographicOperations.ZeroMemory(sealingKey);
      }
   }

   private static void WriteFrameHeader(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      uint epoch,
      ReadOnlySpan<byte> nonce,
      ReadOnlySpan<byte> tag,
      ReadOnlySpan<byte> salt,
      int ciphertextLength)
   {
      using var writer = new ByteWriter(destination);
      writer.WriteBigEndian(WireMagic);
      writer.WriteByte(WireVersion);
      writer.WriteByte((byte)algorithm);
      writer.WriteBigEndian(epoch);
      writer.WriteBytes(nonce);
      writer.WriteBytes(tag);
      writer.WriteBytes(salt);
      writer.WriteBigEndian(ciphertextLength);
   }

   private static int GetRowAadLength(string targetName)
      => 8 + 1 + 4 + 1 + 4 + Encoding.UTF8.GetByteCount(targetName) + 4;

   private static void WriteRowAad(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      uint epoch,
      SyncedEntityKind entityKind,
      string targetName,
      uint version)
   {
      "BSKDB-V1"u8.CopyTo(destination);
      destination[8] = (byte)algorithm;
      BinaryPrimitives.WriteUInt32BigEndian(destination[9..13], epoch);
      destination[13] = (byte)entityKind;

      var nameBytesLen = Encoding.UTF8.GetByteCount(targetName);
      BinaryPrimitives.WriteInt32BigEndian(destination[14..18], nameBytesLen);
      Encoding.UTF8.GetBytes(targetName, destination.Slice(18, nameBytesLen));
      BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(18 + nameBytesLen, 4), version);
   }
}
