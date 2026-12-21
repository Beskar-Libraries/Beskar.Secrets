using System.Globalization;
using System.Text;
using Beskar.Memory.Buffers;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Codecs;

/// <summary>
/// Compact zero-JSON binary wire codec (<c>BSKN</c> v1) for <see cref="SecretSyncNotification"/> messages
/// transmitted over pub/sub invalidation buses such as <c>Beskar.Mqtt</c>.
/// </summary>
public static class SecretSyncNotificationCodec
{
   private const uint WireMagic = 0x42534B4E;
   private const byte WireVersion = 1;

   /// <summary>Encodes a <see cref="SecretSyncNotification"/> into a compact binary byte array.</summary>
   public static byte[] Encode(in SecretSyncNotification notification)
   {
      if (!notification.EntityKind.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(notification), "Unsupported synced entity kind.");
      }

      if (!notification.MutationKind.IsFastDefined())
      {
         throw new ArgumentOutOfRangeException(nameof(notification), "Unsupported synced mutation kind.");
      }

      var targetName = notification.TargetName ?? string.Empty;
      var originNodeId = notification.OriginNodeId ?? string.Empty;
      var targetBytesCount = Encoding.UTF8.GetByteCount(targetName);
      var originBytesCount = Encoding.UTF8.GetByteCount(originNodeId);

      ArgumentOutOfRangeException.ThrowIfGreaterThan(targetBytesCount, ushort.MaxValue);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(originBytesCount, ushort.MaxValue);

      var totalSize = 4 + 1 + 8 + 1 + 1 + 2 + targetBytesCount + 2 + originBytesCount;
      var buffer = new byte[totalSize];

      using var writer = new ByteWriter(buffer);
      writer.WriteBigEndian(WireMagic);
      writer.WriteByte(WireVersion);
      writer.WriteBigEndian(notification.Revision);
      writer.WriteByte((byte)notification.EntityKind);
      writer.WriteByte((byte)notification.MutationKind);
      writer.WriteBigEndian((ushort)targetBytesCount);
      writer.WriteString(targetName, Encoding.UTF8);
      writer.WriteBigEndian((ushort)originBytesCount);
      writer.WriteString(originNodeId, Encoding.UTF8);

      return buffer;
   }

   /// <summary>Decodes a binary <c>BSKN</c> v1 frame into a <see cref="SecretSyncNotification"/>.</summary>
   public static Result<SecretSyncNotification, SecretError> Decode(ReadOnlySpan<byte> payload)
   {
      if (payload.Length < 19)
      {
         return new(SecretError.CorruptedData("Sync notification payload is truncated."));
      }

      var reader = new ByteReader(payload);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != WireMagic)
      {
         return new(SecretError.CorruptedData("Invalid sync notification magic bytes."));
      }

      var version = reader.ReadByte();

      if (version != WireVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported sync notification version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      var revision = reader.ReadBigEndian<long>();
      var entityKind = (SyncedEntityKind)reader.ReadByte();
      var mutationKind = (SyncedMutationKind)reader.ReadByte();

      if (!entityKind.IsFastDefined() || !mutationKind.IsFastDefined())
      {
         return new(SecretError.CorruptedData("Invalid entity or mutation kind in sync notification."));
      }

      var targetLen = reader.ReadBigEndian<ushort>();

      if (targetLen > reader.BytesRemaining)
      {
         return new(SecretError.CorruptedData("Truncated target name in sync notification."));
      }

      var targetName = targetLen > 0 ? Encoding.UTF8.GetString(reader.ReadBytes(targetLen)) : string.Empty;

      if (reader.BytesRemaining < 2)
      {
         return new(SecretError.CorruptedData("Truncated origin node ID length in sync notification."));
      }

      var originLen = reader.ReadBigEndian<ushort>();

      if (originLen != reader.BytesRemaining)
      {
         return new(SecretError.CorruptedData("Origin node ID length mismatch in sync notification."));
      }

      var originNodeId = originLen > 0 ? Encoding.UTF8.GetString(reader.ReadBytes(originLen)) : string.Empty;

      return new(new SecretSyncNotification(revision, entityKind, mutationKind, targetName, originNodeId));
   }
}
