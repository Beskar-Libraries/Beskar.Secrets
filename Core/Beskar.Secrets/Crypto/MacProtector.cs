using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Crypto;

/// <summary>
/// Versioned HMAC-SHA256 signing and verification engine backed by <see cref="IKeyRing"/>.
/// Produces compact self-describing tags (<c>BSKM</c> + version + 32-byte MAC) so rotated signing keys
/// continue verifying previously issued tokens, webhooks, and audit chain links with zero downtime.
/// </summary>
public sealed class MacProtector
{
   private const uint MacMagic = 0x42534B4D;
   private const byte MacFormatVersion = 1;

   /// <summary>Fixed binary byte length of a versioned MAC token (<c>4 magic + 1 format + 4 keyVersion + 32 HMAC-SHA256 = 41 bytes</c>).</summary>
   public const int TokenLengthBytes = 4 + 1 + 4 + HMACSHA256.HashSizeInBytes;

   private readonly IKeyRing _keyRing;

   /// <summary>Initializes a new <see cref="MacProtector"/> backed by <paramref name="keyRing"/>.</summary>
   public MacProtector(IKeyRing keyRing)
   {
      ArgumentNullException.ThrowIfNull(keyRing);
      _keyRing = keyRing;
   }

   /// <summary>
   /// Computes a versioned HMAC-SHA256 token for <paramref name="payload"/> using the primary active key version
   /// and writes it into <paramref name="destination"/> (must be at least <see cref="TokenLengthBytes"/> bytes).
   /// </summary>
   public Result<int, SecretError> Sign(
      string keyName,
      ReadOnlySpan<byte> payload,
      Span<byte> destination,
      ReadOnlySpan<byte> context = default)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (destination.Length < TokenLengthBytes)
      {
         return new(SecretError.Create(
            SecretErrorCode.BufferTooSmall,
            $"Destination buffer must be at least {TokenLengthBytes.ToString(CultureInfo.InvariantCulture)} bytes."));
      }

      Span<byte> rootKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> derivedKey = stackalloc byte[AeadCipher.KeySizeBytes];

      try
      {
         var keyResult = _keyRing.ExportPrimaryKey(keyName, KeyPurpose.SymmetricSigning, rootKey);

         if (keyResult.Failed)
         {
            return new(keyResult.Error);
         }

         var keyInfo = keyResult.Success;
         DeriveSigningSubkey(rootKey, keyName, keyInfo.Version, context, derivedKey);

         BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], MacMagic);
         destination[4] = MacFormatVersion;
         BinaryPrimitives.WriteUInt32BigEndian(destination[5..9], keyInfo.Version);

         HMACSHA256.HashData(derivedKey, payload, destination.Slice(9, HMACSHA256.HashSizeInBytes));
         return new(TokenLengthBytes);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rootKey);
         CryptographicOperations.ZeroMemory(derivedKey);
      }
   }

   /// <summary>
   /// Verifies a versioned MAC token in constant time against the key version embedded in the token header,
   /// returning the authenticated key version on success.
   /// </summary>
   public Result<uint, SecretError> Verify(
      string keyName,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> token,
      ReadOnlySpan<byte> context = default)
   {
      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (token.Length != TokenLengthBytes)
      {
         SecretMetrics.RecordAuthFailure("mac_length");
         return new(SecretError.AuthenticationFailed("Invalid MAC token length."));
      }

      var magic = BinaryPrimitives.ReadUInt32BigEndian(token[0..4]);

      if (magic != MacMagic || token[4] != MacFormatVersion)
      {
         SecretMetrics.RecordAuthFailure("mac_header");
         return new(SecretError.AuthenticationFailed("Invalid MAC token header."));
      }

      var keyVersion = BinaryPrimitives.ReadUInt32BigEndian(token[5..9]);
      var expectedTag = token.Slice(9, HMACSHA256.HashSizeInBytes);

      Span<byte> rootKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> derivedKey = stackalloc byte[AeadCipher.KeySizeBytes];
      Span<byte> computedTag = stackalloc byte[HMACSHA256.HashSizeInBytes];

      try
      {
         var keyResult = _keyRing.ExportKeyVersion(keyName, keyVersion, KeyPurpose.SymmetricSigning, rootKey);

         if (keyResult.Failed)
         {
            SecretMetrics.RecordAuthFailure("mac_key");
            return new(keyResult.Error);
         }

         DeriveSigningSubkey(rootKey, keyName, keyVersion, context, derivedKey);
         HMACSHA256.HashData(derivedKey, payload, computedTag);

         if (!CryptographicOperations.FixedTimeEquals(computedTag, expectedTag))
         {
            SecretMetrics.RecordAuthFailure("mac_mismatch");
            return new(SecretError.AuthenticationFailed("MAC verification failed."));
         }

         return new(keyVersion);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(rootKey);
         CryptographicOperations.ZeroMemory(derivedKey);
         CryptographicOperations.ZeroMemory(computedTag);
      }
   }

   private static void DeriveSigningSubkey(
      ReadOnlySpan<byte> rootKey,
      string keyName,
      uint keyVersion,
      ReadOnlySpan<byte> context,
      Span<byte> destination)
   {
      var nameBytesLen = Encoding.UTF8.GetByteCount(keyName);
      var infoLen = checked(10 + 4 + nameBytesLen + 4 + context.Length);
      Span<byte> info = infoLen <= 256 ? stackalloc byte[infoLen] : new byte[infoLen];

      "BSKM-HMAC:"u8.CopyTo(info);
      BinaryPrimitives.WriteInt32BigEndian(info.Slice(10, 4), nameBytesLen);
      Encoding.UTF8.GetBytes(keyName, info.Slice(14, nameBytesLen));
      BinaryPrimitives.WriteUInt32BigEndian(info.Slice(14 + nameBytesLen, 4), keyVersion);

      if (!context.IsEmpty)
      {
         context.CopyTo(info[(18 + nameBytesLen)..]);
      }

      KeyDerivation.DeriveSubkey(rootKey, default, info, destination);
   }
}
