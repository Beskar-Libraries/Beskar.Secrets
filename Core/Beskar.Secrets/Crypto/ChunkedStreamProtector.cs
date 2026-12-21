using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Buffers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Memory.Writers;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Crypto;

/// <summary>
/// Authenticated chunked streaming cipher (<c>BSKS</c>) protecting arbitrarily large streams against
/// tampering, chunk reordering, chunk duplication, and stream truncation, with HKDF-stretched per-stream KEK wrapping.
/// </summary>
public sealed class ChunkedStreamProtector
{
   private const uint StreamMagic = 0x42534B53;
   private const byte StreamFormatVersion = 1;
   private const int DefaultChunkSize = 64 * 1024;
   private const int MinChunkSize = 1024;
   private const int MaxChunkSize = 16 * 1024 * 1024;

   private readonly IKeyRing _keyRing;

   /// <summary>Initializes a new <see cref="ChunkedStreamProtector"/> backed by the specified key ring.</summary>
   public ChunkedStreamProtector(IKeyRing keyRing)
   {
      ArgumentNullException.ThrowIfNull(keyRing);
      _keyRing = keyRing;
   }

   /// <summary>Encrypts <paramref name="plaintext"/> in authenticated chunks and writes the protected stream to <paramref name="destination"/>.</summary>
   public async ValueTask<VoidResult<SecretError>> EncryptAsync(
      string keyName,
      Stream plaintext,
      Stream destination,
      ReadOnlyMemory<byte> associatedData = default,
      int chunkSize = DefaultChunkSize,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(plaintext);
      ArgumentNullException.ThrowIfNull(destination);

      if (string.IsNullOrWhiteSpace(keyName))
      {
         return new(SecretError.InvalidArgument("Key name must not be empty."));
      }

      if (chunkSize < MinChunkSize || chunkSize > MaxChunkSize)
      {
         return new(SecretError.InvalidArgument(
            $"Chunk size must be between {MinChunkSize.ToString(CultureInfo.InvariantCulture)} and {MaxChunkSize.ToString(CultureInfo.InvariantCulture)} bytes."));
      }

      var keyNameByteCount = Encoding.UTF8.GetByteCount(keyName);

      if (keyNameByteCount is 0 or > ushort.MaxValue)
      {
         return new(SecretError.InvalidArgument("Invalid key name length."));
      }

      using var kekOwner = new MemoryOwner<byte>(AeadCipher.KeySizeBytes, clearArray: true);
      using var dekOwner = new MemoryOwner<byte>(AeadCipher.KeySizeBytes, clearArray: true);
      using var baseNonceOwner = new MemoryOwner<byte>(AeadCipher.NonceSizeBytes, clearArray: true);
      using var kekNonceOwner = new MemoryOwner<byte>(AeadCipher.NonceSizeBytes, clearArray: true);
      using var wrappedDekOwner = new MemoryOwner<byte>(AeadCipher.KeySizeBytes, clearArray: true);
      using var dekTagOwner = new MemoryOwner<byte>(AeadCipher.TagSizeBytes, clearArray: true);
      using var plainBuffer = new MemoryOwner<byte>(chunkSize, clearArray: true);
      using var cipherBuffer = new MemoryOwner<byte>(checked(chunkSize + 21), clearArray: true);

      try
      {
         var keyResult = _keyRing.ExportPrimaryKey(keyName, KeyPurpose.EnvelopeEncryption, kekOwner.Span);

         if (keyResult.Failed)
         {
            return new(keyResult.Error);
         }

         var keyInfo = keyResult.Success;

         RandomNumberGenerator.Fill(dekOwner.Span);
         RandomNumberGenerator.Fill(baseNonceOwner.Span);
         RandomNumberGenerator.Fill(kekNonceOwner.Span);

         var keyNameBytes = Encoding.UTF8.GetBytes(keyName);
         var wrapResult = WrapStreamDek(
            keyInfo.Algorithm,
            chunkSize,
            kekOwner.Span,
            baseNonceOwner.Span,
            kekNonceOwner.Span,
            dekOwner.Span,
            wrappedDekOwner.Span,
            dekTagOwner.Span,
            keyNameBytes,
            keyInfo.Version);

         if (wrapResult.Failed)
         {
            return wrapResult;
         }

         var headerLength = checked(4 + 1 + 1 + 4 + AeadCipher.NonceSizeBytes + 2 + keyNameBytes.Length + 4 + AeadCipher.NonceSizeBytes + AeadCipher.KeySizeBytes + AeadCipher.TagSizeBytes);
         using var headerOwner = new MemoryOwner<byte>(headerLength, clearArray: false);
         WriteStreamHeader(
            headerOwner.Span,
            keyInfo.Algorithm,
            chunkSize,
            baseNonceOwner.Span,
            keyNameBytes,
            keyInfo.Version,
            kekNonceOwner.Span,
            wrappedDekOwner.Span,
            dekTagOwner.Span);

         await destination.WriteAsync(headerOwner.Memory, ct).ConfigureAwait(false);

         ulong chunkIndex = 0;

         while (true)
         {
            var bytesRead = await ReadFullChunkAsync(plaintext, plainBuffer.Memory, ct).ConfigureAwait(false);
            var isFinal = bytesRead < chunkSize;

            var encResult = EncryptChunkFrame(
               keyInfo.Algorithm,
               dekOwner.Span,
               baseNonceOwner.Span,
               chunkIndex,
               isFinal,
               plainBuffer.Span[..bytesRead],
               cipherBuffer.Span,
               associatedData.Span);

            if (encResult.Failed)
            {
               return encResult;
            }

            await destination.WriteAsync(cipherBuffer.Memory[..(21 + bytesRead)], ct).ConfigureAwait(false);

            if (isFinal)
            {
               break;
            }

            chunkIndex++;
         }

         return new();
      }
      finally
      {
         CryptographicOperations.ZeroMemory(kekOwner.Span);
         CryptographicOperations.ZeroMemory(dekOwner.Span);
         CryptographicOperations.ZeroMemory(plainBuffer.Span);
      }
   }

   /// <summary>
   /// Authenticates and decrypts a <c>BSKS</c> stream from <paramref name="ciphertext"/> into <paramref name="destination"/>.
   /// Fails closed on any modified chunk, reordered chunk, missing final chunk, or trailing garbage bytes.
   /// Because chunks are streamed directly to <paramref name="destination"/>, callers must discard or truncate
   /// <paramref name="destination"/> if this method returns a failed result.
   /// </summary>
   public async ValueTask<VoidResult<SecretError>> DecryptAsync(
      Stream ciphertext,
      Stream destination,
      ReadOnlyMemory<byte> associatedData = default,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(ciphertext);
      ArgumentNullException.ThrowIfNull(destination);

      using var prefixOwner = new MemoryOwner<byte>(24, clearArray: false);
      var prefixRead = await ReadFullChunkAsync(ciphertext, prefixOwner.Memory, ct).ConfigureAwait(false);

      if (prefixRead < 24)
      {
         return new(SecretError.CorruptedData("Stream header is truncated."));
      }

      var prefixResult = ParseStreamPrefix(
         prefixOwner.Span,
         out var algorithm,
         out var chunkSize,
         out var keyNameLength);

      if (prefixResult.Failed)
      {
         return prefixResult;
      }

      var tailLength = keyNameLength + 4 + AeadCipher.NonceSizeBytes + AeadCipher.KeySizeBytes + AeadCipher.TagSizeBytes;
      using var tailOwner = new MemoryOwner<byte>(tailLength, clearArray: false);
      var tailRead = await ReadFullChunkAsync(ciphertext, tailOwner.Memory, ct).ConfigureAwait(false);

      if (tailRead < tailLength)
      {
         return new(SecretError.CorruptedData("Stream header key block is truncated."));
      }

      using var kekOwner = new MemoryOwner<byte>(AeadCipher.KeySizeBytes, clearArray: true);
      using var dekOwner = new MemoryOwner<byte>(AeadCipher.KeySizeBytes, clearArray: true);

      try
      {
         var baseNonce = prefixOwner.Span.Slice(10, AeadCipher.NonceSizeBytes);
         var unwrapResult = UnwrapStreamDek(algorithm, chunkSize, baseNonce, tailOwner.Span, keyNameLength, kekOwner.Span, dekOwner.Span);

         if (unwrapResult.Failed)
         {
            return unwrapResult;
         }

         using var frameHeaderOwner = new MemoryOwner<byte>(21, clearArray: false);
         using var cipherBuffer = new MemoryOwner<byte>(chunkSize, clearArray: false);
         using var plainBuffer = new MemoryOwner<byte>(chunkSize, clearArray: true);

         try
         {
            ulong chunkIndex = 0;

            while (true)
            {
               var frameRead = await ReadFullChunkAsync(ciphertext, frameHeaderOwner.Memory, ct).ConfigureAwait(false);

               if (frameRead < 21)
               {
                  return new(SecretError.AuthenticationFailed("Encrypted stream was truncated before final chunk."));
               }

               var isFinalByte = frameHeaderOwner.Span[0];

               if (isFinalByte is not (0 or 1))
               {
                  return new(SecretError.CorruptedData("Invalid chunk finality marker."));
               }

               var isFinal = isFinalByte == 1;
               var chunkLength = BinaryPrimitives.ReadInt32BigEndian(frameHeaderOwner.Span[1..5]);

               if (chunkLength < 0 || chunkLength > chunkSize)
               {
                  return new(SecretError.CorruptedData("Chunk length exceeds negotiated chunk size."));
               }

               if (chunkLength > 0)
               {
                  var payloadRead = await ReadFullChunkAsync(ciphertext, cipherBuffer.Memory[..chunkLength], ct).ConfigureAwait(false);

                  if (payloadRead < chunkLength)
                  {
                     return new(SecretError.AuthenticationFailed("Encrypted chunk payload was truncated."));
                  }
               }

               var decResult = DecryptChunkFrame(
                  algorithm,
                  dekOwner.Span,
                  prefixOwner.Span.Slice(10, AeadCipher.NonceSizeBytes),
                  chunkIndex,
                  isFinal,
                  frameHeaderOwner.Span.Slice(5, AeadCipher.TagSizeBytes),
                  cipherBuffer.Span[..chunkLength],
                  plainBuffer.Span[..chunkLength],
                  associatedData.Span);

               if (decResult.Failed)
               {
                  return decResult;
               }

               if (chunkLength > 0)
               {
                  await destination.WriteAsync(plainBuffer.Memory[..chunkLength], ct).ConfigureAwait(false);
               }

               if (isFinal)
               {
                  var trailingByte = await ciphertext.ReadAsync(frameHeaderOwner.Memory[..1], ct).ConfigureAwait(false);

                  if (trailingByte != 0)
                  {
                     return new(SecretError.AuthenticationFailed("Unexpected trailing data after final authenticated chunk."));
                  }

                  return new();
               }

               chunkIndex++;
            }
         }
         finally
         {
            CryptographicOperations.ZeroMemory(plainBuffer.Span);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(kekOwner.Span);
         CryptographicOperations.ZeroMemory(dekOwner.Span);
      }
   }

   private VoidResult<SecretError> UnwrapStreamDek(
      CipherAlgorithm algorithm,
      int chunkSize,
      ReadOnlySpan<byte> baseNonce,
      ReadOnlySpan<byte> tailSpan,
      int keyNameLength,
      Span<byte> kek,
      Span<byte> dek)
   {
      var reader = new ByteReader(tailSpan);
      var keyNameBytes = reader.ReadBytes(keyNameLength);
      var keyName = Encoding.UTF8.GetString(keyNameBytes);
      var keyVersion = reader.ReadBigEndian<uint>();
      var kekNonce = reader.ReadBytes(AeadCipher.NonceSizeBytes);
      var wrappedDek = reader.ReadBytes(AeadCipher.KeySizeBytes);
      var dekTag = reader.ReadBytes(AeadCipher.TagSizeBytes);

      var keyResult = _keyRing.ExportKeyVersion(keyName, keyVersion, KeyPurpose.EnvelopeEncryption, kek);

      if (keyResult.Failed)
      {
         return new(keyResult.Error);
      }

      if (keyResult.Success.Algorithm != algorithm)
      {
         return new(SecretError.AuthenticationFailed("Stream cipher algorithm does not match the referenced key version."));
      }

      var aadLength = BuildStreamKekAadLength(keyNameBytes.Length);
      Span<byte> kekAad = aadLength <= 256 ? stackalloc byte[aadLength] : new byte[aadLength];
      WriteStreamKekAad(kekAad, algorithm, chunkSize, keyNameBytes, keyVersion);

      Span<byte> wrapKey = stackalloc byte[AeadCipher.KeySizeBytes];

      try
      {
         KeyDerivation.DeriveSubkey(kek, baseNonce, kekAad, wrapKey);
         return AeadCipher.Decrypt(algorithm, wrapKey, kekNonce, wrappedDek, dekTag, dek, kekAad);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(wrapKey);
      }
   }

   private static VoidResult<SecretError> WrapStreamDek(
      CipherAlgorithm algorithm,
      int chunkSize,
      ReadOnlySpan<byte> kek,
      ReadOnlySpan<byte> baseNonce,
      ReadOnlySpan<byte> kekNonce,
      ReadOnlySpan<byte> dek,
      Span<byte> wrappedDek,
      Span<byte> dekTag,
      ReadOnlySpan<byte> keyNameBytes,
      uint keyVersion)
   {
      var aadLength = BuildStreamKekAadLength(keyNameBytes.Length);
      Span<byte> kekAad = aadLength <= 256 ? stackalloc byte[aadLength] : new byte[aadLength];
      WriteStreamKekAad(kekAad, algorithm, chunkSize, keyNameBytes, keyVersion);

      Span<byte> wrapKey = stackalloc byte[AeadCipher.KeySizeBytes];

      try
      {
         KeyDerivation.DeriveSubkey(kek, baseNonce, kekAad, wrapKey);
         return AeadCipher.Encrypt(algorithm, wrapKey, kekNonce, dek, wrappedDek, dekTag, kekAad);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(wrapKey);
      }
   }

   private static int BuildStreamKekAadLength(int keyNameBytesLength) => 4 + 1 + 1 + 4 + keyNameBytesLength + 4 + 4;

   private static void WriteStreamKekAad(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      int chunkSize,
      ReadOnlySpan<byte> keyNameBytes,
      uint keyVersion)
   {
      BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], StreamMagic);
      destination[4] = StreamFormatVersion;
      destination[5] = (byte)algorithm;
      BinaryPrimitives.WriteInt32BigEndian(destination[6..10], chunkSize);
      keyNameBytes.CopyTo(destination.Slice(10, keyNameBytes.Length));
      var offset = 10 + keyNameBytes.Length;
      BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset, 4), keyVersion);
      offset += 4;
      destination[offset] = (byte)'s';
      destination[offset + 1] = (byte)'d';
      destination[offset + 2] = (byte)'e';
      destination[offset + 3] = (byte)'k';
   }

   private static void WriteStreamHeader(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      int chunkSize,
      ReadOnlySpan<byte> baseNonce,
      ReadOnlySpan<byte> keyNameBytes,
      uint keyVersion,
      ReadOnlySpan<byte> kekNonce,
      ReadOnlySpan<byte> wrappedDek,
      ReadOnlySpan<byte> dekTag)
   {
      using var writer = new ByteWriter(destination);
      writer.WriteBigEndian(StreamMagic);
      writer.WriteByte(StreamFormatVersion);
      writer.WriteByte((byte)algorithm);
      writer.WriteBigEndian(chunkSize);
      writer.WriteBytes(baseNonce);
      writer.WriteBigEndian((ushort)keyNameBytes.Length);
      writer.WriteBytes(keyNameBytes);
      writer.WriteBigEndian(keyVersion);
      writer.WriteBytes(kekNonce);
      writer.WriteBytes(wrappedDek);
      writer.WriteBytes(dekTag);
   }

   private static VoidResult<SecretError> ParseStreamPrefix(
      ReadOnlySpan<byte> prefix,
      out CipherAlgorithm algorithm,
      out int chunkSize,
      out ushort keyNameLength)
   {
      algorithm = default;
      chunkSize = 0;
      keyNameLength = 0;

      var reader = new ByteReader(prefix);
      var magic = reader.ReadBigEndian<uint>();

      if (magic != StreamMagic)
      {
         return new(SecretError.Create(SecretErrorCode.InvalidEnvelope, "Invalid encrypted stream magic bytes."));
      }

      var version = reader.ReadByte();

      if (version != StreamFormatVersion)
      {
         return new(SecretError.Create(
            SecretErrorCode.UnsupportedVersion,
            $"Unsupported stream version {version.ToString(CultureInfo.InvariantCulture)}."));
      }

      algorithm = (CipherAlgorithm)reader.ReadByte();

      if (!algorithm.IsFastDefined())
      {
         return new(SecretError.Create(SecretErrorCode.UnsupportedAlgorithm, "Unsupported stream cipher algorithm."));
      }

      chunkSize = reader.ReadBigEndian<int>();

      if (chunkSize < MinChunkSize || chunkSize > MaxChunkSize)
      {
         return new(SecretError.CorruptedData("Invalid chunk size in stream header."));
      }

      reader.ReadBytes(AeadCipher.NonceSizeBytes);
      keyNameLength = reader.ReadBigEndian<ushort>();

      if (keyNameLength == 0)
      {
         return new(SecretError.CorruptedData("Empty key name in stream header."));
      }

      return new();
   }

   private static VoidResult<SecretError> EncryptChunkFrame(
      CipherAlgorithm algorithm,
      ReadOnlySpan<byte> dek,
      ReadOnlySpan<byte> baseNonce,
      ulong chunkIndex,
      bool isFinal,
      ReadOnlySpan<byte> plainChunk,
      Span<byte> frameOutput,
      ReadOnlySpan<byte> callerAad)
   {
      Span<byte> chunkNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      DeriveChunkNonce(baseNonce, chunkIndex, chunkNonce);

      var aadLength = checked(15 + callerAad.Length);
      using var aadOwner = new SpanOwner<byte>(aadLength, clearArray: false);
      WriteChunkAad(aadOwner.Span, algorithm, chunkIndex, isFinal, callerAad);

      frameOutput[0] = isFinal ? (byte)1 : (byte)0;
      BinaryPrimitives.WriteInt32BigEndian(frameOutput[1..5], plainChunk.Length);

      var tagSlice = frameOutput.Slice(5, AeadCipher.TagSizeBytes);
      var cipherSlice = frameOutput.Slice(21, plainChunk.Length);

      return AeadCipher.Encrypt(algorithm, dek, chunkNonce, plainChunk, cipherSlice, tagSlice, aadOwner.Span);
   }

   private static VoidResult<SecretError> DecryptChunkFrame(
      CipherAlgorithm algorithm,
      ReadOnlySpan<byte> dek,
      ReadOnlySpan<byte> baseNonce,
      ulong chunkIndex,
      bool isFinal,
      ReadOnlySpan<byte> tag,
      ReadOnlySpan<byte> cipherChunk,
      Span<byte> plainChunk,
      ReadOnlySpan<byte> callerAad)
   {
      Span<byte> chunkNonce = stackalloc byte[AeadCipher.NonceSizeBytes];
      DeriveChunkNonce(baseNonce, chunkIndex, chunkNonce);

      var aadLength = checked(15 + callerAad.Length);
      using var aadOwner = new SpanOwner<byte>(aadLength, clearArray: false);
      WriteChunkAad(aadOwner.Span, algorithm, chunkIndex, isFinal, callerAad);

      return AeadCipher.Decrypt(algorithm, dek, chunkNonce, cipherChunk, tag, plainChunk, aadOwner.Span);
   }

   private static void DeriveChunkNonce(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, Span<byte> destination)
   {
      baseNonce.CopyTo(destination);
      Span<byte> counterBytes = stackalloc byte[8];
      BinaryPrimitives.WriteUInt64BigEndian(counterBytes, chunkIndex);

      for (var i = 0; i < 8; i++)
      {
         destination[4 + i] ^= counterBytes[i];
      }
   }

   private static void WriteChunkAad(
      Span<byte> destination,
      CipherAlgorithm algorithm,
      ulong chunkIndex,
      bool isFinal,
      ReadOnlySpan<byte> callerAad)
   {
      BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], StreamMagic);
      destination[4] = StreamFormatVersion;
      destination[5] = (byte)algorithm;
      BinaryPrimitives.WriteUInt64BigEndian(destination[6..14], chunkIndex);
      destination[14] = isFinal ? (byte)1 : (byte)0;

      if (!callerAad.IsEmpty)
      {
         callerAad.CopyTo(destination[15..]);
      }
   }

   private static async ValueTask<int> ReadFullChunkAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
   {
      var totalRead = 0;

      while (totalRead < buffer.Length)
      {
         var read = await stream.ReadAsync(buffer[totalRead..], ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         totalRead += read;
      }

      return totalRead;
   }
}
