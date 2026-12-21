using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class ChunkedStreamProtectorTests
{
   [Test]
   [MatrixDataSource]
   public async Task StreamEncryptDecryptRoundtripsAcrossAlgorithmsChunkSizesAndLengths(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(1024, 4096)] int chunkSize,
      [Matrix(0, 1, 512, 1023, 1024, 1025, 3500)] int payloadLength)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup", algorithm);

      var protector = new ChunkedStreamProtector(ring);
      var payload = new byte[payloadLength];
      RandomNumberGenerator.Fill(payload);
      var aad = Encoding.UTF8.GetBytes($"stream:{algorithm}:{payloadLength}");

      using var plainIn = new MemoryStream(payload, writable: false);
      using var encrypted = new MemoryStream();
      var encResult = await protector.EncryptAsync("backup", plainIn, encrypted, aad, chunkSize);
      await Assert.That(encResult.IsSuccess).IsTrue();

      encrypted.Position = 0;
      using var plainOut = new MemoryStream();
      var decResult = await protector.DecryptAsync(encrypted, plainOut, aad);

      await Assert.That(decResult.IsSuccess).IsTrue();
      await Assert.That(plainOut.ToArray().SequenceEqual(payload)).IsTrue();
   }

   [Test]
   [Arguments(0)]
   [Arguments(10)]
   [Arguments(23)]
   [Arguments(30)]
   [Arguments(80)]
   public async Task TruncatedStreamHeaderOrKeyBlockFailsClosed(int truncatedLength)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup", CipherAlgorithm.Aes256Gcm);

      var protector = new ChunkedStreamProtector(ring);
      using var encrypted = new MemoryStream();
      await protector.EncryptAsync("backup", new MemoryStream(new byte[2500]), encrypted, chunkSize: 1024);

      var slice = encrypted.ToArray()[..truncatedLength];
      using var output = new MemoryStream();
      var result = await protector.DecryptAsync(new MemoryStream(slice), output);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   [Test]
   [Arguments(0, SecretErrorCode.InvalidEnvelope)]
   [Arguments(4, SecretErrorCode.UnsupportedVersion)]
   [Arguments(5, SecretErrorCode.UnsupportedAlgorithm)]
   [Arguments(6, SecretErrorCode.CorruptedData)]
   [Arguments(10, SecretErrorCode.AuthenticationFailed)]
   [Arguments(34, SecretErrorCode.AuthenticationFailed)]
   [Arguments(50, SecretErrorCode.AuthenticationFailed)]
   [Arguments(85, SecretErrorCode.AuthenticationFailed)]
   public async Task CorruptedStreamHeaderFieldsFailClosed(int byteOffset, SecretErrorCode expectedError)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup", CipherAlgorithm.Aes256Gcm);

      var protector = new ChunkedStreamProtector(ring);
      using var encrypted = new MemoryStream();
      await protector.EncryptAsync("backup", new MemoryStream(new byte[2500]), encrypted, chunkSize: 1024);

      var mutated = encrypted.ToArray();
      mutated[byteOffset] ^= 0xFF;

      using var output = new MemoryStream();
      var result = await protector.DecryptAsync(new MemoryStream(mutated), output);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   [Arguments("swapChunks")]
   [Arguments("duplicateFirstChunk")]
   [Arguments("dropFinalChunk")]
   [Arguments("truncateMidChunk")]
   [Arguments("appendTrailingByte")]
   [Arguments("flipFinalityToInvalid")]
   [Arguments("flipFirstChunkFinalityToFinal")]
   [Arguments("flipChunkTag")]
   [Arguments("flipChunkPayload")]
   [Arguments("wrongAad")]
   public async Task StreamProtectorDetectsAllChunkOrderingTruncationAndTamperAttacks(string attack)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup", CipherAlgorithm.ChaCha20Poly1305);

      var protector = new ChunkedStreamProtector(ring);
      var payload = new byte[2500];
      RandomNumberGenerator.Fill(payload);
      var aad = "stream-aad"u8.ToArray();

      using var encrypted = new MemoryStream();
      await protector.EncryptAsync("backup", new MemoryStream(payload), encrypted, aad, chunkSize: 1024);
      var bytes = encrypted.ToArray();

      var headerLen = 24 + "backup".Length + 4 + 12 + 32 + 16;
      var chunk0Len = 21 + 1024;
      var chunk1Len = 21 + 1024;
      var chunk0Offset = headerLen;
      var chunk1Offset = headerLen + chunk0Len;
      var chunk2Offset = chunk1Offset + chunk1Len;

      byte[] attacked;
      var verifyAad = aad;
      var expectedCode = SecretErrorCode.AuthenticationFailed;

      switch (attack)
      {
         case "swapChunks":
            attacked = bytes.ToArray();
            Buffer.BlockCopy(bytes, chunk1Offset, attacked, chunk0Offset, chunk1Len);
            Buffer.BlockCopy(bytes, chunk0Offset, attacked, chunk1Offset, chunk0Len);
            break;
         case "duplicateFirstChunk":
            attacked = bytes.ToArray();
            Buffer.BlockCopy(bytes, chunk0Offset, attacked, chunk1Offset, chunk0Len);
            break;
         case "dropFinalChunk":
            attacked = bytes[..chunk2Offset];
            break;
         case "truncateMidChunk":
            attacked = bytes[..(chunk1Offset + 50)];
            break;
         case "appendTrailingByte":
            attacked = [.. bytes, 0x01];
            break;
         case "flipFinalityToInvalid":
            attacked = bytes.ToArray();
            attacked[chunk0Offset] = 2;
            expectedCode = SecretErrorCode.CorruptedData;
            break;
         case "flipFirstChunkFinalityToFinal":
            attacked = bytes.ToArray();
            attacked[chunk0Offset] = 1;
            break;
         case "flipChunkTag":
            attacked = bytes.ToArray();
            attacked[chunk1Offset + 8] ^= 0x01;
            break;
         case "flipChunkPayload":
            attacked = bytes.ToArray();
            attacked[chunk1Offset + 30] ^= 0x40;
            break;
         case "wrongAad":
            attacked = bytes;
            verifyAad = "wrong-aad"u8.ToArray();
            break;
         default:
            throw new InvalidOperationException();
      }

      using var output = new MemoryStream();
      var result = await protector.DecryptAsync(new MemoryStream(attacked), output, verifyAad);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(expectedCode);
   }

   [Test]
   [Arguments(0)]
   [Arguments(512)]
   [Arguments(1023)]
   [Arguments(16 * 1024 * 1024 + 1)]
   public async Task EncryptAsyncRejectsInvalidChunkSizes(int invalidChunkSize)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup");
      var protector = new ChunkedStreamProtector(ring);

      var result = await protector.EncryptAsync("backup", new MemoryStream([1, 2, 3]), new MemoryStream(), chunkSize: invalidChunkSize);
      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
   }

   [Test]
   public async Task StreamProtectorSupportsKeyRotationAndRejectsRevokedKeysAndBadArguments()
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup", CipherAlgorithm.Aes256Gcm);
      var protector = new ChunkedStreamProtector(ring);

      await Assert.That((await protector.EncryptAsync("", new MemoryStream(), new MemoryStream())).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That((await protector.EncryptAsync("missing", new MemoryStream(), new MemoryStream())).Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);

      var data = Encoding.UTF8.GetBytes("archived-backup-v1");
      using var streamV1 = new MemoryStream();
      await Assert.That((await protector.EncryptAsync("backup", new MemoryStream(data), streamV1, chunkSize: 1024)).IsSuccess).IsTrue();

      ring.RotateKey("backup", CipherAlgorithm.ChaCha20Poly1305);

      streamV1.Position = 0;
      using var outV1 = new MemoryStream();
      await Assert.That((await protector.DecryptAsync(streamV1, outV1)).IsSuccess).IsTrue();
      await Assert.That(outV1.ToArray().SequenceEqual(data)).IsTrue();

      ring.RevokeKey("backup", 1);

      streamV1.Position = 0;
      var afterRevoke = await protector.DecryptAsync(streamV1, new MemoryStream());
      await Assert.That(afterRevoke.Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
   }

   [Test]
   public async Task TamperingChunkSizeHeaderWithinValidBoundsFailsAuthentication()
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("backup", CipherAlgorithm.Aes256Gcm);

      var protector = new ChunkedStreamProtector(ring);
      var payload = Encoding.UTF8.GetBytes("stream-chunk-size-integrity-check");

      using var encrypted = new MemoryStream();
      var encResult = await protector.EncryptAsync("backup", new MemoryStream(payload), encrypted, chunkSize: 1024);
      await Assert.That(encResult.IsSuccess).IsTrue();

      var tampered = encrypted.ToArray();
      BinaryPrimitives.WriteInt32BigEndian(tampered.AsSpan(6, 4), 16 * 1024 * 1024);

      using var output = new MemoryStream();
      var decResult = await protector.DecryptAsync(new MemoryStream(tampered), output);

      await Assert.That(decResult.Failed).IsTrue();
      await Assert.That(decResult.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
   }
}
