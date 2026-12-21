using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;

namespace Beskar.Secrets.Tests;

public sealed class ChunkedStreamProtectorTests
{
   [Test]
   public async Task MultiChunkStreamEncryptDecryptAndTamperRejectionWorkEndToEnd()
   {
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("stream-key", CipherAlgorithm.Aes256Gcm);

      var protector = new ChunkedStreamProtector(keyRing);
      var original = new byte[5_000];

      for (var i = 0; i < original.Length; i++)
      {
         original[i] = (byte)(i * 31);
      }

      var aad = "blob:backup-001"u8.ToArray();
      await using var src = new MemoryStream(original);
      await using var cipherStream = new MemoryStream();

      var encRes = await protector.EncryptAsync("stream-key", src, cipherStream, aad, chunkSize: 1_024);
      await Assert.That(encRes.IsSuccess).IsTrue();

      var cipherBytes = cipherStream.ToArray();

      await using var decOut = new MemoryStream();
      var decRes = await protector.DecryptAsync(new MemoryStream(cipherBytes), decOut, aad);
      await Assert.That(decRes.IsSuccess).IsTrue();
      await Assert.That(decOut.ToArray().SequenceEqual(original)).IsTrue();

      var wrongAadRes = await protector.DecryptAsync(new MemoryStream(cipherBytes), new MemoryStream(), "wrong-aad"u8.ToArray());
      await Assert.That(wrongAadRes.Failed).IsTrue();
      await Assert.That(wrongAadRes.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var truncated = cipherBytes[..^20];
      var truncRes = await protector.DecryptAsync(new MemoryStream(truncated), new MemoryStream(), aad);
      await Assert.That(truncRes.Failed).IsTrue();
   }

   [Test]
   public async Task EmptyStreamRoundtripsCleanly()
   {
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("empty-stream-key", CipherAlgorithm.ChaCha20Poly1305);

      var protector = new ChunkedStreamProtector(keyRing);
      await using var encrypted = new MemoryStream();
      await using var decrypted = new MemoryStream();

      var enc = await protector.EncryptAsync("empty-stream-key", new MemoryStream([]), encrypted);
      encrypted.Position = 0;
      var dec = await protector.DecryptAsync(encrypted, decrypted);

      await Assert.That(enc.IsSuccess).IsTrue();
      await Assert.That(dec.IsSuccess).IsTrue();
      await Assert.That(decrypted.Length).IsEqualTo(0L);
   }
}
