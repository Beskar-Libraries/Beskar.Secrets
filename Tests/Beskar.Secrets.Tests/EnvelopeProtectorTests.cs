using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;

namespace Beskar.Secrets.Tests;

public sealed class EnvelopeProtectorTests
{
   [Test]
   public async Task EncryptDecryptRewrapAndTamperDetectionWorkAcrossAesAndChaCha()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      using var keyRing = new InMemoryKeyRing(clock);
      keyRing.CreateKey("pii-key", CipherAlgorithm.Aes256Gcm);

      var protector = new EnvelopeProtector(keyRing, clock);
      var aad = "tenant:acme|row:42"u8.ToArray();
      var plaintext = "DE89-3704-0044-0532-0130-00"u8.ToArray();

      var encV1 = protector.EncryptToArray("pii-key", plaintext, aad);
      await Assert.That(encV1.IsSuccess).IsTrue();

      var envelopeV1 = encV1.Success!;
      await Assert.That(protector.NeedsRewrap(envelopeV1)).IsFalse();

      using (var decV1 = protector.DecryptToLease(envelopeV1, aad).Success!)
      {
         await Assert.That(decV1.FixedTimeEquals(plaintext)).IsTrue();
      }

      var wrongAad = protector.DecryptToLease(envelopeV1, "tenant:wrong|row:42"u8);
      await Assert.That(wrongAad.Failed).IsTrue();
      await Assert.That(wrongAad.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var tampered = envelopeV1.ToArray();
      tampered[^1] ^= 0xFF;
      var tamperedDec = protector.DecryptToLease(tampered, aad);
      await Assert.That(tamperedDec.Failed).IsTrue();
      await Assert.That(tamperedDec.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var rotated = keyRing.RotateKey("pii-key", CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(rotated.Success.Version).IsEqualTo(2u);
      await Assert.That(protector.NeedsRewrap(envelopeV1)).IsTrue();

      var rewrapped = protector.RewrapToArray(envelopeV1);
      await Assert.That(rewrapped.IsSuccess).IsTrue();

      var envelopeV2 = rewrapped.Success!;
      await Assert.That(protector.NeedsRewrap(envelopeV2)).IsFalse();

      using (var decV2 = protector.DecryptToLease(envelopeV2, aad).Success!)
      {
         await Assert.That(decV2.FixedTimeEquals(plaintext)).IsTrue();
      }

      var revoked = keyRing.RevokeKey("pii-key", 1);
      await Assert.That(revoked.IsSuccess).IsTrue();

      var decRevoked = protector.DecryptToLease(envelopeV1, aad);
      await Assert.That(decRevoked.Failed).IsTrue();
      await Assert.That(decRevoked.Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
   }

   [Test]
   public async Task SpanEncryptAndDecryptProduceExactPlaintextWithBufferChecks()
   {
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("span-key", CipherAlgorithm.ChaCha20Poly1305);

      var protector = new EnvelopeProtector(keyRing);
      var plaintext = "zero-alloc-span-payload"u8.ToArray();
      var required = EnvelopeProtector.GetEnvelopeLength("span-key", plaintext.Length);

      var tooSmall = new byte[8];
      var smallRes = protector.Encrypt("span-key", plaintext, tooSmall);
      await Assert.That(smallRes.Failed).IsTrue();
      await Assert.That(smallRes.Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);

      var envBuf = new byte[required];
      var enc = protector.Encrypt("span-key", plaintext, envBuf);
      await Assert.That(enc.IsSuccess).IsTrue();
      await Assert.That(enc.Success).IsEqualTo(required);

      var outBuf = new byte[plaintext.Length];
      var dec = protector.Decrypt(envBuf, outBuf);
      await Assert.That(dec.IsSuccess).IsTrue();
      await Assert.That(dec.Success).IsEqualTo(plaintext.Length);
      await Assert.That(outBuf.SequenceEqual(plaintext)).IsTrue();
   }
}
