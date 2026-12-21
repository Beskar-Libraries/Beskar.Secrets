using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class AeadCipherAndKeyDerivationTests
{
   [Test]
   [MatrixDataSource]
   public async Task AeadCipherRoundtripsAcrossAlgorithmsLengthsAndAssociatedData(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(0, 1, 15, 16, 17, 64, 1024)] int length,
      [Matrix("", "tenant:42", "associated-data-context-with-metadata")] string aadText)
   {
      var key = new byte[AeadCipher.KeySizeBytes];
      var nonce = new byte[AeadCipher.NonceSizeBytes];
      var plaintext = new byte[length];
      RandomNumberGenerator.Fill(key);
      RandomNumberGenerator.Fill(nonce);
      RandomNumberGenerator.Fill(plaintext);

      var aad = Encoding.UTF8.GetBytes(aadText);
      var ciphertext = new byte[length];
      var tag = new byte[AeadCipher.TagSizeBytes];
      var decrypted = new byte[length];

      var encResult = AeadCipher.Encrypt(algorithm, key, nonce, plaintext, ciphertext, tag, aad);
      await Assert.That(encResult.IsSuccess).IsTrue();

      var decResult = AeadCipher.Decrypt(algorithm, key, nonce, ciphertext, tag, decrypted, aad);
      await Assert.That(decResult.IsSuccess).IsTrue();
      await Assert.That(decrypted.SequenceEqual(plaintext)).IsTrue();
   }

   [Test]
   [MatrixDataSource]
   public async Task AeadCipherFailsClosedAndZeroesOutputOnAnyTamperVector(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix("ciphertext", "tag", "nonce", "key", "aad", "algorithm")] string vector)
   {
      var key = new byte[AeadCipher.KeySizeBytes];
      var nonce = new byte[AeadCipher.NonceSizeBytes];
      var plaintext = Encoding.UTF8.GetBytes("confidential-aead-payload-block-0123456789");
      var aad = Encoding.UTF8.GetBytes("aad-context-v1");
      RandomNumberGenerator.Fill(key);
      RandomNumberGenerator.Fill(nonce);

      var ciphertext = new byte[plaintext.Length];
      var tag = new byte[AeadCipher.TagSizeBytes];
      await Assert.That(AeadCipher.Encrypt(algorithm, key, nonce, plaintext, ciphertext, tag, aad).IsSuccess).IsTrue();

      var decryptAlgorithm = algorithm;

      switch (vector)
      {
         case "ciphertext":
            ciphertext[ciphertext.Length / 2] ^= 0x01;
            break;
         case "tag":
            tag[tag.Length - 1] ^= 0x80;
            break;
         case "nonce":
            nonce[0] ^= 0x04;
            break;
         case "key":
            key[31] ^= 0x02;
            break;
         case "aad":
            aad[0] ^= 0x01;
            break;
         case "algorithm":
            decryptAlgorithm = algorithm == CipherAlgorithm.Aes256Gcm
               ? CipherAlgorithm.ChaCha20Poly1305
               : CipherAlgorithm.Aes256Gcm;
            break;
      }

      var output = new byte[plaintext.Length];
      Array.Fill(output, (byte)0xCC);

      var decResult = AeadCipher.Decrypt(decryptAlgorithm, key, nonce, ciphertext, tag, output, aad);
      await Assert.That(decResult.Failed).IsTrue();
      await Assert.That(decResult.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      for (var i = 0; i < output.Length; i++)
      {
         await Assert.That(output[i]).IsEqualTo((byte)0);
      }
   }

   [Test]
   [Arguments(0)]
   [Arguments(16)]
   [Arguments(24)]
   [Arguments(31)]
   [Arguments(33)]
   [Arguments(64)]
   public async Task AeadCipherRejectsInvalidKeyLengths(int keyLength)
   {
      var key = new byte[keyLength];
      var nonce = new byte[AeadCipher.NonceSizeBytes];
      var tag = new byte[AeadCipher.TagSizeBytes];
      var buf = new byte[16];

      var enc = AeadCipher.Encrypt(CipherAlgorithm.Aes256Gcm, key, nonce, buf, buf, tag);
      var dec = AeadCipher.Decrypt(CipherAlgorithm.Aes256Gcm, key, nonce, buf, tag, buf);

      await Assert.That(enc.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(dec.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
   }

   [Test]
   public async Task AeadCipherRejectsInvalidNonceTagBufferAndAlgorithmArguments()
   {
      var key = new byte[AeadCipher.KeySizeBytes];
      var nonce = new byte[AeadCipher.NonceSizeBytes];
      var tag = new byte[AeadCipher.TagSizeBytes];
      var data = new byte[16];
      var small = new byte[8];

      await Assert.That(AeadCipher.Encrypt(CipherAlgorithm.Aes256Gcm, key, new byte[8], data, data, tag).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(AeadCipher.Decrypt(CipherAlgorithm.Aes256Gcm, key, new byte[8], data, tag, data).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(AeadCipher.Encrypt(CipherAlgorithm.Aes256Gcm, key, nonce, data, data, new byte[12]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(AeadCipher.Decrypt(CipherAlgorithm.Aes256Gcm, key, nonce, data, new byte[12], data).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(AeadCipher.Encrypt(CipherAlgorithm.Aes256Gcm, key, nonce, data, small, tag).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);
      await Assert.That(AeadCipher.Decrypt(CipherAlgorithm.Aes256Gcm, key, nonce, data, tag, small).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);
      await Assert.That(AeadCipher.Encrypt((CipherAlgorithm)99, key, nonce, data, data, tag).Error.Code).IsEqualTo(SecretErrorCode.UnsupportedAlgorithm);
      await Assert.That(AeadCipher.Decrypt((CipherAlgorithm)99, key, nonce, data, tag, data).Error.Code).IsEqualTo(SecretErrorCode.UnsupportedAlgorithm);
   }

   [Test]
   [Arguments(16)]
   [Arguments(24)]
   [Arguments(32)]
   [Arguments(48)]
   [Arguments(64)]
   public async Task DeriveSubkeyIsDeterministicAndDomainSeparatedAcrossLengths(int outputLength)
   {
      var master = new byte[32];
      var salt1 = new byte[16];
      var salt2 = new byte[16];
      RandomNumberGenerator.Fill(master);
      RandomNumberGenerator.Fill(salt1);
      RandomNumberGenerator.Fill(salt2);

      var outA = new byte[outputLength];
      var outB = new byte[outputLength];
      var outDiffInfo = new byte[outputLength];
      var outDiffSalt = new byte[outputLength];

      KeyDerivation.DeriveSubkey(master, salt1, "domain:a"u8, outA);
      KeyDerivation.DeriveSubkey(master, salt1, "domain:a"u8, outB);
      KeyDerivation.DeriveSubkey(master, salt1, "domain:b"u8, outDiffInfo);
      KeyDerivation.DeriveSubkey(master, salt2, "domain:a"u8, outDiffSalt);

      await Assert.That(outA.SequenceEqual(outB)).IsTrue();
      await Assert.That(outA.SequenceEqual(outDiffInfo)).IsFalse();
      await Assert.That(outA.SequenceEqual(outDiffSalt)).IsFalse();
   }

   [Test]
   public async Task DeriveSubkeyAndPassphraseKdfValidateArgumentsAndSupportLongPassphrases()
   {
      var salt = new byte[32];
      RandomNumberGenerator.Fill(salt);
      var keyShort1 = new byte[32];
      var keyShort2 = new byte[32];
      var keyLong1 = new byte[32];
      var keyLong2 = new byte[32];
      var longPass = new string('K', 320);

      KeyDerivation.DeriveKeyFromPassphrase("short-pass", salt, 1_000, keyShort1);
      KeyDerivation.DeriveKeyFromPassphrase("short-pass", salt, 1_000, keyShort2);
      KeyDerivation.DeriveKeyFromPassphrase(longPass, salt, 1_000, keyLong1);
      KeyDerivation.DeriveKeyFromPassphrase(longPass, salt, 1_000, keyLong2);

      await Assert.That(keyShort1.SequenceEqual(keyShort2)).IsTrue();
      await Assert.That(keyLong1.SequenceEqual(keyLong2)).IsTrue();
      await Assert.That(keyShort1.SequenceEqual(keyLong1)).IsFalse();

      await Assert.That(() => KeyDerivation.DeriveSubkey([], salt, "i"u8, new byte[32])).Throws<ArgumentException>();
      await Assert.That(() => KeyDerivation.DeriveSubkey(new byte[32], salt, "i"u8, [])).Throws<ArgumentException>();
      await Assert.That(() => KeyDerivation.DeriveKeyFromPassphrase("pw", salt, 999, new byte[32])).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => KeyDerivation.DeriveKeyFromPassphrase("pw", [], 1_000, new byte[32])).Throws<ArgumentException>();
      await Assert.That(() => KeyDerivation.DeriveKeyFromPassphrase("pw", salt, 1_000, [])).Throws<ArgumentException>();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(64)]
   [Arguments(1024)]
   public async Task ComputeAndVerifyHmacSha256RejectTamperingAcrossPayloadSizes(int payloadLength)
   {
      var key = new byte[32];
      var payload = new byte[payloadLength];
      RandomNumberGenerator.Fill(key);
      RandomNumberGenerator.Fill(payload);

      var tag = new byte[32];
      var written = KeyDerivation.ComputeHmacSha256(key, payload, tag);

      await Assert.That(written).IsEqualTo(32);
      await Assert.That(KeyDerivation.VerifyHmacSha256(key, payload, tag)).IsTrue();
      await Assert.That(KeyDerivation.VerifyHmacSha256(key, payload, tag.AsSpan(0, 31))).IsFalse();

      var tamperedTag = tag.ToArray();
      tamperedTag[0] ^= 0x01;
      await Assert.That(KeyDerivation.VerifyHmacSha256(key, payload, tamperedTag)).IsFalse();

      var wrongKey = key.ToArray();
      wrongKey[15] ^= 0x80;
      await Assert.That(KeyDerivation.VerifyHmacSha256(wrongKey, payload, tag)).IsFalse();
   }

   [Test]
   [Arguments("bsk_live_", 16)]
   [Arguments("bsk_test_", 32)]
   [Arguments("tok_", 64)]
   [Arguments("long_prefix_token_", 96)]
   public async Task GeneratePrefixedApiKeyProducesUniqueUrlSafeTokensAndValidatesInputs(string prefix, int randomBytes)
   {
      using var key1 = KeyDerivation.GeneratePrefixedApiKey(prefix, randomBytes);
      using var key2 = KeyDerivation.GeneratePrefixedApiKey(prefix, randomBytes);

      var str1 = key1.ExposeUtf8String();
      var str2 = key2.ExposeUtf8String();

      await Assert.That(str1.StartsWith(prefix, StringComparison.Ordinal)).IsTrue();
      await Assert.That(str2.StartsWith(prefix, StringComparison.Ordinal)).IsTrue();
      await Assert.That(str1).IsNotEqualTo(str2);
      await Assert.That(str1.Contains('+', StringComparison.Ordinal)).IsFalse();
      await Assert.That(str1.Contains('/', StringComparison.Ordinal)).IsFalse();
      await Assert.That(str1.Contains('=', StringComparison.Ordinal)).IsFalse();
      await Assert.That(() => KeyDerivation.GeneratePrefixedApiKey("", 32)).Throws<ArgumentException>();
      await Assert.That(() => KeyDerivation.GeneratePrefixedApiKey("bsk_", 15)).Throws<ArgumentOutOfRangeException>();
   }
}
