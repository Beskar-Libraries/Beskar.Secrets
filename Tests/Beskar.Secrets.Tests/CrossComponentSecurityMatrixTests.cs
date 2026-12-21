using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class CrossComponentSecurityMatrixTests
{
   [Test]
   [MatrixDataSource]
   public async Task ScopedVaultKeyRingEnvelopeProtectorEnforcesLeastPrivilegeAcrossRotationsAndAlgorithms(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(1, 32, 256, 2048)] int payloadLength,
      [Matrix(true, false)] bool grantReadPermission,
      [Matrix(true, false)] bool grantWritePermission)
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero));
      using var rootVault = new InMemorySecretVault(clock);
      await rootVault.SetUtf8Async("tenant/enc-key", "seed-material-v1", SecretPutOptions.ForEncryptionKey(timeToLive: TimeSpan.FromHours(1)));

      var perms = SecretPermission.ReadMetadata;

      if (grantReadPermission)
      {
         perms |= SecretPermission.Read;
      }

      if (grantWritePermission)
      {
         perms |= SecretPermission.Write;
      }

      using var scopedVault = rootVault.CreateScoped("app-service", [SecretPolicyRule.Allow("tenant/**", perms)], clock);
      using var scopedRing = scopedVault.AsKeyRing(algorithm, KeyPurpose.EnvelopeEncryption, "domain:v1"u8);
      var protector = new EnvelopeProtector(scopedRing, clock);

      var payload = new byte[payloadLength];
      RandomNumberGenerator.Fill(payload);
      var aad = Encoding.UTF8.GetBytes($"tenant:{algorithm}:{payloadLength}");

      var enc = protector.EncryptToArray("tenant/enc-key", payload, aad);

      if (!grantReadPermission)
      {
         await Assert.That(enc.Failed).IsTrue();
         await Assert.That(enc.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
         return;
      }

      await Assert.That(enc.IsSuccess).IsTrue();
      var envelopeV1 = enc.Success!;

      var rot = scopedRing.RotateKey("tenant/enc-key");

      if (!grantWritePermission)
      {
         await Assert.That(rot.Failed).IsTrue();
         await Assert.That(rot.Error.Code).IsEqualTo(SecretErrorCode.AccessDenied);
         return;
      }

      await Assert.That(rot.IsSuccess).IsTrue();
      await Assert.That(rot.Success.Version).IsEqualTo(2u);
      await Assert.That(protector.NeedsRewrap(envelopeV1)).IsTrue();

      var rewrapped = protector.RewrapToArray(envelopeV1);
      await Assert.That(rewrapped.IsSuccess).IsTrue();

      using var decV1 = protector.DecryptToLease(envelopeV1, aad).Success!;
      using var decV2 = protector.DecryptToLease(rewrapped.Success!, aad).Success!;
      await Assert.That(decV1.FixedTimeEquals(payload)).IsTrue();
      await Assert.That(decV2.FixedTimeEquals(payload)).IsTrue();
   }

   [Test]
   [MatrixDataSource]
   public async Task VaultSecretKeyRingSupportsMacAndChunkedStreamProtectorsAcrossSecretRotations(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(0, 17, 1024, 2500)] int dataLength)
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero));
      using var vault = new InMemorySecretVault(clock);
      await vault.SetUtf8Async("keys/stream", "stream-secret-v1", SecretPutOptions.ForEncryptionKey(TimeSpan.FromMinutes(10)));
      await vault.SetUtf8Async("keys/mac", "mac-secret-v1", SecretPutOptions.ForEncryptionKey(TimeSpan.FromMinutes(10)));

      using var streamRing = vault.AsKeyRing(algorithm, KeyPurpose.EnvelopeEncryption, "stream-domain"u8);
      using var macRing = vault.AsKeyRing(algorithm, KeyPurpose.SymmetricSigning, "mac-domain"u8);

      var streamProtector = new ChunkedStreamProtector(streamRing);
      var macProtector = new MacProtector(macRing);

      var payload = new byte[dataLength];
      RandomNumberGenerator.Fill(payload);

      using var encrypted = new MemoryStream();
      await Assert.That((await streamProtector.EncryptAsync("keys/stream", new MemoryStream(payload), encrypted, chunkSize: 1024)).IsSuccess).IsTrue();

      var macV1 = new byte[MacProtector.TokenLengthBytes];
      await Assert.That(macProtector.Sign("keys/mac", payload, macV1, "ctx"u8).IsSuccess).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(11));

      await vault.SetUtf8Async("keys/stream", "stream-secret-v2", SecretPutOptions.ForEncryptionKey(TimeSpan.FromMinutes(10)));
      await vault.SetUtf8Async("keys/mac", "mac-secret-v2", SecretPutOptions.ForEncryptionKey(TimeSpan.FromMinutes(10)));

      encrypted.Position = 0;
      using var decrypted = new MemoryStream();
      await Assert.That((await streamProtector.DecryptAsync(encrypted, decrypted)).IsSuccess).IsTrue();
      await Assert.That(decrypted.ToArray().SequenceEqual(payload)).IsTrue();

      await Assert.That(macProtector.Verify("keys/mac", payload, macV1, "ctx"u8).Success).IsEqualTo(1u);

      var macV2 = new byte[MacProtector.TokenLengthBytes];
      await Assert.That(macProtector.Sign("keys/mac", payload, macV2, "ctx"u8).IsSuccess).IsTrue();
      await Assert.That(macProtector.Verify("keys/mac", payload, macV2, "ctx"u8).Success).IsEqualTo(2u);
      await Assert.That(macV1.SequenceEqual(macV2)).IsFalse();
   }

   [Test]
   [MatrixDataSource]
   public async Task InMemorySecretVaultHandlesBoundarySecretNamesValuesAndVersionCounts(
      [Matrix("a", "a/b", "a/b/c/d/e", "service.prod-01_key", "unicode/日本語/🔐")] string secretName,
      [Matrix(0, 1, 32, 4096)] int valueLength,
      [Matrix(0, 1, 3)] int maxVersions)
   {
      using var vault = new InMemorySecretVault();
      var versions = new List<byte[]>();

      for (var i = 0; i < 5; i++)
      {
         var val = new byte[valueLength];
         RandomNumberGenerator.Fill(val);
         versions.Add(val);

         var put = await vault.SetAsync(secretName, val, new SecretPutOptions(MaxVersions: maxVersions));
         await Assert.That(put.IsSuccess).IsTrue();
         await Assert.That(put.Success.Version).IsEqualTo((uint)(i + 1));
      }

      var expectedRetained = maxVersions == 0 ? 5 : Math.Min(5, maxVersions);
      var retainedMeta = (await vault.GetVersionsAsync(secretName)).Success!;
      await Assert.That(retainedMeta.Count).IsEqualTo(expectedRetained);

      using var latest = (await vault.GetAsync(secretName)).Success!;
      await Assert.That(latest.Metadata.Version).IsEqualTo(5u);
      await Assert.That(latest.Lease.FixedTimeEquals(versions[^1])).IsTrue();

      if (maxVersions > 0 && maxVersions < 5)
      {
         await Assert.That((await vault.GetAsync(secretName, 1)).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      }
      else
      {
         using var first = (await vault.GetAsync(secretName, 1)).Success!;
         await Assert.That(first.Lease.FixedTimeEquals(versions[0])).IsTrue();
      }
   }
}
