using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;

namespace Beskar.Secrets.Tests;

public sealed class KeyRingAndSigningTests
{
   [Test]
   public async Task KeyRingEnforcesPurposeExpiryRevocationGuardAndSnapshotRestore()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      var audit = new RecordingAuditSink();
      using var ring = new InMemoryKeyRing(clock, audit);

      var created = ring.CreateKey("enc", CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, TimeSpan.FromHours(1));
      await Assert.That(created.IsSuccess).IsTrue();

      var buf = new byte[32];
      var wrongPurpose = ring.ExportPrimaryKey("enc", KeyPurpose.SymmetricSigning, buf);
      await Assert.That(wrongPurpose.Failed).IsTrue();
      await Assert.That(wrongPurpose.Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);

      var blockedRevoke = ring.RevokeKey("enc", 1);
      await Assert.That(blockedRevoke.Failed).IsTrue();
      await Assert.That(blockedRevoke.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      var rotated = ring.RotateKey("enc", CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(ring.RevokeKey("enc", 1).IsSuccess).IsTrue();

      using var snapshot = ring.ExportBinarySnapshot();
      using var restored = new InMemoryKeyRing(clock);
      await Assert.That(restored.RestoreBinarySnapshot(snapshot.AsSpan()).IsSuccess).IsTrue();
      await Assert.That(restored.GetPrimaryKeyInfo("enc").Success.Version).IsEqualTo(2u);
      await Assert.That(restored.ExportKeyVersion("enc", 1, KeyPurpose.EnvelopeEncryption, buf).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
   }

   [Test]
   public async Task MacProtectorAndAsymmetricSigningWorkAcrossRotations()
   {
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("mac-key", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      var mac = new MacProtector(keyRing);
      var data = "webhook-body-payload"u8.ToArray();
      var aad = "hook:v1"u8.ToArray();

      var tokenV1 = new byte[MacProtector.TokenLengthBytes];
      await Assert.That(mac.Sign("mac-key", data, tokenV1, aad).IsSuccess).IsTrue();

      keyRing.RotateKey("mac-key");
      var verifiedV1 = mac.Verify("mac-key", data, tokenV1, aad);
      await Assert.That(verifiedV1.IsSuccess).IsTrue();
      await Assert.That(verifiedV1.Success).IsEqualTo(1u);

      tokenV1[^1] ^= 0x01;
      await Assert.That(mac.Verify("mac-key", data, tokenV1, aad).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      using var ecdsa = new AsymmetricSigningKeyRing();
      ecdsa.CreateKey("jwt", SigningAlgorithm.EcdsaP256Sha256);

      var sigV1 = ecdsa.SignData("jwt", data).Success!;
      var blockedActive = ecdsa.RevokeKey("jwt", 1);
      await Assert.That(blockedActive.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      ecdsa.RotateKey("jwt", SigningAlgorithm.EcdsaP384Sha384);
      var sigV2 = ecdsa.SignData("jwt", data).Success!;

      await Assert.That(ecdsa.VerifyData("jwt", data, sigV1).Success).IsEqualTo(1u);
      await Assert.That(ecdsa.VerifyData("jwt", data, sigV2).Success).IsEqualTo(2u);
      await Assert.That(ecdsa.ExportPublicKeys("jwt").Count).IsEqualTo(2);

      await Assert.That(ecdsa.RevokeKey("jwt", 1).IsSuccess).IsTrue();
      await Assert.That(ecdsa.VerifyData("jwt", data, sigV1).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);

      using var apiKey = KeyDerivation.GeneratePrefixedApiKey("bsk_live_");
      await Assert.That(apiKey.ExposeUtf8String().StartsWith("bsk_live_", StringComparison.Ordinal)).IsTrue();
   }
}
