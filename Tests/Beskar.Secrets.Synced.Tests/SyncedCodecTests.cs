using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Tests;

public sealed class SyncedCodecTests
{
   [Test]
   public async Task NotificationCodecRoundtripsAndRejectsMalformedFrames()
   {
      var original = new SecretSyncNotification(42L, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "payments/key", "node-a");
      var wire = SecretSyncNotificationCodec.Encode(in original);
      var decoded = SecretSyncNotificationCodec.Decode(wire);

      await Assert.That(decoded.IsSuccess).IsTrue();
      await Assert.That(decoded.Success).IsEqualTo(original);
      await Assert.That(SecretSyncNotificationCodec.Decode(wire[..5]).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var badVersion = wire.ToArray();
      badVersion[4] = 99;
      await Assert.That(SecretSyncNotificationCodec.Decode(badVersion).Error.Code).IsEqualTo(SecretErrorCode.UnsupportedVersion);
   }

   [Test]
   public async Task PayloadCodecBindsTargetVersionAndEpochIntoRowAad()
   {
      using var key = SecretLease.CreateRandom(32);
      using var ring = new EpochSealingKeyRing(key.AsSpan(), initialEpoch: 1);

      var sealedRow = SecretSyncPayloadCodec.SealPutSecret(
         ring,
         CipherAlgorithm.Aes256Gcm,
         "billing/secret",
         1u,
         "secret-bytes"u8,
         DateTimeOffset.UnixEpoch,
         expiresAt: null,
         maxVersions: 0,
         tags: null).Success;

      var validRecord = new EncryptedBackingRecord(1L, SyncedEntityKind.Secret, "billing/secret", 1u, sealedRow.Epoch, 0L, sealedRow.Ciphertext);
      var swappedName = validRecord with { TargetName = "other/secret" };
      var swappedVersion = validRecord with { Version = 2u };
      var swappedEpoch = validRecord with { Epoch = 2u };

      using (var plain = SecretSyncPayloadCodec.UnsealRow(ring, in validRecord).Success!)
      {
         await Assert.That(plain.Length).IsGreaterThan(0);
      }

      await Assert.That(SecretSyncPayloadCodec.UnsealRow(ring, in swappedName).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(SecretSyncPayloadCodec.UnsealRow(ring, in swappedVersion).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(SecretSyncPayloadCodec.UnsealRow(ring, in swappedEpoch).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
   }
}
