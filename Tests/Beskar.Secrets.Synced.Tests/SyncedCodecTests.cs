using System.Security.Cryptography;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Synced.Tests;

public sealed class SyncedCodecTests
{
   [Test]
   [MatrixDataSource]
   public async Task NotificationCodecRoundtripsAllEntityMutationAndRevisionCombinations(
      [Matrix(SyncedEntityKind.Secret, SyncedEntityKind.Key)] SyncedEntityKind entityKind,
      [Matrix(
         SyncedMutationKind.PutSecret,
         SyncedMutationKind.DeleteSecret,
         SyncedMutationKind.UndeleteSecret,
         SyncedMutationKind.DestroySecret,
         SyncedMutationKind.CreateKey,
         SyncedMutationKind.RotateKey,
         SyncedMutationKind.RevokeKey)] SyncedMutationKind mutationKind,
      [Matrix(0L, 1L, 987654321L, long.MaxValue)] long revision)
   {
      var original = new SecretSyncNotification(revision, entityKind, mutationKind, "payments/stripe/日本語", "node-eu-west-1");
      var encoded = SecretSyncNotificationCodec.Encode(in original);
      var decoded = SecretSyncNotificationCodec.Decode(encoded);

      await Assert.That(decoded.IsSuccess).IsTrue();
      await Assert.That(decoded.Success).IsEqualTo(original);
   }

   [Test]
   [Arguments(0, SecretErrorCode.CorruptedData)]
   [Arguments(4, SecretErrorCode.CorruptedData)]
   [Arguments(18, SecretErrorCode.CorruptedData)]
   public async Task NotificationCodecRejectsTruncatedFrames(int truncatedLen, SecretErrorCode expectedError)
   {
      var frame = SecretSyncNotificationCodec.Encode(new SecretSyncNotification(5, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "a/b", "n1"));
      var result = SecretSyncNotificationCodec.Decode(frame[..truncatedLen]);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   [Arguments(0, SecretErrorCode.CorruptedData)]
   [Arguments(4, SecretErrorCode.UnsupportedVersion)]
   [Arguments(13, SecretErrorCode.CorruptedData)]
   [Arguments(14, SecretErrorCode.CorruptedData)]
   [Arguments(15, SecretErrorCode.CorruptedData)]
   [Arguments(16, SecretErrorCode.CorruptedData)]
   public async Task NotificationCodecRejectsCorruptedHeaderFields(int offset, SecretErrorCode expectedError)
   {
      var frame = SecretSyncNotificationCodec.Encode(new SecretSyncNotification(5, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "secret", "node-1"));
      var mutated = frame.ToArray();
      mutated[offset] = 0x7F;

      var result = SecretSyncNotificationCodec.Decode(mutated);
      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   public async Task NotificationCodecRejectsTrailingBytesEmptyStringsAndUndefinedEnums()
   {
      var emptyStrings = new SecretSyncNotification(1, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "", "");
      var encodedEmpty = SecretSyncNotificationCodec.Encode(in emptyStrings);
      var decodedEmpty = SecretSyncNotificationCodec.Decode(encodedEmpty);
      await Assert.That(decodedEmpty.IsSuccess).IsTrue();
      await Assert.That(decodedEmpty.Success.TargetName).IsEqualTo(string.Empty);
      await Assert.That(decodedEmpty.Success.OriginNodeId).IsEqualTo(string.Empty);

      byte[] trailing = [.. encodedEmpty, 0x00];
      await Assert.That(SecretSyncNotificationCodec.Decode(trailing).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      await Assert.That(() => SecretSyncNotificationCodec.Encode(new SecretSyncNotification(1, (SyncedEntityKind)99, SyncedMutationKind.PutSecret, "a", "n"))).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => SecretSyncNotificationCodec.Encode(new SecretSyncNotification(1, SyncedEntityKind.Secret, (SyncedMutationKind)99, "a", "n"))).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   [MatrixDataSource]
   public async Task PayloadCodecRoundtripsEveryMutationKindAcrossAlgorithms(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix("put", "putEmpty", "delete", "undelete", "destroyOne", "destroyAll", "createKey", "rotateKey", "revokeKey")] string operation)
   {
      var key = new byte[32];
      var keyMat = new byte[32];
      RandomNumberGenerator.Fill(key);
      RandomNumberGenerator.Fill(keyMat);
      using var epochs = new EpochSealingKeyRing(key, 1);

      var now = new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero);
      var entityKind = SyncedEntityKind.Secret;
      uint version = 1;

      var sealedRes = operation switch
      {
         "put" => SecretSyncPayloadCodec.SealPutSecret(epochs, algorithm, "sec/a", 1, "payload-data"u8, now, now.AddHours(1), 5, new Dictionary<string, string> { ["k"] = "v" }),
         "putEmpty" => SecretSyncPayloadCodec.SealPutSecret(epochs, algorithm, "sec/a", 1, [], now, null, 0, null),
         "delete" => SecretSyncPayloadCodec.SealSecretLifecycleMutation(epochs, algorithm, SyncedMutationKind.DeleteSecret, "sec/a", 1, now),
         "undelete" => SecretSyncPayloadCodec.SealSecretLifecycleMutation(epochs, algorithm, SyncedMutationKind.UndeleteSecret, "sec/a", 1, now),
         "destroyOne" => SecretSyncPayloadCodec.SealDestroySecret(epochs, algorithm, "sec/a", 1, now),
         "destroyAll" => SealDestroyAll(epochs, algorithm, now, out version),
         "createKey" => SealCreateKeyHelper(epochs, algorithm, keyMat, now, out entityKind),
         "rotateKey" => SealRotateKeyHelper(epochs, algorithm, keyMat, now, out entityKind, out version),
         "revokeKey" => SealRevokeKeyHelper(epochs, algorithm, out entityKind, out version),
         _ => throw new InvalidOperationException()
      };

      await Assert.That(sealedRes.IsSuccess).IsTrue();
      await Assert.That(sealedRes.Success.Epoch).IsEqualTo(1u);

      var record = new EncryptedBackingRecord(10, entityKind, "sec/a", version, 1, now.UtcTicks, sealedRes.Success.Ciphertext);
      var unsealed = SecretSyncPayloadCodec.UnsealRow(epochs, in record);
      await Assert.That(unsealed.IsSuccess).IsTrue();

      using var lease = unsealed.Success!;
      await Assert.That(lease.Length).IsGreaterThan(0);
   }

   [Test]
   [Arguments("swapTarget", SecretErrorCode.AuthenticationFailed)]
   [Arguments("swapVersion", SecretErrorCode.AuthenticationFailed)]
   [Arguments("swapEntityKind", SecretErrorCode.AuthenticationFailed)]
   [Arguments("swapEpochMeta", SecretErrorCode.AuthenticationFailed)]
   [Arguments("corruptMagic", SecretErrorCode.CorruptedData)]
   [Arguments("corruptWireVersion", SecretErrorCode.UnsupportedVersion)]
   [Arguments("corruptAlgorithm", SecretErrorCode.UnsupportedAlgorithm)]
   [Arguments("flipNonce", SecretErrorCode.AuthenticationFailed)]
   [Arguments("flipTag", SecretErrorCode.AuthenticationFailed)]
   [Arguments("flipCiphertext", SecretErrorCode.AuthenticationFailed)]
   [Arguments("truncateFrame", SecretErrorCode.CorruptedData)]
   [Arguments("appendTrailing", SecretErrorCode.CorruptedData)]
   [Arguments("unknownEpoch", SecretErrorCode.InvalidEpoch)]
   public async Task PayloadCodecRowUnsealFailsClosedUnderEveryTamperAndSwapAttack(string attack, SecretErrorCode expectedError)
   {
      var key1 = new byte[32];
      var key2 = new byte[32];
      RandomNumberGenerator.Fill(key1);
      RandomNumberGenerator.Fill(key2);

      using var epochs = new EpochSealingKeyRing(key1, 1);
      using var otherEpochs = new EpochSealingKeyRing(key2, 2);

      var now = new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero);
      var sealedRow = SecretSyncPayloadCodec.SealPutSecret(epochs, CipherAlgorithm.Aes256Gcm, "payments/key", 3, "secret-bytes"u8, now, null, 0, null).Success;

      var target = "payments/key";
      uint version = 3;
      var entityKind = SyncedEntityKind.Secret;
      uint epoch = sealedRow.Epoch;
      var payload = sealedRow.Ciphertext.ToArray();
      var ringToUse = epochs;

      switch (attack)
      {
         case "swapTarget":
            target = "payments/other";
            break;
         case "swapVersion":
            version = 4;
            break;
         case "swapEntityKind":
            entityKind = SyncedEntityKind.Key;
            break;
         case "swapEpochMeta":
            epoch = 2;
            break;
         case "corruptMagic":
            payload[0] ^= 0xFF;
            break;
         case "corruptWireVersion":
            payload[4] = 99;
            break;
         case "corruptAlgorithm":
            payload[5] = 99;
            break;
         case "flipNonce":
            payload[12] ^= 0x01;
            break;
         case "flipTag":
            payload[28] ^= 0x80;
            break;
         case "flipCiphertext":
            payload[^1] ^= 0x01;
            break;
         case "truncateFrame":
            payload = payload[..20];
            break;
         case "appendTrailing":
            payload = [.. payload, 0x01];
            break;
         case "unknownEpoch":
            ringToUse = otherEpochs;
            break;
      }

      var record = new EncryptedBackingRecord(1, entityKind, target, version, epoch, now.UtcTicks, payload);
      var result = SecretSyncPayloadCodec.UnsealRow(ringToUse, in record);

      await Assert.That(result.Failed).IsTrue();
      await Assert.That(result.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   [MatrixDataSource]
   public async Task PayloadCodecSnapshotSealAndUnsealEnforcesRevisionAndEpochBinding(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix("valid", "swapRevision", "swapEpoch", "flipCiphertext", "corruptMagic", "truncate")] string scenario)
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);

      var plaintext = new byte[256];
      RandomNumberGenerator.Fill(plaintext);
      var now = new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero);

      var sealedSnap = SecretSyncPayloadCodec.SealSnapshot(epochs, algorithm, 42, plaintext).Success;
      long snapRev = 42;
      uint epoch = sealedSnap.Epoch;
      var payload = sealedSnap.Ciphertext.ToArray();

      switch (scenario)
      {
         case "swapRevision":
            snapRev = 43;
            break;
         case "swapEpoch":
            epoch = 2;
            break;
         case "flipCiphertext":
            payload[^1] ^= 0x01;
            break;
         case "corruptMagic":
            payload[0] ^= 0xFF;
            break;
         case "truncate":
            payload = payload[..12];
            break;
      }

      var snap = new EncryptedBackingSnapshot(snapRev, epoch, now.UtcTicks, payload);
      var unsealed = SecretSyncPayloadCodec.UnsealSnapshot(epochs, in snap);

      if (scenario == "valid")
      {
         await Assert.That(unsealed.IsSuccess).IsTrue();
         using var lease = unsealed.Success!;
         await Assert.That(lease.AsSpan().SequenceEqual(plaintext)).IsTrue();
      }
      else
      {
         await Assert.That(unsealed.Failed).IsTrue();
      }
   }

   [Test]
   public async Task PayloadCodecRejectsInvalidKeyMaterialLengths()
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);
      var now = new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero);

      await Assert.That(SecretSyncPayloadCodec.SealCreateKey(epochs, CipherAlgorithm.Aes256Gcm, "k", new byte[16], CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, now, null).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(SecretSyncPayloadCodec.SealRotateKey(epochs, CipherAlgorithm.Aes256Gcm, "k", 2, new byte[16], null, now, null).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
   }

   [Test]
   public async Task PayloadCodecRejectsNullTargetNameNullTagValuesAndAuthenticatesPerRowSalt()
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);
      var now = new DateTimeOffset(2026, 6, 15, 0, 0, 0, TimeSpan.Zero);

      var badTagResult = SecretSyncPayloadCodec.SealPutSecret(
         epochs,
         CipherAlgorithm.Aes256Gcm,
         "sec/tags",
         1,
         "val"u8,
         now,
         null,
         0,
         new Dictionary<string, string> { ["owner"] = null! });

      await Assert.That(badTagResult.Failed).IsTrue();
      await Assert.That(badTagResult.Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      var sealedRow = SecretSyncPayloadCodec.SealPutSecret(
         epochs,
         CipherAlgorithm.Aes256Gcm,
         "sec/salted",
         1,
         "payload-bytes"u8,
         now,
         null,
         0,
         null).Success;

      var nullTargetRecord = new EncryptedBackingRecord(1, SyncedEntityKind.Secret, null!, 1, sealedRow.Epoch, now.UtcTicks, sealedRow.Ciphertext);
      var nullTargetResult = SecretSyncPayloadCodec.UnsealRow(epochs, in nullTargetRecord);
      await Assert.That(nullTargetResult.Failed).IsTrue();
      await Assert.That(nullTargetResult.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var saltedFrameOverhead = sealedRow.Ciphertext.Length - (1 + 8 + 1 + 4 + 4 + 4 + "payload-bytes"u8.Length);
      await Assert.That(saltedFrameOverhead).IsGreaterThanOrEqualTo(58);

      var saltTampered = sealedRow.Ciphertext.ToArray();
      saltTampered[40] ^= 0x01;
      var saltTamperedRecord = new EncryptedBackingRecord(1, SyncedEntityKind.Secret, "sec/salted", 1, sealedRow.Epoch, now.UtcTicks, saltTampered);
      var saltTamperedResult = SecretSyncPayloadCodec.UnsealRow(epochs, in saltTamperedRecord);
      await Assert.That(saltTamperedResult.Failed).IsTrue();
      await Assert.That(saltTamperedResult.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
   }

   private static Beskar.Memory.Results.Result<(uint Epoch, byte[] Ciphertext), Beskar.Secrets.Contracts.Primitives.SecretError> SealDestroyAll(
      EpochSealingKeyRing epochs,
      CipherAlgorithm alg,
      DateTimeOffset now,
      out uint version)
   {
      version = 0;
      return SecretSyncPayloadCodec.SealDestroySecret(epochs, alg, "sec/a", null, now);
   }

   private static Beskar.Memory.Results.Result<(uint Epoch, byte[] Ciphertext), Beskar.Secrets.Contracts.Primitives.SecretError> SealCreateKeyHelper(
      EpochSealingKeyRing epochs,
      CipherAlgorithm alg,
      byte[] keyMat,
      DateTimeOffset now,
      out SyncedEntityKind kind)
   {
      kind = SyncedEntityKind.Key;
      return SecretSyncPayloadCodec.SealCreateKey(epochs, alg, "sec/a", keyMat, alg, KeyPurpose.EnvelopeEncryption, now, now.AddDays(30));
   }

   private static Beskar.Memory.Results.Result<(uint Epoch, byte[] Ciphertext), Beskar.Secrets.Contracts.Primitives.SecretError> SealRotateKeyHelper(
      EpochSealingKeyRing epochs,
      CipherAlgorithm alg,
      byte[] keyMat,
      DateTimeOffset now,
      out SyncedEntityKind kind,
      out uint version)
   {
      kind = SyncedEntityKind.Key;
      version = 2;
      return SecretSyncPayloadCodec.SealRotateKey(epochs, alg, "sec/a", 2, keyMat, CipherAlgorithm.ChaCha20Poly1305, now, TimeSpan.FromDays(30));
   }

   private static Beskar.Memory.Results.Result<(uint Epoch, byte[] Ciphertext), Beskar.Secrets.Contracts.Primitives.SecretError> SealRevokeKeyHelper(
      EpochSealingKeyRing epochs,
      CipherAlgorithm alg,
      out SyncedEntityKind kind,
      out uint version)
   {
      kind = SyncedEntityKind.Key;
      version = 1;
      return SecretSyncPayloadCodec.SealRevokeKey(epochs, alg, "sec/a", 1);
   }
}
