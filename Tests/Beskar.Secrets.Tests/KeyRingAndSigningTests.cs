using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class KeyRingAndSigningTests
{
   [Test]
   [MatrixDataSource]
   public async Task InMemoryKeyRingCreatesExportsAndRotatesEveryAlgorithmAndPurposeCombination(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(KeyPurpose.EnvelopeEncryption, KeyPurpose.SymmetricSigning, KeyPurpose.KeyDerivation, KeyPurpose.VaultSealing)] KeyPurpose purpose)
   {
      using var ring = new InMemoryKeyRing();
      var created = ring.CreateKey("k", algorithm, purpose);
      await Assert.That(created.IsSuccess).IsTrue();
      await Assert.That(created.Success.Version).IsEqualTo(1u);
      await Assert.That(created.Success.Algorithm).IsEqualTo(algorithm);
      await Assert.That(created.Success.Purpose).IsEqualTo(purpose);
      await Assert.That(created.Success.State).IsEqualTo(KeyVersionState.Active);

      await Assert.That(ring.CreateKey("k", algorithm, purpose).Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

      var primaryBuf = new byte[32];
      var exported = ring.ExportPrimaryKey("k", purpose, primaryBuf);
      await Assert.That(exported.IsSuccess).IsTrue();

      var wrongPurpose = purpose == KeyPurpose.EnvelopeEncryption ? KeyPurpose.SymmetricSigning : KeyPurpose.EnvelopeEncryption;
      await Assert.That(ring.ExportPrimaryKey("k", wrongPurpose, primaryBuf).Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);
      await Assert.That(ring.ExportPrimaryKey("k", purpose, new byte[16]).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);

      var rotated = ring.RotateKey("k");
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(rotated.Success.Version).IsEqualTo(2u);
      await Assert.That(ring.NeedsRewrap("k", 1)).IsTrue();
      await Assert.That(ring.NeedsRewrap("k", 2)).IsFalse();
      await Assert.That(ring.ListKeys().Count).IsEqualTo(2);

      var v1Buf = new byte[32];
      var v1Export = ring.ExportKeyVersion("k".AsSpan(), 1, purpose, v1Buf);
      await Assert.That(v1Export.IsSuccess).IsTrue();
      await Assert.That(v1Export.Success.State).IsEqualTo(KeyVersionState.DecryptOnly);
      await Assert.That(v1Buf.SequenceEqual(primaryBuf)).IsTrue();
   }

   [Test]
   public async Task InMemoryKeyRingEnforcesExpiryActiveRevocationGuardSnapshotRoundtripAndConcurrency()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      var audit = new RecordingAuditSink();
      using var ring = new InMemoryKeyRing(clock, audit);

      ring.CreateKey("ephemeral", CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, TimeSpan.FromMinutes(15));
      await Assert.That(ring.RevokeKey("ephemeral", 1).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      clock.Advance(TimeSpan.FromMinutes(16));
      var buf = new byte[32];
      await Assert.That(ring.ExportPrimaryKey("ephemeral", KeyPurpose.EnvelopeEncryption, buf).Error.Code).IsEqualTo(SecretErrorCode.KeyExpired);
      await Assert.That(ring.ExportKeyVersion("ephemeral", 1, KeyPurpose.EnvelopeEncryption, buf).IsSuccess).IsTrue();

      ring.RotateKey("ephemeral", CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(ring.RevokeKey("ephemeral", 1).IsSuccess).IsTrue();
      await Assert.That(ring.ExportKeyVersion("ephemeral", 1, KeyPurpose.EnvelopeEncryption, buf).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);

      using var snapshot = ring.ExportBinarySnapshot();
      using var restored = new InMemoryKeyRing(clock);
      await Assert.That(restored.RestoreBinarySnapshot(snapshot.AsSpan()).IsSuccess).IsTrue();
      await Assert.That(restored.ListKeys().Count).IsEqualTo(2);
      await Assert.That(restored.ExportKeyVersion("ephemeral", 1, KeyPurpose.EnvelopeEncryption, buf).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
      await Assert.That(restored.ExportPrimaryKey("ephemeral", KeyPurpose.EnvelopeEncryption, buf).IsSuccess).IsTrue();

      await Assert.That(restored.RestoreBinarySnapshot([1, 2, 3]).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      var badMagic = snapshot.AsSpan().ToArray();
      badMagic[0] ^= 0xFF;
      await Assert.That(restored.RestoreBinarySnapshot(badMagic).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
      var badVersion = snapshot.AsSpan().ToArray();
      badVersion[4] = 99;
      await Assert.That(restored.RestoreBinarySnapshot(badVersion).Error.Code).IsEqualTo(SecretErrorCode.UnsupportedVersion);

      await Assert.That(restored.ExportPrimaryKey("ephemeral", KeyPurpose.EnvelopeEncryption, buf).IsSuccess).IsTrue();

      var tasks = Enumerable.Range(0, 8).Select(workerIndex => Task.Run(() =>
      {
         var local = new byte[32];

         for (var i = 0; i < 20; i++)
         {
            var r1 = restored.RotateKey("ephemeral");
            var r2 = restored.ExportPrimaryKey("ephemeral", KeyPurpose.EnvelopeEncryption, local);
            if (r1.Failed || r2.Failed || workerIndex < 0)
            {
               throw new InvalidOperationException("Unexpected failure under concurrent key rotation.");
            }
         }
      })).ToArray();

      await Task.WhenAll(tasks);
      await Assert.That(restored.GetPrimaryKeyInfo("ephemeral").Success.Version).IsEqualTo(162u);

      restored.ClearAndZero();
      await Assert.That(restored.ListKeys().Count).IsEqualTo(0);

      restored.Dispose();
      await Assert.That(() => restored.ListKeys()).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task EpochSealingKeyRingSupportsTwoPhaseRotationGuardsCloneAndDisposal()
   {
      var k1 = new byte[32];
      var k2 = new byte[32];
      var k3 = new byte[32];
      RandomNumberGenerator.Fill(k1);
      RandomNumberGenerator.Fill(k2);
      RandomNumberGenerator.Fill(k3);

      await Assert.That(() => new EpochSealingKeyRing(new byte[16], 1)).Throws<ArgumentException>();
      await Assert.That(() => new EpochSealingKeyRing(k1, 0)).Throws<ArgumentOutOfRangeException>();

      using var ring = new EpochSealingKeyRing(k1, 1);
      await Assert.That(ring.CurrentEpoch).IsEqualTo(1u);
      await Assert.That(ring.RegisterEpoch(0, k2).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.RegisterEpoch(2, new byte[16]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.RegisterEpoch(1, k2).Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

      await Assert.That(ring.RegisterEpoch(2, k2, promoteToCurrent: false).IsSuccess).IsTrue();
      await Assert.That(ring.CurrentEpoch).IsEqualTo(1u);

      var exported = new byte[32];
      await Assert.That(ring.ExportEpochKey(2, exported).IsSuccess).IsTrue();
      await Assert.That(exported.SequenceEqual(k2)).IsTrue();
      await Assert.That(ring.ExportEpochKey(99, exported).Error.Code).IsEqualTo(SecretErrorCode.InvalidEpoch);
      await Assert.That(ring.ExportCurrentKey(new byte[16]).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);

      await Assert.That(ring.RetireEpoch(1).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
      await Assert.That(ring.PromoteEpoch(99).Error.Code).IsEqualTo(SecretErrorCode.InvalidEpoch);
      await Assert.That(ring.PromoteEpoch(2).IsSuccess).IsTrue();
      await Assert.That(ring.CurrentEpoch).IsEqualTo(2u);
      await Assert.That(ring.RetireEpoch(1).IsSuccess).IsTrue();
      await Assert.That(ring.ExportEpochKey(1, exported).Error.Code).IsEqualTo(SecretErrorCode.InvalidEpoch);
      await Assert.That(ring.RetireEpoch(1).Error.Code).IsEqualTo(SecretErrorCode.InvalidEpoch);

      await Assert.That(ring.RegisterEpoch(3, k3, promoteToCurrent: true).IsSuccess).IsTrue();
      await Assert.That(ring.CurrentEpoch).IsEqualTo(3u);

      using var clone = ring.Clone();
      await Assert.That(clone.CurrentEpoch).IsEqualTo(3u);
      await Assert.That(clone.ExportEpochKey(2, exported).IsSuccess).IsTrue();
      await Assert.That(exported.SequenceEqual(k2)).IsTrue();

      ring.Dispose();
      await Assert.That(() => _ = ring.CurrentEpoch).Throws<ObjectDisposedException>();
      await Assert.That(clone.CurrentEpoch).IsEqualTo(3u);
   }

   [Test]
   [MatrixDataSource]
   public async Task MacProtectorSignsVerifiesAcrossRotationAndRejectsTampering(
      [Matrix(0, 1, 32, 1024)] int payloadLength,
      [Matrix("", "webhook:stripe", "audit:block")] string contextText)
   {
      using var ring = new InMemoryKeyRing();
      ring.CreateKey("hmac", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);
      ring.CreateKey("enc", CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption);

      var mac = new MacProtector(ring);
      var payload = new byte[payloadLength];
      RandomNumberGenerator.Fill(payload);
      var context = Encoding.UTF8.GetBytes(contextText);

      var tokenV1 = new byte[MacProtector.TokenLengthBytes];
      var signV1 = mac.Sign("hmac", payload, tokenV1, context);
      await Assert.That(signV1.IsSuccess).IsTrue();
      await Assert.That(signV1.Success).IsEqualTo(MacProtector.TokenLengthBytes);

      ring.RotateKey("hmac");
      var tokenV2 = new byte[MacProtector.TokenLengthBytes];
      await Assert.That(mac.Sign("hmac", payload, tokenV2, context).IsSuccess).IsTrue();

      await Assert.That(mac.Verify("hmac", payload, tokenV1, context).Success).IsEqualTo(1u);
      await Assert.That(mac.Verify("hmac", payload, tokenV2, context).Success).IsEqualTo(2u);
      await Assert.That(mac.Verify("hmac", payload, tokenV1, "wrong-context"u8).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var flippedHeader = tokenV1.ToArray();
      flippedHeader[0] ^= 0x01;
      await Assert.That(mac.Verify("hmac", payload, flippedHeader, context).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var flippedTag = tokenV1.ToArray();
      flippedTag[^1] ^= 0x80;
      await Assert.That(mac.Verify("hmac", payload, flippedTag, context).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      await Assert.That(mac.Verify("hmac", payload, tokenV1[..^1], context).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(mac.Sign("enc", payload, tokenV1, context).Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);
      await Assert.That(mac.Sign("hmac", payload, new byte[10], context).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);

      ring.RevokeKey("hmac", 1);
      await Assert.That(mac.Verify("hmac", payload, tokenV1, context).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
   }

   [Test]
   [MatrixDataSource]
   public async Task AsymmetricSigningKeyRingSignsVerifiesRotatesAndDetectsTampering(
      [Matrix(SigningAlgorithm.EcdsaP256Sha256, SigningAlgorithm.EcdsaP384Sha384)] SigningAlgorithm algorithm,
      [Matrix(0, 1, 64, 2048)] int payloadLength)
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      using var ring = new AsymmetricSigningKeyRing(clock);

      var created = ring.CreateKey("jwt", algorithm, TimeSpan.FromHours(1));
      await Assert.That(created.IsSuccess).IsTrue();
      await Assert.That(created.Success.Algorithm).IsEqualTo(algorithm);
      await Assert.That(ring.CreateKey("jwt", algorithm).Error.Code).IsEqualTo(SecretErrorCode.VersionConflict);

      var payload = new byte[payloadLength];
      RandomNumberGenerator.Fill(payload);

      var sigV1 = ring.SignData("jwt", payload).Success!;
      await Assert.That(ring.VerifyData("jwt", payload, sigV1).Success).IsEqualTo(1u);

      var nextAlg = algorithm == SigningAlgorithm.EcdsaP256Sha256
         ? SigningAlgorithm.EcdsaP384Sha384
         : SigningAlgorithm.EcdsaP256Sha256;

      var rotated = ring.RotateKey("jwt", nextAlg);
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(rotated.Success.Version).IsEqualTo(2u);

      var sigV2 = ring.SignData("jwt", payload).Success!;
      await Assert.That(ring.VerifyData("jwt", payload, sigV1).Success).IsEqualTo(1u);
      await Assert.That(ring.VerifyData("jwt", payload, sigV2).Success).IsEqualTo(2u);

      var publicKeys = ring.ExportPublicKeys("jwt");
      await Assert.That(publicKeys.Count).IsEqualTo(2);

      using var externalEcdsa = ECDsa.Create();
      externalEcdsa.ImportSubjectPublicKeyInfo(publicKeys[0].SubjectPublicKeyInfo, out _);
      var hashAlg = algorithm == SigningAlgorithm.EcdsaP256Sha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
      await Assert.That(externalEcdsa.VerifyData(payload, sigV1.AsSpan(10), hashAlg, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)).IsTrue();

      var tamperedSig = sigV2.ToArray();
      tamperedSig[^1] ^= 0x01;
      await Assert.That(ring.VerifyData("jwt", payload, tamperedSig).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var wrongAlgSig = sigV2.ToArray();
      wrongAlgSig[5] = (byte)algorithm;
      await Assert.That(ring.VerifyData("jwt", payload, wrongAlgSig).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      var badHeader = sigV2.ToArray();
      badHeader[0] ^= 0xFF;
      await Assert.That(ring.VerifyData("jwt", payload, badHeader).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(ring.VerifyData("jwt", payload, [1, 2, 3]).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);

      await Assert.That(ring.RevokeKey("jwt", 2).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
      await Assert.That(ring.RevokeKey("jwt", 1).IsSuccess).IsTrue();
      await Assert.That(ring.VerifyData("jwt", payload, sigV1).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
      await Assert.That(ring.ExportPublicKeys("jwt").Count).IsEqualTo(1);
   }

   [Test]
   public async Task InMemoryKeyRingRejectsNullNamesNonPositiveLifetimesAndInvalidSnapshotEnums()
   {
      using var ring = new InMemoryKeyRing();
      var buf = new byte[32];

      await Assert.That(ring.ExportPrimaryKey(null!, KeyPurpose.EnvelopeEncryption, buf).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.GetPrimaryKeyInfo(null!).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.NeedsRewrap(null!, 1)).IsFalse();
      await Assert.That(ring.CreateKey("zero-ttl", lifetime: TimeSpan.Zero).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.CreateKey("neg-ttl", lifetime: TimeSpan.FromSeconds(-5)).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      ring.CreateKey("k1");
      await Assert.That(ring.RotateKey("k1", lifetime: TimeSpan.Zero).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      using var snap = ring.ExportBinarySnapshot();

      var badAlg = snap.AsSpan().ToArray();
      badAlg[19] = 250;
      await Assert.That(ring.RestoreBinarySnapshot(badAlg).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var badPurpose = snap.AsSpan().ToArray();
      badPurpose[20] = 250;
      await Assert.That(ring.RestoreBinarySnapshot(badPurpose).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var badState = snap.AsSpan().ToArray();
      badState[21] = 250;
      await Assert.That(ring.RestoreBinarySnapshot(badState).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var trailing = new byte[snap.Length + 1];
      snap.AsSpan().CopyTo(trailing);
      trailing[^1] = 0x7F;
      await Assert.That(ring.RestoreBinarySnapshot(trailing).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   [Test]
   public async Task AsymmetricSigningKeyRingProtectsExportedPublicKeyBytesAndAuditsVerificationFailures()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      var audit = new RecordingAuditSink();
      using var ring = new AsymmetricSigningKeyRing(clock, audit);

      var created = ring.CreateKey("jwt").Success;
      var originalSpki = created.SubjectPublicKeyInfo.ToArray();
      created.SubjectPublicKeyInfo[0] ^= 0xFF;

      var exported = ring.ExportPublicKeys("jwt");
      await Assert.That(exported[0].SubjectPublicKeyInfo.SequenceEqual(originalSpki)).IsTrue();

      exported[0].SubjectPublicKeyInfo[0] ^= 0xFF;
      var exportedAgain = ring.ExportPublicKeys("jwt");
      await Assert.That(exportedAgain[0].SubjectPublicKeyInfo.SequenceEqual(originalSpki)).IsTrue();

      var sig = ring.SignData("jwt", "hello"u8).Success!;
      sig[^1] ^= 0x01;
      var verify = ring.VerifyData("jwt", "hello"u8, sig);

      await Assert.That(verify.Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
      await Assert.That(audit.Snapshot().Any(e => e.Action == SecretAuditAction.AccessDenied && !e.Succeeded)).IsTrue();
   }

   [Test]
   public async Task MacProtectorDomainSeparatesKeyNameAndContextBoundaries()
   {
      var sharedKey = new byte[32];
      RandomNumberGenerator.Fill(sharedKey);
      var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

      using var ring = new InMemoryKeyRing();
      await Assert.That(ring.CreateKeyDeterministic("a", sharedKey, CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning, now, null).IsSuccess).IsTrue();
      await Assert.That(ring.CreateKeyDeterministic("a\0\0\0\x01x", sharedKey, CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning, now, null).IsSuccess).IsTrue();

      var mac = new MacProtector(ring);
      var payload = "domain-separation-payload"u8.ToArray();
      var contextA = "x\0\0\0\x01"u8.ToArray();
      var tokenA = new byte[MacProtector.TokenLengthBytes];
      var tokenB = new byte[MacProtector.TokenLengthBytes];

      await Assert.That(mac.Sign("a", payload, tokenA, contextA).IsSuccess).IsTrue();
      await Assert.That(mac.Sign("a\0\0\0\x01x", payload, tokenB, default).IsSuccess).IsTrue();
      await Assert.That(tokenA.SequenceEqual(tokenB)).IsFalse();
      await Assert.That(mac.Verify("a\0\0\0\x01x", payload, tokenA, default).Error.Code).IsEqualTo(SecretErrorCode.AuthenticationFailed);
   }

   [Test]
   public async Task EpochSealingKeyRingRefusesBackwardsEpochDowngrade()
   {
      var k1 = new byte[32];
      var k2 = new byte[32];
      RandomNumberGenerator.Fill(k1);
      RandomNumberGenerator.Fill(k2);

      using var ring = new EpochSealingKeyRing(k1, 1);
      await Assert.That(ring.RegisterEpoch(2, k2, promoteToCurrent: true).IsSuccess).IsTrue();
      await Assert.That(ring.CurrentEpoch).IsEqualTo(2u);

      var downgrade = ring.PromoteEpoch(1);
      await Assert.That(downgrade.Failed).IsTrue();
      await Assert.That(downgrade.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
      await Assert.That(ring.CurrentEpoch).IsEqualTo(2u);
   }

   [Test]
   public async Task EpochSealingKeyRingRefusesRetiredEpochReuseAndLowerPromoteToCurrentAndPreservesRetiredSetOnClone()
   {
      var k1 = new byte[32];
      var k2 = new byte[32];
      var k3 = new byte[32];
      RandomNumberGenerator.Fill(k1);
      RandomNumberGenerator.Fill(k2);
      RandomNumberGenerator.Fill(k3);

      using var ring = new EpochSealingKeyRing(k2, 2);

      var lowerPromote = ring.RegisterEpoch(1, k1, promoteToCurrent: true);
      await Assert.That(lowerPromote.Failed).IsTrue();
      await Assert.That(lowerPromote.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
      await Assert.That(ring.CurrentEpoch).IsEqualTo(2u);

      await Assert.That(ring.RegisterEpoch(3, k3, promoteToCurrent: true).IsSuccess).IsTrue();
      await Assert.That(ring.RetireEpoch(2).IsSuccess).IsTrue();

      var reuseRetired = ring.RegisterEpoch(2, k2, promoteToCurrent: false);
      await Assert.That(reuseRetired.Failed).IsTrue();
      await Assert.That(reuseRetired.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      using var clone = ring.Clone();
      var reuseOnClone = clone.RegisterEpoch(2, k2, promoteToCurrent: false);
      await Assert.That(reuseOnClone.Failed).IsTrue();
      await Assert.That(reuseOnClone.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
   }

   [Test]
   public async Task InMemoryKeyRingRestoreBinarySnapshotEnforcesStrictStructuralInvariants()
   {
      using var ring = new InMemoryKeyRing();
      var validMaterial = new byte[32];
      RandomNumberGenerator.Fill(validMaterial);

      var twoActive = BuildKeyRingSnapshot(
      [
         ("k1", 1u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Active, validMaterial),
         ("k1", 2u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Active, validMaterial)
      ]);
      await Assert.That(ring.RestoreBinarySnapshot(twoActive).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var mixedPurpose = BuildKeyRingSnapshot(
      [
         ("k1", 1u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.DecryptOnly, validMaterial),
         ("k1", 2u, CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning, KeyVersionState.Active, validMaterial)
      ]);
      await Assert.That(ring.RestoreBinarySnapshot(mixedPurpose).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var revokedWithMaterial = BuildKeyRingSnapshot(
      [
         ("k1", 1u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Revoked, validMaterial)
      ]);
      await Assert.That(ring.RestoreBinarySnapshot(revokedWithMaterial).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var activeWithoutMaterial = BuildKeyRingSnapshot(
      [
         ("k1", 1u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Active, [])
      ]);
      await Assert.That(ring.RestoreBinarySnapshot(activeWithoutMaterial).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);

      var duplicateVersions = BuildKeyRingSnapshot(
      [
         ("k1", 1u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.DecryptOnly, validMaterial),
         ("k1", 1u, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, KeyVersionState.Active, validMaterial)
      ]);
      await Assert.That(ring.RestoreBinarySnapshot(duplicateVersions).Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
   }

   [Test]
   public async Task KeyRingsRejectOverflowingLifetimesWithoutThrowing()
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      using var symRing = new InMemoryKeyRing(clock);
      using var asymRing = new AsymmetricSigningKeyRing(clock);

      await Assert.That(symRing.CreateKey("k", lifetime: TimeSpan.MaxValue).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(symRing.CreateKey("k").IsSuccess).IsTrue();
      await Assert.That(symRing.RotateKey("k", lifetime: TimeSpan.MaxValue).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);

      await Assert.That(asymRing.CreateKey("s", lifetime: TimeSpan.MaxValue).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(asymRing.CreateKey("s").IsSuccess).IsTrue();
      await Assert.That(asymRing.RotateKey("s", lifetime: TimeSpan.MaxValue).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
   }

   private static byte[] BuildKeyRingSnapshot((string Name, uint Version, CipherAlgorithm Alg, KeyPurpose Purpose, KeyVersionState State, byte[] KeyBytes)[] entries)
   {
      using var ms = new MemoryStream();
      Span<byte> buf4 = stackalloc byte[4];
      Span<byte> buf8 = stackalloc byte[8];

      System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buf4, 0x4B524E47u);
      ms.Write(buf4);
      ms.WriteByte(1);
      System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(buf4, entries.Length);
      ms.Write(buf4);

      foreach (var e in entries)
      {
         var nameBytes = Encoding.UTF8.GetBytes(e.Name);
         System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(buf4, nameBytes.Length);
         ms.Write(buf4);
         ms.Write(nameBytes);
         System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buf4, e.Version);
         ms.Write(buf4);
         ms.WriteByte((byte)e.Alg);
         ms.WriteByte((byte)e.Purpose);
         ms.WriteByte((byte)e.State);
         System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(buf8, DateTimeOffset.UnixEpoch.UtcTicks);
         ms.Write(buf8);
         ms.WriteByte(0);
         ms.WriteByte((byte)e.KeyBytes.Length);
         ms.Write(e.KeyBytes);
      }

      return ms.ToArray();
   }
}
