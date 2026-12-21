using System.Diagnostics.Metrics;
using System.Text;
using Beskar.Secrets.Access;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class VaultSecretKeyRingAndDiTests
{
   [Test]
   [MatrixDataSource]
   public async Task VaultSecretKeyRingDerivesDomainSeparatedKeysAcrossAlgorithmsAndPurposes(
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm,
      [Matrix(KeyPurpose.EnvelopeEncryption, KeyPurpose.SymmetricSigning)] KeyPurpose purpose)
   {
      var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      using var vault = new InMemorySecretVault(clock);
      using var ringA = new VaultSecretKeyRing(vault, algorithm, purpose, "tenant-a"u8);
      using var ringB = new VaultSecretKeyRing(vault, algorithm, purpose, "tenant-b"u8);

      var created = ringA.CreateKey("app/master", algorithm, purpose, TimeSpan.FromMinutes(30));
      await Assert.That(created.IsSuccess).IsTrue();
      await Assert.That(created.Success.Version).IsEqualTo(1u);

      var keyA = new byte[32];
      var keyB = new byte[32];
      await Assert.That(ringA.ExportPrimaryKey("app/master", purpose, keyA).IsSuccess).IsTrue();
      await Assert.That(ringB.ExportPrimaryKey("app/master", purpose, keyB).IsSuccess).IsTrue();
      await Assert.That(keyA.SequenceEqual(keyB)).IsFalse();

      var wrongPurpose = purpose == KeyPurpose.EnvelopeEncryption ? KeyPurpose.SymmetricSigning : KeyPurpose.EnvelopeEncryption;
      await Assert.That(ringA.CreateKey("bad", algorithm, wrongPurpose).Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);
      await Assert.That(ringA.ExportPrimaryKey("app/master", wrongPurpose, keyA).Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);
      await Assert.That(ringA.ExportKeyVersion("app/master", 1, wrongPurpose, keyA).Error.Code).IsEqualTo(SecretErrorCode.InvalidPurpose);
      await Assert.That(ringA.ExportPrimaryKey("app/master", purpose, new byte[8]).Error.Code).IsEqualTo(SecretErrorCode.BufferTooSmall);

      clock.Advance(TimeSpan.FromMinutes(31));
      await Assert.That(ringA.ExportPrimaryKey("app/master", purpose, keyA).Error.Code).IsEqualTo(SecretErrorCode.KeyExpired);

      var historicalBuf = new byte[32];
      var historical = ringA.ExportKeyVersion("app/master", 1, purpose, historicalBuf);
      await Assert.That(historical.IsSuccess).IsTrue();
      await Assert.That(historicalBuf.SequenceEqual(keyA)).IsTrue();

      var rotated = ringA.RotateKey("app/master");
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(rotated.Success.Version).IsEqualTo(2u);
      await Assert.That(ringA.NeedsRewrap("app/master", 1)).IsTrue();
      await Assert.That(ringA.NeedsRewrap("app/master", 2)).IsFalse();
      await Assert.That(ringA.GetPrimaryKeyInfo("app/master").Success.Version).IsEqualTo(2u);
      await Assert.That(ringA.ListKeys().Count).IsEqualTo(2);

      await Assert.That(ringA.RevokeKey("app/master", 2).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
      await Assert.That(ringA.RevokeKey("app/master", 1).IsSuccess).IsTrue();
      await Assert.That(ringA.ExportKeyVersion("app/master", 1, purpose, historicalBuf).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
   }

   [Test]
   public async Task VaultSecretKeyRingHandlesEmptySecretsEnvelopeRewrapAndOwnershipSemantics()
   {
      var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("empty/secret", "");
      await vault.SetUtf8Async("customer/key", "initial-byok-secret-v1", SecretPutOptions.ForEncryptionKey());

      using var ring = vault.AsKeyRing();
      await Assert.That(ring.ExportPrimaryKey("empty/secret", KeyPurpose.EnvelopeEncryption, new byte[32]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.ExportKeyVersion("empty/secret", 1, KeyPurpose.EnvelopeEncryption, new byte[32]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
      await Assert.That(ring.ExportPrimaryKey("missing", KeyPurpose.EnvelopeEncryption, new byte[32]).Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);

      var protector = new EnvelopeProtector(ring);
      var envV1 = protector.EncryptToArray("customer/key", Encoding.UTF8.GetBytes("customer-row")).Success!;

      await vault.SetUtf8Async("customer/key", "rotated-byok-secret-v2", SecretPutOptions.ForEncryptionKey());
      await Assert.That(protector.NeedsRewrap(envV1)).IsTrue();

      var envV2 = protector.RewrapToArray(envV1).Success!;
      await Assert.That(protector.NeedsRewrap(envV2)).IsFalse();

      using var decrypted = protector.DecryptToLease(envV2).Success!;
      await Assert.That(decrypted.ExposeUtf8String()).IsEqualTo("customer-row");

      ring.Dispose();
      await Assert.That(() => ring.ListKeys()).Throws<ObjectDisposedException>();

      using var ownedRing = new VaultSecretKeyRing(vault, leaveOpen: false);
      ownedRing.Dispose();
      await Assert.That(() => vault.Get("customer/key")).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task CoreDiRegistrationsPassStrictScopeValidationAndEmitTelemetryMetrics()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-di-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var vaultPath = Path.Combine(dir, "di.bskv");
      long recordedMeasurements = 0;

      using var listener = new MeterListener();
      listener.InstrumentPublished = (instrument, meterListener) =>
      {
         if (instrument.Meter.Name == SecretMetrics.MeterName)
         {
            meterListener.EnableMeasurementEvents(instrument);
         }
      };

      listener.SetMeasurementEventCallback<long>((_, value, _, _) => Interlocked.Add(ref recordedMeasurements, value));
      listener.Start();

      try
      {
         using var memVault = new InMemorySecretVault();
         using var memRing = new InMemoryKeyRing();
         var services = new ServiceCollection();
         services.AddBeskarSecrets(memVault, memRing);

         using var provider = services.BuildServiceProvider(new ServiceProviderOptions
         {
            ValidateScopes = true,
            ValidateOnBuild = true
         });

         await Assert.That(provider.GetRequiredService<ISecretVault>()).IsSameReferenceAs(memVault);
         await Assert.That(provider.GetRequiredService<IKeyRing>()).IsSameReferenceAs(memRing);
         await Assert.That(provider.GetRequiredService<EnvelopeProtector>()).IsNotNull();
         await Assert.That(provider.GetRequiredService<ChunkedStreamProtector>()).IsNotNull();
         await Assert.That(provider.GetRequiredService<MacProtector>()).IsNotNull();

         memRing.CreateKey("metrics-key");
         var env = provider.GetRequiredService<EnvelopeProtector>().EncryptToArray("metrics-key", "hello"u8).Success!;
         using var lease = provider.GetRequiredService<EnvelopeProtector>().DecryptToLease(env).Success!;
         await Assert.That(Interlocked.Read(ref recordedMeasurements)).IsGreaterThan(0L);

         using var fileVault = new SealedFileVault(new SealedFileVaultOptions { FilePath = vaultPath, PassphraseIterations = 1_000 });
         fileVault.InitializeWithPassphrase("di-pass");
         var fileServices = new ServiceCollection();
         fileServices.AddBeskarSecretsFileVault(fileVault);

         using var fileProvider = fileServices.BuildServiceProvider(new ServiceProviderOptions
         {
            ValidateScopes = true,
            ValidateOnBuild = true
         });

         await Assert.That(fileProvider.GetRequiredService<SealedFileVault>()).IsSameReferenceAs(fileVault);
         await Assert.That(fileProvider.GetRequiredService<ISecretVault>()).IsSameReferenceAs(fileVault);
         await Assert.That(fileProvider.GetRequiredService<IKeyRing>()).IsSameReferenceAs(fileVault.KeyRing);
      }
      finally
      {
         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task VaultSecretKeyRingRejectsMismatchedOrUnsupportedCipherAlgorithms()
   {
      using var vault = new InMemorySecretVault();
      using var ring = vault.AsKeyRing(CipherAlgorithm.Aes256Gcm);

      var createMismatch = ring.CreateKey("k1", CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(createMismatch.Failed).IsTrue();
      await Assert.That(createMismatch.Error.Code).IsEqualTo(SecretErrorCode.UnsupportedAlgorithm);

      await Assert.That(ring.CreateKey("k1", CipherAlgorithm.Aes256Gcm).IsSuccess).IsTrue();

      var rotateMismatch = ring.RotateKey("k1", CipherAlgorithm.ChaCha20Poly1305);
      await Assert.That(rotateMismatch.Failed).IsTrue();
      await Assert.That(rotateMismatch.Error.Code).IsEqualTo(SecretErrorCode.UnsupportedAlgorithm);

      var rotateInvalid = ring.RotateKey("k1", (CipherAlgorithm)250);
      await Assert.That(rotateInvalid.Failed).IsTrue();
      await Assert.That(rotateInvalid.Error.Code).IsEqualTo(SecretErrorCode.UnsupportedAlgorithm);
   }

   [Test]
   public async Task VaultSecretKeyRingAsyncLifecycleMethodsCreateRotateAndRevokeCleanly()
   {
      using var vault = new InMemorySecretVault();
      using var ring = vault.AsKeyRing(CipherAlgorithm.Aes256Gcm);

      var created = await ring.CreateKeyAsync("async/key");
      await Assert.That(created.IsSuccess).IsTrue();
      await Assert.That(created.Success.Version).IsEqualTo(1u);

      var rotated = await ring.RotateKeyAsync("async/key");
      await Assert.That(rotated.IsSuccess).IsTrue();
      await Assert.That(rotated.Success.Version).IsEqualTo(2u);

      var activeGuarded = await ring.RevokeKeyAsync("async/key", 2);
      await Assert.That(activeGuarded.Failed).IsTrue();
      await Assert.That(activeGuarded.Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

      var missingZero = await ring.RevokeKeyAsync("async/key", 0);
      await Assert.That(missingZero.Failed).IsTrue();
      await Assert.That(missingZero.Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);

      var missingKey = await ring.RevokeKeyAsync("missing/key", 1);
      await Assert.That(missingKey.Failed).IsTrue();
      await Assert.That(missingKey.Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);

      var revokedOld = await ring.RevokeKeyAsync("async/key", 1);
      await Assert.That(revokedOld.IsSuccess).IsTrue();

      var revokedActive = await ring.RevokeKeyAsync("async/key", 2, allowRevokeActive: true);
      await Assert.That(revokedActive.IsSuccess).IsTrue();
   }

   [Test]
   public async Task AddBeskarSecretsHonorsExplicitAuditSinkAndTimeProviderOverExistingRegistrations()
   {
      var initialSink = new RecordingAuditSink();
      var explicitSink = new RecordingAuditSink();
      var explicitClock = new FakeTimeProvider(new DateTimeOffset(2028, 3, 15, 0, 0, 0, TimeSpan.Zero));

      using var vault = new InMemorySecretVault(explicitClock, explicitSink);
      using var keyRing = new InMemoryKeyRing(explicitClock, explicitSink);
      keyRing.CreateKey("k1");

      var services = new ServiceCollection();
      services.AddSingleton<ISecretAuditSink>(initialSink);
      services.AddBeskarSecrets(vault, keyRing, auditSink: explicitSink, timeProvider: explicitClock);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      await Assert.That(provider.GetRequiredService<ISecretAuditSink>()).IsSameReferenceAs(explicitSink);
      await Assert.That(provider.GetRequiredService<TimeProvider>()).IsSameReferenceAs(explicitClock);

      var protector = provider.GetRequiredService<EnvelopeProtector>();
      var enc = protector.EncryptToArray("k1", "payload"u8);
      await Assert.That(enc.IsSuccess).IsTrue();
      await Assert.That(explicitSink.Snapshot().Any(static e => e.Action == SecretAuditAction.EnvelopeEncrypted)).IsTrue();
      await Assert.That(initialSink.Snapshot().Count).IsEqualTo(0);
   }

   [Test]
   public async Task VaultSecretKeyRingCanRotateAfterEmergencyActiveKeyRevocation()
   {
      using var vault = new InMemorySecretVault();
      using var ring = vault.AsKeyRing();

      await Assert.That((await ring.CreateKeyAsync("keys/app")).IsSuccess).IsTrue();
      await Assert.That((await ring.RotateKeyAsync("keys/app")).IsSuccess).IsTrue();
      await Assert.That((await ring.RevokeKeyAsync("keys/app", 2, allowRevokeActive: true)).IsSuccess).IsTrue();

      var recovered = await ring.RotateKeyAsync("keys/app");
      await Assert.That(recovered.IsSuccess).IsTrue();
      await Assert.That(recovered.Success.Version).IsEqualTo(3u);
   }

   [Test]
   public async Task VaultSecretKeyRingRejectsFutureVersionRevocationBeforeDestroy()
   {
      using var vault = new InMemorySecretVault();
      using var ring = vault.AsKeyRing();

      await Assert.That((await ring.CreateKeyAsync("keys/app")).IsSuccess).IsTrue();

      var futureRevoke = await ring.RevokeKeyAsync("keys/app", 2, allowRevokeActive: false);
      await Assert.That(futureRevoke.Failed).IsTrue();
      await Assert.That(futureRevoke.Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);
   }

   [Test]
   public async Task ReadOnlyScopedVaultDecryptionEmitsZeroFalsePositiveAccessDeniedAudits()
   {
      var audit = new RecordingAuditSink();
      using var root = new InMemorySecretVault(auditSink: audit);
      await root.SetUtf8Async("keys/orders", "key-v1", SecretPutOptions.ForEncryptionKey());

      using var rootRing = root.AsKeyRing();
      var writerProtector = new EnvelopeProtector(rootRing);
      var envelope = writerProtector.EncryptToArray("keys/orders", "order-payload"u8).Success!;

      using var readOnlyScoped = root.CreateScoped("reader", [SecretPolicyRule.Allow("keys/**", SecretPermission.Read)], auditSink: audit);
      using var scopedRing = readOnlyScoped.AsKeyRing();
      var readerProtector = new EnvelopeProtector(scopedRing);

      using var decrypted = readerProtector.DecryptToLease(envelope).Success!;
      await Assert.That(decrypted.ExposeUtf8String()).IsEqualTo("order-payload");

      var denials = audit.Snapshot().Where(static e => e.Action == SecretAuditAction.AccessDenied).ToList();
      await Assert.That(denials.Count).IsEqualTo(0);
   }

   [Test]
   public async Task VaultSecretKeyRingOptionalAlgorithmBindingSeparatesDerivedKeys()
   {
      using var vault = new InMemorySecretVault();
      await vault.SetUtf8Async("shared/key", "same-underlying-material", SecretPutOptions.ForEncryptionKey());

      using var aesBound = new VaultSecretKeyRing(vault, CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption, default, leaveOpen: true, bindAlgorithmInKeyDerivation: true);
      using var chachaBound = new VaultSecretKeyRing(vault, CipherAlgorithm.ChaCha20Poly1305, KeyPurpose.EnvelopeEncryption, default, leaveOpen: true, bindAlgorithmInKeyDerivation: true);

      var aesKey = new byte[32];
      var chachaKey = new byte[32];
      await Assert.That(aesBound.ExportPrimaryKey("shared/key", KeyPurpose.EnvelopeEncryption, aesKey).IsSuccess).IsTrue();
      await Assert.That(chachaBound.ExportPrimaryKey("shared/key", KeyPurpose.EnvelopeEncryption, chachaKey).IsSuccess).IsTrue();
      await Assert.That(aesKey.SequenceEqual(chachaKey)).IsFalse();
   }
}
