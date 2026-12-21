using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Tests;

public sealed class SealedFileVaultTests
{
   [Test]
   [MatrixDataSource]
   public async Task PassphraseMasterKeyAndShamirVaultsPersistSecretsAndKeysAcrossSealReopenAndRotation(
      [Matrix("passphrase", "masterkey", "shamir")] string sealMode,
      [Matrix(CipherAlgorithm.Aes256Gcm, CipherAlgorithm.ChaCha20Poly1305)] CipherAlgorithm algorithm)
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-vault-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "vault.bskv");
      var masterKey = new byte[32];
      RandomNumberGenerator.Fill(masterKey);
      SecretLease[]? shamirShares = null;

      try
      {
         var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
         var options = new SealedFileVaultOptions
         {
            FilePath = path,
            Algorithm = algorithm,
            PassphraseIterations = 1_000,
            TimeProvider = clock
         };

         byte[] envelopeV1;

         using (var vault = new SealedFileVault(options))
         {
            await Assert.That(vault.IsSealed).IsTrue();
            await Assert.That((await vault.GetAsync("any")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
            await Assert.That((await vault.SetUtf8Async("any", "v")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
            await Assert.That(vault.KeyRing.CreateKey("k").Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);

            switch (sealMode)
            {
               case "passphrase":
                  await Assert.That(vault.InitializeWithPassphrase("initial-pass").IsSuccess).IsTrue();
                  await Assert.That(vault.InitializeWithPassphrase("overwrite-attempt").Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
                  break;
               case "masterkey":
                  await Assert.That(vault.InitializeWithMasterKey(masterKey).IsSuccess).IsTrue();
                  await Assert.That(vault.InitializeWithMasterKey(masterKey).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
                  break;
               case "shamir":
                  shamirShares = vault.InitializeWithShamir(5, 3).Success!;
                  await Assert.That(vault.InitializeWithShamir(5, 3).Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);
                  break;
            }

            await Assert.That(vault.IsSealed).IsFalse();
            await Assert.That(vault.Generation).IsEqualTo(1ul);

            await Assert.That((await vault.SetUtf8Async("db/password", "super-secret-db-pass", new SecretPutOptions(Tags: new Dictionary<string, string> { ["env"] = "prod" }))).IsSuccess).IsTrue();
            await Assert.That(vault.KeyRing.CreateKey("orders", algorithm).IsSuccess).IsTrue();
            var protector = new EnvelopeProtector(vault.KeyRing);
            envelopeV1 = protector.EncryptToArray("orders", "encrypted-record-v1"u8).Success!;
            await Assert.That(vault.KeyRing.RotateKey("orders").IsSuccess).IsTrue();

            var rawDisk = await File.ReadAllBytesAsync(path);
            await Assert.That(rawDisk.AsSpan().IndexOf("super-secret-db-pass"u8)).IsEqualTo(-1);
            await Assert.That(File.Exists(vault.BackupFilePath)).IsTrue();

            vault.Seal();
            await Assert.That(vault.IsSealed).IsTrue();
            await Assert.That((await vault.GetAsync("db/password")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
            await Assert.That(vault.KeyRing.ExportPrimaryKey("orders", KeyPurpose.EnvelopeEncryption, new byte[32]).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         }

         using (var reopened = new SealedFileVault(options))
         {
            switch (sealMode)
            {
               case "passphrase":
                  await Assert.That(reopened.UnsealWithPassphrase("wrong-pass").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
                  await Assert.That(reopened.UnsealWithPassphrase("initial-pass").IsSuccess).IsTrue();
                  await Assert.That(reopened.RotatePassphrase("rotated-pass").IsSuccess).IsTrue();
                  await Assert.That(reopened.RotateVaultMasterKey().IsSuccess).IsTrue();
                  reopened.Seal();
                  await Assert.That(reopened.UnsealWithPassphrase("initial-pass").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
                  await Assert.That(reopened.UnsealWithPassphrase("rotated-pass").IsSuccess).IsTrue();
                  break;
               case "masterkey":
                  var wrongKey = masterKey.ToArray();
                  wrongKey[0] ^= 0xFF;
                  await Assert.That(reopened.UnsealWithMasterKey(wrongKey).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
                  await Assert.That(reopened.UnsealWithMasterKey(masterKey).IsSuccess).IsTrue();
                  await Assert.That(reopened.RotateVaultMasterKey().IsSuccess).IsTrue();
                  break;
               case "shamir":
                  var p1 = reopened.SubmitUnsealShare(shamirShares![0]).Success;
                  await Assert.That(p1.SubmittedShares).IsEqualTo(1);
                  await Assert.That(p1.IsUnsealed).IsFalse();
                  await Assert.That(reopened.SubmitUnsealShare(shamirShares[0]).Error.Code).IsEqualTo(SecretErrorCode.InvalidArgument);
                  reopened.ResetUnsealProgress();
                  await Assert.That(reopened.SubmitUnsealShare(shamirShares[1]).Success.SubmittedShares).IsEqualTo(1);
                  await Assert.That(reopened.SubmitUnsealShare(shamirShares[2]).Success.SubmittedShares).IsEqualTo(2);
                  var p3 = reopened.SubmitUnsealShare(shamirShares[4]).Success;
                  await Assert.That(p3.IsUnsealed).IsTrue();
                  break;
            }

            using var read = (await reopened.GetAsync("db/password")).Success!;
            await Assert.That(read.Lease.ExposeUtf8String()).IsEqualTo("super-secret-db-pass");
            await Assert.That(read.Metadata.Tags!["env"]).IsEqualTo("prod");

            var protector = new EnvelopeProtector(reopened.KeyRing);
            await Assert.That(protector.NeedsRewrap(envelopeV1)).IsTrue();
            using var dec = protector.DecryptToLease(envelopeV1).Success!;
            await Assert.That(dec.ExposeUtf8String()).IsEqualTo("encrypted-record-v1");
         }
      }
      finally
      {
         if (shamirShares is not null)
         {
            foreach (var share in shamirShares)
            {
               share.Dispose();
            }
         }

         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task BruteForceLockoutAndAntiRollbackProtectionEnforceSecurityPolicies()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-lockout-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "vault.bskv");

      try
      {
         var clock = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
         var audit = new RecordingAuditSink();
         var options = new SealedFileVaultOptions
         {
            FilePath = path,
            PassphraseIterations = 1_000,
            MaxFailedUnsealAttempts = 2,
            UnsealLockoutDuration = TimeSpan.FromSeconds(45),
            TimeProvider = clock,
            AuditSink = audit
         };

         byte[] gen2Copy;

         using (var vault = new SealedFileVault(options))
         {
            vault.InitializeWithPassphrase("good-pass");
            await vault.SetUtf8Async("k", "v1");
            gen2Copy = await File.ReadAllBytesAsync(path);
            await vault.SetUtf8Async("k", "v2");
            await vault.SetUtf8Async("k", "v3");
            await Assert.That(vault.Generation).IsEqualTo(4ul);
         }

         using (var lockedVault = new SealedFileVault(options))
         {
            await Assert.That(lockedVault.UnsealWithPassphrase("bad-1").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(lockedVault.UnsealWithPassphrase("bad-2").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(lockedVault.UnsealWithPassphrase("good-pass").Error.Code).IsEqualTo(SecretErrorCode.VaultLockedOut);

            clock.Advance(TimeSpan.FromSeconds(44));
            await Assert.That(lockedVault.UnsealWithPassphrase("good-pass").Error.Code).IsEqualTo(SecretErrorCode.VaultLockedOut);

            clock.Advance(TimeSpan.FromSeconds(2));
            await Assert.That(lockedVault.UnsealWithPassphrase("good-pass").IsSuccess).IsTrue();
         }

         await File.WriteAllBytesAsync(path, gen2Copy);

         var antiRollbackOptions = new SealedFileVaultOptions
         {
            FilePath = path,
            PassphraseIterations = 1_000,
            MinimumExpectedGeneration = 4,
            TimeProvider = clock
         };

         using var antiRollbackVault = new SealedFileVault(antiRollbackOptions);
         await Assert.That(antiRollbackVault.UnsealWithPassphrase("good-pass").Error.Code).IsEqualTo(SecretErrorCode.RollbackDetected);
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
   [Arguments(0)]
   [Arguments(4)]
   [Arguments(5)]
   [Arguments(6)]
   [Arguments(10)]
   [Arguments(60)]
   [Arguments(120)]
   public async Task TamperedOrTruncatedVaultFileFailsClosedOnUnseal(int tamperOffset)
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-tamper-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "vault.bskv");
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);

      try
      {
         var options = new SealedFileVaultOptions { FilePath = path };

         using (var vault = new SealedFileVault(options))
         {
            vault.InitializeWithMasterKey(key);
            await vault.SetUtf8Async("secret", "confidential-data");
         }

         var bytes = await File.ReadAllBytesAsync(path);
         var mutated = bytes.ToArray();
         mutated[tamperOffset] ^= 0xFF;
         await File.WriteAllBytesAsync(path, mutated);

         using var reopened = new SealedFileVault(options);
         var res = reopened.UnsealWithMasterKey(key);
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(reopened.IsSealed).IsTrue();

         await File.WriteAllBytesAsync(path, bytes[..40]);
         var truncRes = reopened.UnsealWithMasterKey(key);
         await Assert.That(truncRes.Failed).IsTrue();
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
   public async Task CredentialFileAndEnvironmentRootKeyProvidersDecodeRawBase64Base64UrlAndRejectBadInputs()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-rootkey-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);

      var rawKey = new byte[32];
      RandomNumberGenerator.Fill(rawKey);
      var envName = $"BSK_TEST_ROOT_{Guid.NewGuid():N}";

      try
      {
         var rawFile = Path.Combine(dir, "raw.key");
         var b64File = Path.Combine(dir, "b64.key");
         var b64UrlFile = Path.Combine(dir, "b64url.key");
         var badFile = Path.Combine(dir, "bad.key");

         await File.WriteAllBytesAsync(rawFile, rawKey);
         await File.WriteAllTextAsync(b64File, $"  {Convert.ToBase64String(rawKey)}\r\n");
         await File.WriteAllTextAsync(b64UrlFile, $"\t{Base64Url.EncodeToString(rawKey)}\n");
         await File.WriteAllTextAsync(badFile, "not-a-valid-32-byte-key");

         using var lRaw = (await new CredentialFileRootKeyProvider(rawFile).LoadRootKeyAsync()).Success!;
         using var lB64 = (await new CredentialFileRootKeyProvider(b64File).LoadRootKeyAsync()).Success!;
         using var lUrl = (await new CredentialFileRootKeyProvider(b64UrlFile).LoadRootKeyAsync()).Success!;

         await Assert.That(lRaw.FixedTimeEquals(rawKey)).IsTrue();
         await Assert.That(lB64.FixedTimeEquals(rawKey)).IsTrue();
         await Assert.That(lUrl.FixedTimeEquals(rawKey)).IsTrue();
         await Assert.That((await new CredentialFileRootKeyProvider(badFile).LoadRootKeyAsync()).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
         await Assert.That((await new CredentialFileRootKeyProvider(Path.Combine(dir, "missing.key")).LoadRootKeyAsync()).Error.Code).IsEqualTo(SecretErrorCode.NotFound);

         Environment.SetEnvironmentVariable(envName, Base64Url.EncodeToString(rawKey));
         var keepProvider = new EnvironmentRootKeyProvider(envName, scrubAfterRead: false);
         using var envKeep = (await keepProvider.LoadRootKeyAsync()).Success!;
         await Assert.That(envKeep.FixedTimeEquals(rawKey)).IsTrue();
         await Assert.That(Environment.GetEnvironmentVariable(envName)).IsNotNull();

         var scrubProvider = new EnvironmentRootKeyProvider(envName, scrubAfterRead: true);
         using var envScrub = (await scrubProvider.LoadRootKeyAsync()).Success!;
         await Assert.That(envScrub.FixedTimeEquals(rawKey)).IsTrue();
         await Assert.That(Environment.GetEnvironmentVariable(envName)).IsNull();
         await Assert.That((await scrubProvider.LoadRootKeyAsync()).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
      }
      finally
      {
         Environment.SetEnvironmentVariable(envName, null);

         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task SealedFileVaultValidatesHeaderIterationsAuditsActualGenerationAndGuardsUnsealedAndStagedShamirState()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-hardening-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var passPath = Path.Combine(dir, "pass.bskv");
      var shamirPath = Path.Combine(dir, "shamir.bskv");

      try
      {
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = passPath, PassphraseIterations = 500 }))
            .Throws<ArgumentOutOfRangeException>();

         var audit = new RecordingAuditSink();
         var passOptions = new SealedFileVaultOptions
         {
            FilePath = passPath,
            PassphraseIterations = 1_000,
            MaxFailedUnsealAttempts = 2,
            AuditSink = audit
         };

         using (var vault = new SealedFileVault(passOptions))
         {
            await Assert.That(vault.InitializeWithPassphrase("good-pass").IsSuccess).IsTrue();
            await Assert.That(vault.RotateVaultMasterKey().IsSuccess).IsTrue();
            await Assert.That(vault.RotatePassphrase("good-pass-2").IsSuccess).IsTrue();
            await Assert.That(vault.Generation).IsEqualTo(3ul);

            await Assert.That(vault.UnsealWithPassphrase("wrong-pass").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(vault.UnsealWithPassphrase("wrong-pass").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(vault.UnsealWithPassphrase("good-pass-2").IsSuccess).IsTrue();
            await Assert.That(vault.IsSealed).IsFalse();

            vault.Seal();
            await Assert.That(vault.UnsealWithPassphrase("good-pass-2").IsSuccess).IsTrue();

            var events = audit.Snapshot();
            var unsealEvents = events.Where(e => e.Action == SecretAuditAction.VaultUnsealed && e.Succeeded).ToList();
            var rotateEvents = events.Where(e => e.Action == SecretAuditAction.VaultMasterKeyRotated && e.Succeeded).ToList();
            await Assert.That(unsealEvents[^1].Version).IsEqualTo(3u);
            await Assert.That(rotateEvents[^1].Version).IsEqualTo(3u);
         }

         var bytes = await File.ReadAllBytesAsync(passPath);
         BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(15, 4), 1);
         await File.WriteAllBytesAsync(passPath, bytes);

         using (var lowIterVault = new SealedFileVault(passOptions))
         {
            var res = lowIterVault.UnsealWithPassphrase("good-pass-2");
            await Assert.That(res.Failed).IsTrue();
            await Assert.That(res.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
         }

         BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(15, 4), int.MaxValue);
         await File.WriteAllBytesAsync(passPath, bytes);

         using (var highIterVault = new SealedFileVault(passOptions))
         {
            var res = highIterVault.UnsealWithPassphrase("good-pass-2");
            await Assert.That(res.Failed).IsTrue();
            await Assert.That(res.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
         }

         SecretLease[] realShares;

         using (var shamirInit = new SealedFileVault(new SealedFileVaultOptions { FilePath = shamirPath }))
         {
            realShares = shamirInit.InitializeWithShamir(5, 3).Success!;
         }

         var foreignShares = ShamirSecretSharing.Split(new byte[32], 3, 2).Success!;

         try
         {
            using var shamirReopen = new SealedFileVault(new SealedFileVaultOptions { FilePath = shamirPath });
            await Assert.That(shamirReopen.SubmitUnsealShare(realShares[0]).Success.SubmittedShares).IsEqualTo(1);
            await Assert.That(shamirReopen.SubmitUnsealShare(foreignShares[1]).Failed).IsTrue();
            await Assert.That(shamirReopen.SubmitUnsealShare(realShares[1]).Success.SubmittedShares).IsEqualTo(2);
            await Assert.That(shamirReopen.SubmitUnsealShare(realShares[2]).Success.IsUnsealed).IsTrue();
         }
         finally
         {
            foreach (var share in realShares)
            {
               share.Dispose();
            }

            foreach (var share in foreignShares)
            {
               share.Dispose();
            }
         }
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
   public async Task CredentialFileRootKeyProviderRejectsOversizedFiles()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-bigcred-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var bigFile = Path.Combine(dir, "oversized.key");

      try
      {
         var validKey = new byte[32];
         RandomNumberGenerator.Fill(validKey);
         var padded = new string(' ', 8192) + Convert.ToBase64String(validKey);
         await File.WriteAllTextAsync(bigFile, padded);
         var provider = new CredentialFileRootKeyProvider(bigFile);
         var result = await provider.LoadRootKeyAsync();

         await Assert.That(result.Failed).IsTrue();
         await Assert.That(result.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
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
   public async Task SealedFileVaultAuditsAllSealedRejectionsAndPreservesMinimumGenerationOnOverwrite()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-sealed-audit-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "audit.bskv");

      try
      {
         var audit = new RecordingAuditSink();
         using var vault = new SealedFileVault(new SealedFileVaultOptions
         {
            FilePath = path,
            PassphraseIterations = 1_000,
            MinimumExpectedGeneration = 10,
            AuditSink = audit
         });

         var keyDest = new byte[32];

         await Assert.That((await vault.DeleteAsync("s/a")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That((await vault.UndeleteAsync("s/a")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That((await vault.DestroyAsync("s/a")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That((await vault.GetMetadataAsync("s/a")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That((await vault.GetVersionsAsync("s/a")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That((await vault.ListNamesAsync("s/")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That(vault.KeyRing.CreateKey("k/a").Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That(vault.KeyRing.RotateKey("k/a").Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That(vault.KeyRing.RevokeKey("k/a", 1).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That(vault.KeyRing.ExportPrimaryKey("k/a", KeyPurpose.EnvelopeEncryption, keyDest).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That(vault.KeyRing.ExportKeyVersion("k/a", 1, KeyPurpose.EnvelopeEncryption, keyDest).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);
         await Assert.That(vault.KeyRing.GetPrimaryKeyInfo("k/a").Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);

         var sealedAudits = audit.Snapshot().Where(static e => e.Action == SecretAuditAction.AccessDenied && e.ErrorCode == SecretErrorCode.VaultSealed).ToList();
         await Assert.That(sealedAudits.Count).IsEqualTo(12);

         await Assert.That(vault.InitializeWithPassphrase("strong-pass", overwriteExisting: true).IsSuccess).IsTrue();
         await Assert.That(vault.Generation).IsEqualTo(10ul);
         vault.Seal();

         using var reopened = new SealedFileVault(new SealedFileVaultOptions
         {
            FilePath = path,
            MinimumExpectedGeneration = 10
         });

         await Assert.That(reopened.UnsealWithPassphrase("strong-pass").IsSuccess).IsTrue();
         await Assert.That(reopened.Generation).IsEqualTo(10ul);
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
   public async Task SealedFileVaultConstructorValidatesOptionsAndCapsAcceptedHeaderIterations()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-opts-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "opts.bskv");

      try
      {
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = path, TimeProvider = null! })).Throws<ArgumentNullException>();
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = path, AuditSink = null! })).Throws<ArgumentNullException>();
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = path, MaxFailedUnsealAttempts = -1 })).Throws<ArgumentOutOfRangeException>();
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = path, MaxFailedUnsealAttempts = 3, UnsealLockoutDuration = TimeSpan.Zero })).Throws<ArgumentOutOfRangeException>();
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = path, MaxFailedUnsealAttempts = 3, UnsealLockoutDuration = TimeSpan.FromSeconds(-5) })).Throws<ArgumentOutOfRangeException>();
         await Assert.That(() => new SealedFileVault(new SealedFileVaultOptions { FilePath = path, MaxAcceptedPassphraseIterations = 500 })).Throws<ArgumentOutOfRangeException>();
         await Assert.That(() => KeyDerivation.DeriveKeyFromPassphrase([], new byte[16], 1_000, new byte[32])).Throws<ArgumentException>();

         using (var init = new SealedFileVault(new SealedFileVaultOptions { FilePath = path, PassphraseIterations = 5_000 }))
         {
            await Assert.That(init.InitializeWithPassphrase("pass-ok").IsSuccess).IsTrue();
         }

         using (var strict = new SealedFileVault(new SealedFileVaultOptions { FilePath = path, PassphraseIterations = 1_000, MaxAcceptedPassphraseIterations = 2_000 }))
         {
            var tooHigh = strict.UnsealWithPassphrase("pass-ok");
            await Assert.That(tooHigh.Failed).IsTrue();
            await Assert.That(tooHigh.Error.Code).IsEqualTo(SecretErrorCode.CorruptedData);
         }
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
   public async Task SealedFileVaultRolledBackPersistenceFailureEmitsZeroFalsePositiveSuccessAudits()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-rollback-audit-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "vault.bskv");

      try
      {
         var audit = new RecordingAuditSink();
         using var vault = new SealedFileVault(new SealedFileVaultOptions
         {
            FilePath = path,
            PassphraseIterations = 1_000,
            AuditSink = audit
         });

         await Assert.That(vault.InitializeWithPassphrase("pass-1").IsSuccess).IsTrue();
         await Assert.That((await vault.SetUtf8Async("ok/secret", "v1")).IsSuccess).IsTrue();

         using (var exclusiveLock = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
         {
            var failedWrite = await vault.SetUtf8Async("rolled-back/secret", "v2");
            await Assert.That(failedWrite.Failed).IsTrue();
            await Assert.That(failedWrite.Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);

            var failedKey = vault.KeyRing.CreateKey("rolled-back-key");
            await Assert.That(failedKey.Failed).IsTrue();
            await Assert.That(failedKey.Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
         }

         var events = audit.Snapshot();
         await Assert.That(events.Any(static e => e.Target == "rolled-back/secret" && e.Succeeded)).IsFalse();
         await Assert.That(events.Any(static e => e.Target == "rolled-back-key" && e.Succeeded)).IsFalse();
         await Assert.That((await vault.GetAsync("rolled-back/secret")).Error.Code).IsEqualTo(SecretErrorCode.NotFound);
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
   public async Task ShamirStagingRejectsForgedShareCommitmentAndMasterKeyVerifiesAlreadyUnsealedCredential()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-shamir-commit-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var shamirPath = Path.Combine(dir, "shamir.bskv");
      var mkPath = Path.Combine(dir, "mk.bskv");
      SecretLease[]? realShares = null;

      try
      {
         using (var init = new SealedFileVault(new SealedFileVaultOptions { FilePath = shamirPath }))
         {
            realShares = init.InitializeWithShamir(5, 3).Success!;
         }

         var forgedBytes = realShares[1].AsSpan().ToArray();
         forgedBytes[^1] ^= 0xFF;
         using var forgedShare = SecretLease.CopyFrom(forgedBytes);

         using (var reopened = new SealedFileVault(new SealedFileVaultOptions { FilePath = shamirPath, MaxFailedUnsealAttempts = 2 }))
         {
            await Assert.That(reopened.SubmitUnsealShare(realShares[0]).Success.SubmittedShares).IsEqualTo(1);
            var forgedRes = reopened.SubmitUnsealShare(forgedShare);
            await Assert.That(forgedRes.Failed).IsTrue();
            await Assert.That(forgedRes.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

            await Assert.That(reopened.SubmitUnsealShare(realShares[1]).Success.SubmittedShares).IsEqualTo(2);
            await Assert.That(reopened.SubmitUnsealShare(realShares[2]).Success.IsUnsealed).IsTrue();
         }

         var masterKey = new byte[32];
         var wrongKey = new byte[32];
         RandomNumberGenerator.Fill(masterKey);
         RandomNumberGenerator.Fill(wrongKey);

         using (var mkVault = new SealedFileVault(new SealedFileVaultOptions { FilePath = mkPath, MaxFailedUnsealAttempts = 1 }))
         {
            await Assert.That(mkVault.InitializeWithMasterKey(masterKey).IsSuccess).IsTrue();
            await Assert.That(mkVault.UnsealWithMasterKey(wrongKey).Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(mkVault.UnsealWithMasterKey(masterKey).IsSuccess).IsTrue();
            await Assert.That(mkVault.IsSealed).IsFalse();
         }
      }
      finally
      {
         if (realShares is not null)
         {
            foreach (var s in realShares)
            {
               s.Dispose();
            }
         }

         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }

   [Test]
   public async Task EnvironmentRootKeyProviderRejectsRaw32CharAsciiAndCredentialFileRejectsPaddedRawBytes()
   {
      var dir = Path.Combine(Path.GetTempPath(), $"bsk-strict-root-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var envName = $"BSK_STRICT_ENV_{Guid.NewGuid():N}";

      try
      {
         Environment.SetEnvironmentVariable(envName, "not-base64-just-32-ascii-chars!!");
         var envProvider = new EnvironmentRootKeyProvider(envName, scrubAfterRead: false);
         var envRes = await envProvider.LoadRootKeyAsync();
         await Assert.That(envRes.Failed).IsTrue();
         await Assert.That(envRes.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);

         var paddedRawPath = Path.Combine(dir, "padded-raw.key");
         var paddedBytes = new byte[33];
         RandomNumberGenerator.Fill(paddedBytes);
         paddedBytes[32] = (byte)'\n';
         await File.WriteAllBytesAsync(paddedRawPath, paddedBytes);

         var fileRes = await new CredentialFileRootKeyProvider(paddedRawPath).LoadRootKeyAsync();
         await Assert.That(fileRes.Failed).IsTrue();
         await Assert.That(fileRes.Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
      }
      finally
      {
         Environment.SetEnvironmentVariable(envName, null);

         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }
   }
}
