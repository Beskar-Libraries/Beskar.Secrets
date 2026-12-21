using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Tests.Support;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Tests;

public sealed class SealedFileVaultTests
{
   [Test]
   public async Task PassphraseAndShamirVaultsSupportSealUnsealLockoutAntiRollbackAndOverwriteGuard()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-sealed-test-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
         var filePath = Path.Combine(tempDir, "app.bskv");
         var options = new SealedFileVaultOptions
         {
            FilePath = filePath,
            PassphraseIterations = 1_000,
            MaxFailedUnsealAttempts = 2,
            UnsealLockoutDuration = TimeSpan.FromMinutes(5),
            TimeProvider = clock
         };

         byte[] staleGenerationBytes;

         using (var vault = new SealedFileVault(options))
         {
            await Assert.That(vault.InitializeWithPassphrase("prod-pass").IsSuccess).IsTrue();
            await Assert.That((await vault.SetUtf8Async("db/pass", "v1")).IsSuccess).IsTrue();
            staleGenerationBytes = await File.ReadAllBytesAsync(filePath);

            await Assert.That((await vault.SetUtf8Async("db/pass", "v2")).IsSuccess).IsTrue();
            await Assert.That(vault.Generation).IsGreaterThan(2UL);
            vault.Seal();

            await Assert.That((await vault.GetAsync("db/pass")).Error.Code).IsEqualTo(SecretErrorCode.VaultSealed);

            await Assert.That(vault.UnsealWithPassphrase("wrong-1").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(vault.UnsealWithPassphrase("wrong-2").Error.Code).IsEqualTo(SecretErrorCode.InvalidUnsealKey);
            await Assert.That(vault.UnsealWithPassphrase("prod-pass").Error.Code).IsEqualTo(SecretErrorCode.VaultLockedOut);

            clock.Advance(TimeSpan.FromMinutes(6));

            await File.WriteAllBytesAsync(filePath, staleGenerationBytes);
            await Assert.That(vault.UnsealWithPassphrase("prod-pass").Error.Code).IsEqualTo(SecretErrorCode.RollbackDetected);

            var backupPath = vault.BackupFilePath;
            File.Copy(backupPath, filePath, overwrite: true);
            await Assert.That(vault.UnsealWithPassphrase("prod-pass").Error.Code).IsEqualTo(SecretErrorCode.RollbackDetected);
         }

         var shamirPath = Path.Combine(tempDir, "shamir.bskv");
         var shamirOptions = new SealedFileVaultOptions { FilePath = shamirPath, PassphraseIterations = 1_000, TimeProvider = clock };
         SecretLease[] shares;

         using (var shamirVault = new SealedFileVault(shamirOptions))
         {
            shares = shamirVault.InitializeWithShamir(totalShares: 3, threshold: 2).Success!;
            await shamirVault.SetUtf8Async("core/secret", "shamir-protected");
            shamirVault.Seal();
         }

         try
         {
            using var reopened = new SealedFileVault(shamirOptions);
            await Assert.That(reopened.InitializeWithPassphrase("overwrite-attempt").Error.Code).IsEqualTo(SecretErrorCode.OperationGuarded);

            var p1 = reopened.SubmitUnsealShare(shares[0]).Success;
            await Assert.That(p1.IsUnsealed).IsFalse();
            await Assert.That(p1.SubmittedShares).IsEqualTo(1);

            var p2 = reopened.SubmitUnsealShare(shares[2]).Success;
            await Assert.That(p2.IsUnsealed).IsTrue();

            using var read = (await reopened.GetAsync("core/secret")).Success!;
            await Assert.That(read.Lease.ExposeUtf8String()).IsEqualTo("shamir-protected");
         }
         finally
         {
            for (var i = 0; i < shares.Length; i++)
            {
               shares[i].Dispose();
            }
         }
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task SealedFileVaultRollsBackMemoryAndPreservesBackupOnPersistenceFailure()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-rollback-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
         var filePath = Path.Combine(tempDir, "durable.bskv");
         var options = new SealedFileVaultOptions
         {
            FilePath = filePath,
            PassphraseIterations = 1_000,
            TimeProvider = clock
         };

         var observer = new RecordingChangeObserver();
         byte[] v1Envelope;

         using (var vault = new SealedFileVault(options))
         {
            using var sub = vault.Subscribe(observer);

            await Assert.That(vault.InitializeWithPassphrase("original-pass").IsSuccess).IsTrue();
            await Assert.That((await vault.SetUtf8Async("db/pass", "v1-secret")).IsSuccess).IsTrue();
            await Assert.That(vault.KeyRing.CreateKey("pii", CipherAlgorithm.Aes256Gcm).IsSuccess).IsTrue();

            var protector = new EnvelopeProtector(vault.KeyRing, clock);
            v1Envelope = protector.EncryptToArray("pii", "encrypted-customer-row"u8).Success!;

            await Assert.That((await vault.SetUtf8Async("db/pass", "v2-secret")).IsSuccess).IsTrue();
            await Assert.That(File.Exists(vault.BackupFilePath)).IsTrue();

            var eventsBefore = observer.Snapshot().Count;
            var genBefore = vault.Generation;

            if (OperatingSystem.IsWindows())
            {
               using (var blocker = new FileStream(filePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
               {
                  await Assert.That((await vault.SetUtf8Async("db/pass", "phantom-v3")).Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
                  await Assert.That((await vault.DeleteAsync("db/pass")).Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
                  await Assert.That(vault.KeyRing.CreateKey("phantom-key").Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
                  await Assert.That(vault.RotatePassphrase("phantom-pass").Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
                  await Assert.That(vault.RotateVaultMasterKey().Error.Code).IsEqualTo(SecretErrorCode.StorageFailure);
               }

               using var stillV2 = (await vault.GetAsync("db/pass")).Success!;
               await Assert.That(stillV2.Lease.ExposeUtf8String()).IsEqualTo("v2-secret");
               await Assert.That(vault.KeyRing.GetPrimaryKeyInfo("phantom-key").Error.Code).IsEqualTo(SecretErrorCode.KeyNotFound);
               await Assert.That(vault.Generation).IsEqualTo(genBefore);
               await Assert.That(observer.Snapshot().Count).IsEqualTo(eventsBefore);
            }

            await Assert.That(vault.RotatePassphrase("recovered-pass").IsSuccess).IsTrue();
            await Assert.That(vault.RotateVaultMasterKey().IsSuccess).IsTrue();
            vault.Seal();
         }

         using var reopened = new SealedFileVault(options);
         await Assert.That(reopened.UnsealWithPassphrase("recovered-pass").IsSuccess).IsTrue();

         using var readSecret = (await reopened.GetAsync("db/pass")).Success!;
         var reopenedProtector = new EnvelopeProtector(reopened.KeyRing, clock);
         using var decrypted = reopenedProtector.DecryptToLease(v1Envelope).Success!;

         await Assert.That(readSecret.Lease.ExposeUtf8String()).IsEqualTo("v2-secret");
         await Assert.That(decrypted.ExposeUtf8String()).IsEqualTo("encrypted-customer-row");
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task CredentialFileAndEnvironmentRootKeyProvidersLoadAndValidate32ByteKeys()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-root-prov-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);
      var envName = $"BESKAR_TEST_KEY_{Guid.NewGuid():N}";

      try
      {
         using var key = SecretLease.CreateRandom(32);
         var rawPath = Path.Combine(tempDir, "root.bin");
         await File.WriteAllBytesAsync(rawPath, key.AsSpan().ToArray());

         var fileProvider = new CredentialFileRootKeyProvider(rawPath);
         using var loadedFromFile = (await fileProvider.LoadRootKeyAsync()).Success!;
         await Assert.That(loadedFromFile.FixedTimeEquals(key)).IsTrue();

         Environment.SetEnvironmentVariable(envName, Convert.ToBase64String(key.AsSpan()));
         var envProvider = new EnvironmentRootKeyProvider(envName);
         using var loadedFromEnv = (await envProvider.LoadRootKeyAsync()).Success!;
         await Assert.That(loadedFromEnv.FixedTimeEquals(key)).IsTrue();
      }
      finally
      {
         Environment.SetEnvironmentVariable(envName, null);

         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }
}
