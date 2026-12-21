using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.AspNetCore.Extensions;
using Beskar.Secrets.AspNetCore.HealthChecks;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.AspNetCore.Tests;

public sealed class BeskarSecretsHealthCheckTests
{
   [Test]
   [Arguments(0L, 0L, 5L, HealthStatus.Healthy)]
   [Arguments(1L, 0L, 5L, HealthStatus.Degraded)]
   [Arguments(5L, 0L, 5L, HealthStatus.Degraded)]
   [Arguments(6L, 0L, 5L, HealthStatus.Unhealthy)]
   [Arguments(3L, 3L, 10L, HealthStatus.Healthy)]
   [Arguments(4L, 3L, 10L, HealthStatus.Degraded)]
   [Arguments(10L, 3L, 10L, HealthStatus.Degraded)]
   [Arguments(11L, 3L, 10L, HealthStatus.Unhealthy)]
   [Arguments(0L, 5L, 5L, HealthStatus.Healthy)]
   [Arguments(5L, 5L, 5L, HealthStatus.Healthy)]
   [Arguments(6L, 5L, 5L, HealthStatus.Unhealthy)]
   public async Task SyncedVaultHealthCheckClassifiesReplicationLagAccurately(
      long lagMutations,
      long maxHealthyLag,
      long maxDegradedLag,
      HealthStatus expectedStatus)
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      var store = new InMemorySecretBackingStore();

      using var writerRing = new EpochSealingKeyRing(key, 1);
      using var readerRing = new EpochSealingKeyRing(key, 1);
      await using var writer = new SyncedSecretVault(store, writerRing);
      await using var reader = new SyncedSecretVault(store, readerRing);

      await writer.StartAsync();
      await reader.StartAsync();

      for (var i = 0; i < lagMutations; i++)
      {
         await writer.SetUtf8Async($"item/{i}", $"v-{i}");
      }

      var check = new BeskarSecretsHealthCheck(reader, new BeskarSecretsHealthCheckOptions
      {
         MaxHealthyReplicationLag = maxHealthyLag,
         MaxDegradedReplicationLag = maxDegradedLag
      });

      var result = await check.CheckHealthAsync(new HealthCheckContext());

      await Assert.That(result.Status).IsEqualTo(expectedStatus);
      await Assert.That((long)result.Data["replication_lag"]).IsEqualTo(lagMutations);
      await Assert.That((long)result.Data["store_revision"]).IsEqualTo(lagMutations);
      await Assert.That((long)result.Data["local_revision"]).IsEqualTo(0L);
      await Assert.That((uint)result.Data["sealing_epoch"]).IsEqualTo(1u);
      await Assert.That(result.Data.ContainsKey("node_id")).IsTrue();
      await Assert.That(result.Data.ContainsKey("active_secrets")).IsTrue();
      await Assert.That(result.Data.ContainsKey("key_versions")).IsTrue();
   }

   [Test]
   public async Task HealthCheckReportsUnstartedDisposedSealedUnsealedGenericAndFailingVaults()
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);
      var synced = new SyncedSecretVault(new InMemorySecretBackingStore(), epochs);
      var syncedCheck = new BeskarSecretsHealthCheck(synced);

      var unstarted = await syncedCheck.CheckHealthAsync(new HealthCheckContext());
      await Assert.That(unstarted.Status).IsEqualTo(HealthStatus.Unhealthy);

      await synced.StartAsync();
      var started = await syncedCheck.CheckHealthAsync(new HealthCheckContext());
      await Assert.That(started.Status).IsEqualTo(HealthStatus.Healthy);

      await synced.DisposeAsync();
      var disposed = await syncedCheck.CheckHealthAsync(new HealthCheckContext());
      await Assert.That(disposed.Status).IsEqualTo(HealthStatus.Unhealthy);

      var dir = Path.Combine(Path.GetTempPath(), $"bsk-hc-{Guid.NewGuid():N}");
      Directory.CreateDirectory(dir);
      var path = Path.Combine(dir, "vault.bskv");

      try
      {
         using var fileVault = new SealedFileVault(new SealedFileVaultOptions { FilePath = path, PassphraseIterations = 1_000 });
         var fileCheck = new BeskarSecretsHealthCheck(fileVault);

         var sealedRes = await fileCheck.CheckHealthAsync(new HealthCheckContext());
         await Assert.That(sealedRes.Status).IsEqualTo(HealthStatus.Unhealthy);
         await Assert.That((bool)sealedRes.Data["is_sealed"]).IsTrue();

         fileVault.InitializeWithPassphrase("hc-pass");
         var unsealedRes = await fileCheck.CheckHealthAsync(new HealthCheckContext());
         await Assert.That(unsealedRes.Status).IsEqualTo(HealthStatus.Healthy);
         await Assert.That((bool)unsealedRes.Data["is_sealed"]).IsFalse();
         await Assert.That((ulong)unsealedRes.Data["generation"]).IsEqualTo(1ul);

         fileVault.Seal();
         var resealedRes = await fileCheck.CheckHealthAsync(new HealthCheckContext());
         await Assert.That(resealedRes.Status).IsEqualTo(HealthStatus.Unhealthy);
      }
      finally
      {
         if (Directory.Exists(dir))
         {
            Directory.Delete(dir, recursive: true);
         }
      }

      using var memVault = new InMemorySecretVault();
      await memVault.SetUtf8Async("a", "1");
      await memVault.SetUtf8Async("b", "2");

      var services = new ServiceCollection();
      using var memRing = new InMemoryKeyRing();
      services.AddBeskarSecrets(memVault, memRing);
      services.AddLogging();
      services.AddHealthChecks().AddBeskarSecrets("custom-secrets", tags: ["ready"]);

      using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
      var healthService = provider.GetRequiredService<HealthCheckService>();
      var report = await healthService.CheckHealthAsync();

      await Assert.That(report.Status).IsEqualTo(HealthStatus.Healthy);
      await Assert.That((int)report.Entries["custom-secrets"].Data["active_secrets"]).IsEqualTo(2);

      var failingCheck = new BeskarSecretsHealthCheck(new FailingListVault());
      var failedReport = await failingCheck.CheckHealthAsync(new HealthCheckContext());
      await Assert.That(failedReport.Status).IsEqualTo(HealthStatus.Unhealthy);
   }

   [Test]
   public async Task HealthCheckReturnsUnhealthyWithoutThrowingWhenBackingStoreThrowsOrIsUninitialized()
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);
      var throwingStore = new FailingRevisionBackingStore();
      await using var synced = new SyncedSecretVault(throwingStore, epochs);
      await synced.StartAsync();

      throwingStore.ThrowOnGetLatest = true;
      var check = new BeskarSecretsHealthCheck(synced);
      var result = await check.CheckHealthAsync(new HealthCheckContext());

      await Assert.That(result.Status).IsEqualTo(HealthStatus.Unhealthy);
   }

   private sealed class FailingRevisionBackingStore : ISecretBackingStore
   {
      private readonly InMemorySecretBackingStore _inner = new();

      public bool ThrowOnGetLatest { get; set; }

      public ValueTask EnsureInitializedAsync(CancellationToken ct = default)
         => _inner.EnsureInitializedAsync(ct);

      public ValueTask<Result<long, SecretError>> AppendMutationAsync(
         SyncedEntityKind entityKind,
         string targetName,
         uint recordVersion,
         uint epoch,
         long createdAtUtcTicks,
         byte[] encryptedPayload,
         bool advancesHeadVersion,
         uint? expectedHeadVersion,
         CancellationToken ct = default)
         => _inner.AppendMutationAsync(entityKind, targetName, recordVersion, epoch, createdAtUtcTicks, encryptedPayload, advancesHeadVersion, expectedHeadVersion, ct);

      public ValueTask<IReadOnlyList<EncryptedBackingRecord>> ReadChangesSinceAsync(long afterRevision, int maxCount, CancellationToken ct = default)
         => _inner.ReadChangesSinceAsync(afterRevision, maxCount, ct);

      public ValueTask<long> GetLatestRevisionAsync(CancellationToken ct = default)
      {
         if (ThrowOnGetLatest)
         {
            throw new IOException("simulated database outage");
         }

         return _inner.GetLatestRevisionAsync(ct);
      }

      public ValueTask<EncryptedBackingSnapshot?> ReadLatestSnapshotAsync(CancellationToken ct = default)
         => _inner.ReadLatestSnapshotAsync(ct);

      public ValueTask<VoidResult<SecretError>> SaveSnapshotAndCompactAsync(long snapshotRevision, uint epoch, long createdAtUtcTicks, byte[] encryptedSnapshot, CancellationToken ct = default)
         => _inner.SaveSnapshotAndCompactAsync(snapshotRevision, epoch, createdAtUtcTicks, encryptedSnapshot, ct);

      public ValueTask<IReadOnlyList<uint>> GetReferencedEpochsAsync(CancellationToken ct = default)
         => _inner.GetReferencedEpochsAsync(ct);
   }

   [Test]
   [Arguments(-1L, 5L)]
   [Arguments(10L, 5L)]
   [Arguments(-5L, -1L)]
   public async Task HealthCheckConstructorRejectsInvalidThresholdConfigurations(long maxHealthy, long maxDegraded)
   {
      using var vault = new InMemorySecretVault();
      await Assert.That(() => new BeskarSecretsHealthCheck(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new BeskarSecretsHealthCheck(vault, new BeskarSecretsHealthCheckOptions
      {
         MaxHealthyReplicationLag = maxHealthy,
         MaxDegradedReplicationLag = maxDegraded
      })).Throws<ArgumentOutOfRangeException>();
   }

   private sealed class FailingListVault : ISecretVault
   {
      public ValueTask<Result<SecretEntry, SecretError>> GetAsync(string name, uint? version = null, CancellationToken ct = default)
         => ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<Result<SecretEntry, SecretError>> GetHistoricalForDecryptionAsync(string name, uint version, CancellationToken ct = default)
         => ValueTask.FromResult<Result<SecretEntry, SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<Result<SecretMetadata, SecretError>> SetAsync(string name, ReadOnlyMemory<byte> value, SecretPutOptions options = default, CancellationToken ct = default)
         => ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<VoidResult<SecretError>> DeleteAsync(string name, CancellationToken ct = default)
         => ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<VoidResult<SecretError>> UndeleteAsync(string name, CancellationToken ct = default)
         => ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<VoidResult<SecretError>> DestroyAsync(string name, uint? version = null, CancellationToken ct = default)
         => ValueTask.FromResult<VoidResult<SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<Result<SecretMetadata, SecretError>> GetMetadataAsync(string name, CancellationToken ct = default)
         => ValueTask.FromResult<Result<SecretMetadata, SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<Result<IReadOnlyList<SecretMetadata>, SecretError>> GetVersionsAsync(string name, CancellationToken ct = default)
         => ValueTask.FromResult<Result<IReadOnlyList<SecretMetadata>, SecretError>>(new(SecretError.StorageFailure("down")));

      public ValueTask<Result<IReadOnlyList<string>, SecretError>> ListNamesAsync(string? prefix = null, CancellationToken ct = default)
         => ValueTask.FromResult<Result<IReadOnlyList<string>, SecretError>>(new(SecretError.StorageFailure("down")));

      public IDisposable Subscribe(ISecretChangeObserver observer) => new DummyDisposable();

      public void Dispose()
      {
      }

      private sealed class DummyDisposable : IDisposable
      {
         public void Dispose()
         {
         }
      }
   }
}
