using Beskar.Secrets.AspNetCore.Extensions;
using Beskar.Secrets.AspNetCore.HealthChecks;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;

namespace Beskar.Secrets.AspNetCore.Tests;

public sealed class AspNetCoreIntegrationTests
{
   [Test]
   public async Task DiRegistrationHostedServiceHealthCheckAndLiveConfigurationReloadWorkEndToEnd()
   {
      var store = new InMemorySecretBackingStore();
      using var rootKey = SecretLease.CreateRandom(32);
      using var ring1 = new EpochSealingKeyRing(rootKey.AsSpan());
      using var ring2 = new EpochSealingKeyRing(rootKey.AsSpan());

      await using var syncedVault = new SyncedSecretVault(store, ring1, options: new SyncedSecretVaultOptions { NodeId = "web-01" });

      var services = new ServiceCollection();
      services.AddLogging();
      services.AddBeskarSecretsSynced(syncedVault, disposeOnStop: false);
      services.AddHealthChecks().AddBeskarSecrets(
         options: new BeskarSecretsHealthCheckOptions { MaxHealthyReplicationLag = 0, MaxDegradedReplicationLag = 2 });

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var healthService = provider.GetRequiredService<HealthCheckService>();
      var beforeStartReport = await healthService.CheckHealthAsync();
      await Assert.That(beforeStartReport.Status).IsEqualTo(HealthStatus.Unhealthy);

      var hostedServices = provider.GetServices<IHostedService>().ToList();

      for (var i = 0; i < hostedServices.Count; i++)
      {
         await hostedServices[i].StartAsync(CancellationToken.None);
      }

      var vault = provider.GetRequiredService<ISecretVault>();
      var envelope = provider.GetRequiredService<EnvelopeProtector>();

      await vault.SetUtf8Async("app/database/password", "pg_v1");
      await vault.SetUtf8Async("other/ignored", "skip");
      await syncedVault.CreateKeyAsync("cookies");

      var healthyReport = await healthService.CheckHealthAsync();
      await Assert.That(healthyReport.Status).IsEqualTo(HealthStatus.Healthy);

      var config = new ConfigurationBuilder()
         .AddBeskarSecrets(vault, prefix: "app/", stripPrefix: true, reloadOnChange: true)
         .Build();

      var reloadSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      using var changeSub = config.GetReloadToken().RegisterChangeCallback(
         static state => ((TaskCompletionSource)state!).TrySetResult(),
         reloadSignal);

      await Assert.That(config["database:password"]).IsEqualTo("pg_v1");
      await Assert.That(config["other:ignored"]).IsNull();

      await vault.SetUtf8Async("app/database/password", "pg_v2");
      await reloadSignal.Task.WaitAsync(TimeSpan.FromSeconds(2));
      await Assert.That(config["database:password"]).IsEqualTo("pg_v2");

      await using (var remoteWriter = new SyncedSecretVault(store, ring2, options: new SyncedSecretVaultOptions { NodeId = "remote" }))
      {
         await remoteWriter.StartAsync();
         await remoteWriter.SetUtf8Async("lag/1", "a");
         var degradedReport = await healthService.CheckHealthAsync();
         await Assert.That(degradedReport.Status).IsEqualTo(HealthStatus.Degraded);

         await remoteWriter.SetUtf8Async("lag/2", "b");
         await remoteWriter.SetUtf8Async("lag/3", "c");
         var unhealthyLagReport = await healthService.CheckHealthAsync();
         await Assert.That(unhealthyLagReport.Status).IsEqualTo(HealthStatus.Unhealthy);
      }

      var sealedBytes = envelope.EncryptToArray("cookies", "sid=123"u8).Success!;
      using var opened = envelope.DecryptToLease(sealedBytes).Success!;
      await Assert.That(opened.ExposeUtf8String()).IsEqualTo("sid=123");

      for (var i = hostedServices.Count - 1; i >= 0; i--)
      {
         await hostedServices[i].StopAsync(CancellationToken.None);
      }

      await Assert.That(syncedVault.IsStarted).IsTrue();
   }

   [Test]
   public async Task HealthCheckReportsSealedAndUnsealedFileVaultAndDisposedSyncedVault()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-hc-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var vaultPath = Path.Combine(tempDir, "hc.bskv");
         using var fileVault = new SealedFileVault(new SealedFileVaultOptions { FilePath = vaultPath, PassphraseIterations = 1_000 });
         var check = new BeskarSecretsHealthCheck(fileVault);

         var sealedRes = await check.CheckHealthAsync(new HealthCheckContext());
         await Assert.That(sealedRes.Status).IsEqualTo(HealthStatus.Unhealthy);

         fileVault.InitializeWithPassphrase("hc-pass");
         var unsealedRes = await check.CheckHealthAsync(new HealthCheckContext());
         await Assert.That(unsealedRes.Status).IsEqualTo(HealthStatus.Healthy);
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }

      using var key = SecretLease.CreateRandom(32);
      using var ring = new EpochSealingKeyRing(key.AsSpan());
      var disposedSynced = new SyncedSecretVault(new InMemorySecretBackingStore(), ring);
      await disposedSynced.DisposeAsync();

      var disposedCheck = new BeskarSecretsHealthCheck(disposedSynced);
      var disposedRes = await disposedCheck.CheckHealthAsync(new HealthCheckContext());
      await Assert.That(disposedRes.Status).IsEqualTo(HealthStatus.Unhealthy);
   }
}
