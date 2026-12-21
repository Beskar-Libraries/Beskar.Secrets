using System.Security.Cryptography;
using Beskar.Secrets.AspNetCore.Extensions;
using Beskar.Secrets.AspNetCore.Hosting;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.AspNetCore.Tests;

public sealed class AspNetCoreIntegrationTests
{
   [Test]
   [Arguments(true)]
   [Arguments(false)]
   public async Task AddBeskarSecretsSyncedPassesStrictDiValidationAndRespectsDisposeOnStop(bool disposeOnStop)
   {
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var epochs = new EpochSealingKeyRing(key, 1);
      var store = new InMemorySecretBackingStore();
      var syncedVault = new SyncedSecretVault(store, epochs);

      var services = new ServiceCollection();
      services.AddBeskarSecretsSynced(syncedVault, disposeOnStop: disposeOnStop);

      using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      await Assert.That(provider.GetRequiredService<SyncedSecretVault>()).IsSameReferenceAs(syncedVault);
      await Assert.That(provider.GetRequiredService<ISecretVault>()).IsSameReferenceAs(syncedVault);
      await Assert.That(provider.GetRequiredService<IKeyRing>()).IsSameReferenceAs(syncedVault.KeyRing);
      await Assert.That(provider.GetRequiredService<EnvelopeProtector>()).IsNotNull();
      await Assert.That(provider.GetRequiredService<ChunkedStreamProtector>()).IsNotNull();
      await Assert.That(provider.GetRequiredService<MacProtector>()).IsNotNull();

      var hosted = provider.GetServices<IHostedService>().OfType<SyncedSecretVaultHostedService>().Single();
      await Assert.That(syncedVault.IsStarted).IsFalse();

      await hosted.StartAsync(CancellationToken.None);
      await Assert.That(syncedVault.IsStarted).IsTrue();
      await Assert.That((await syncedVault.SetUtf8Async("app/key", "val-1")).IsSuccess).IsTrue();

      await hosted.StopAsync(CancellationToken.None);

      if (disposeOnStop)
      {
         await Assert.That(async () => await syncedVault.GetAsync("app/key")).Throws<ObjectDisposedException>();
      }
      else
      {
         using var stillOpen = (await syncedVault.GetAsync("app/key")).Success!;
         await Assert.That(stillOpen.Lease.ExposeUtf8String()).IsEqualTo("val-1");
         await syncedVault.DisposeAsync();
      }
   }

   [Test]
   public async Task AspNetCoreExtensionAndHostedServiceGuardsRejectNullArguments()
   {
      var services = new ServiceCollection();
      await Assert.That(() => ((IServiceCollection)null!).AddBeskarSecretsSynced(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => services.AddBeskarSecretsSynced(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new SyncedSecretVaultHostedService(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => services.AddHealthChecks().AddBeskarSecrets(name: "")).Throws<ArgumentException>();
      await Assert.That(() => services.AddHealthChecks().AddBeskarSecrets(name: "   ")).Throws<ArgumentException>();
   }
}
