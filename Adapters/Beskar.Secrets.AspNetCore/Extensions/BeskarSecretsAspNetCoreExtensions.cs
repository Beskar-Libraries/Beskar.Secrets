using Beskar.Secrets.AspNetCore.Configuration;
using Beskar.Secrets.AspNetCore.HealthChecks;
using Beskar.Secrets.AspNetCore.Hosting;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Extensions;
using Beskar.Secrets.Synced.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Beskar.Secrets.AspNetCore.Extensions;

/// <summary>
/// ASP.NET Core dependency injection, hosted lifecycle, configuration, and health-check registration extensions
/// for <c>Beskar.Secrets</c>.
/// </summary>
public static class BeskarSecretsAspNetCoreExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Registers a <see cref="SyncedSecretVault"/>, core cryptographic protectors, and <see cref="SyncedSecretVaultHostedService"/>
      /// for automatic startup hydration and graceful shutdown disposal.
      /// </summary>
      public IServiceCollection AddBeskarSecretsSynced(
         SyncedSecretVault syncedVault,
         ISecretAuditSink? auditSink = null,
         TimeProvider? timeProvider = null,
         bool disposeOnStop = true)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentNullException.ThrowIfNull(syncedVault);

         services.AddSingleton(syncedVault);
         services.AddBeskarSecrets(syncedVault, syncedVault.KeyRing, auditSink, timeProvider);
         services.AddHostedService(sp => new SyncedSecretVaultHostedService(
            sp.GetRequiredService<SyncedSecretVault>(),
            disposeOnStop));

         return services;
      }
   }

   extension(IHealthChecksBuilder builder)
   {
      /// <summary>Adds <see cref="BeskarSecretsHealthCheck"/> to ASP.NET Core health checks.</summary>
      public IHealthChecksBuilder AddBeskarSecrets(
         string name = "beskar-secrets",
         BeskarSecretsHealthCheckOptions? options = null,
         HealthStatus? failureStatus = null,
         IEnumerable<string>? tags = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentException.ThrowIfNullOrWhiteSpace(name);

         return builder.Add(new HealthCheckRegistration(
            name,
            sp => new BeskarSecretsHealthCheck(sp.GetRequiredService<ISecretVault>(), options),
            failureStatus,
            tags));
      }
   }

   extension(IConfigurationBuilder builder)
   {
      /// <summary>Adds a live-reloading <see cref="BeskarSecretsConfigurationSource"/> backed by <paramref name="vault"/>.</summary>
      public IConfigurationBuilder AddBeskarSecrets(
         ISecretVault vault,
         string? prefix = null,
         bool stripPrefix = false,
         bool reloadOnChange = true)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(vault);

         return builder.Add(new BeskarSecretsConfigurationSource
         {
            Vault = vault,
            Prefix = prefix,
            StripPrefix = stripPrefix,
            ReloadOnChange = reloadOnChange
         });
      }
   }
}
