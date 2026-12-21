using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Diagnostics;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Secrets.Extensions;

/// <summary>
/// Core dependency injection registration extensions for <c>Beskar.Secrets</c> usable in any .NET host
/// without requiring ASP.NET Core.
/// </summary>
public static class BeskarSecretsServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Registers an existing <see cref="ISecretVault"/>, <see cref="IKeyRing"/>, and the core cryptographic
      /// protectors (<see cref="EnvelopeProtector"/>, <see cref="ChunkedStreamProtector"/>, <see cref="MacProtector"/>)
      /// as singletons in the DI container.
      /// </summary>
      public IServiceCollection AddBeskarSecrets(
         ISecretVault vault,
         IKeyRing keyRing,
         ISecretAuditSink? auditSink = null,
         TimeProvider? timeProvider = null)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentNullException.ThrowIfNull(vault);
         ArgumentNullException.ThrowIfNull(keyRing);

         if (auditSink is not null)
         {
            services.Replace(ServiceDescriptor.Singleton(auditSink));
         }
         else
         {
            services.TryAddSingleton<ISecretAuditSink>(NullSecretAuditSink.Instance);
         }

         if (timeProvider is not null)
         {
            services.Replace(ServiceDescriptor.Singleton(timeProvider));
         }
         else
         {
            services.TryAddSingleton(TimeProvider.System);
         }

         services.AddSingleton(vault);
         services.AddSingleton(keyRing);

         services.AddSingleton(sp => new EnvelopeProtector(
            sp.GetRequiredService<IKeyRing>(),
            timeProvider ?? sp.GetService<TimeProvider>() ?? TimeProvider.System,
            auditSink ?? sp.GetService<ISecretAuditSink>() ?? NullSecretAuditSink.Instance));

         services.AddSingleton(sp => new ChunkedStreamProtector(sp.GetRequiredService<IKeyRing>()));
         services.AddSingleton(sp => new MacProtector(sp.GetRequiredService<IKeyRing>()));

         return services;
      }

      /// <summary>Registers a <see cref="SealedFileVault"/> as the application's <see cref="ISecretVault"/> and <see cref="IKeyRing"/>.</summary>
      public IServiceCollection AddBeskarSecretsFileVault(
         SealedFileVault fileVault,
         ISecretAuditSink? auditSink = null,
         TimeProvider? timeProvider = null)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentNullException.ThrowIfNull(fileVault);

         services.AddSingleton(fileVault);
         services.AddBeskarSecrets(fileVault, fileVault.KeyRing, auditSink, timeProvider);

         return services;
      }
   }
}
