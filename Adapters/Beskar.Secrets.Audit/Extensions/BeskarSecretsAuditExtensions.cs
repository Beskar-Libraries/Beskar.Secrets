using Beskar.Audit.Contracts.Interfaces;
using Beskar.Secrets.Audit.Options;
using Beskar.Secrets.Audit.Sinks;
using Beskar.Secrets.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Secrets.Audit.Extensions;

/// <summary>
/// Dependency injection registration extensions wiring <c>Beskar.Secrets</c> auditing into <c>Beskar.Audit</c>.
/// </summary>
public static class BeskarSecretsAuditExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Registers <see cref="BeskarSecretsAuditSink"/> as the active <see cref="ISecretAuditSink"/>,
      /// forwarding secret accesses, rotations, denials, unseals, compactions, and guard events into
      /// the container's <see cref="IAuditRecorder"/>.
      /// </summary>
      public IServiceCollection AddBeskarSecretsAudit(Action<SecretAuditOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(services);

         var options = new SecretAuditOptions();
         configure?.Invoke(options);

         services.Replace(ServiceDescriptor.Singleton(options));
         services.Replace(ServiceDescriptor.Singleton(sp => new BeskarSecretsAuditSink(
            sp.GetRequiredService<IAuditRecorder>(),
            options)));
         services.Replace(ServiceDescriptor.Singleton<ISecretAuditSink>(
            sp => sp.GetRequiredService<BeskarSecretsAuditSink>()));

         return services;
      }
   }
}
