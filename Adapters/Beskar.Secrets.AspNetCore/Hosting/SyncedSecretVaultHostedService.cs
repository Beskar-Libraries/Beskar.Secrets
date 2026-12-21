using Beskar.Secrets.Synced.Vault;
using Microsoft.Extensions.Hosting;

namespace Beskar.Secrets.AspNetCore.Hosting;

/// <summary>
/// <see cref="IHostedService"/> that starts a <see cref="SyncedSecretVault"/> (initializing schema, subscribing to
/// invalidations, and hydrating L1 RAM) before the web server accepts traffic, and optionally disposes it on shutdown.
/// </summary>
public sealed class SyncedSecretVaultHostedService : IHostedService
{
   private readonly SyncedSecretVault _vault;
   private readonly bool _disposeOnStop;

   /// <summary>Initializes a new <see cref="SyncedSecretVaultHostedService"/>.</summary>
   public SyncedSecretVaultHostedService(SyncedSecretVault vault, bool disposeOnStop = true)
   {
      ArgumentNullException.ThrowIfNull(vault);

      _vault = vault;
      _disposeOnStop = disposeOnStop;
   }

   /// <inheritdoc />
   public async Task StartAsync(CancellationToken cancellationToken)
   {
      var result = await _vault.StartAsync(cancellationToken).ConfigureAwait(false);

      if (result.Failed)
      {
         throw new InvalidOperationException($"Failed to start SyncedSecretVault: {result.Error}");
      }
   }

   /// <inheritdoc />
   public async Task StopAsync(CancellationToken cancellationToken)
   {
      if (_disposeOnStop)
      {
         await _vault.DisposeAsync().ConfigureAwait(false);
      }
   }
}
