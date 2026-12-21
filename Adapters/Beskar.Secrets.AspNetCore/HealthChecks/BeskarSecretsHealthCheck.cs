using System.Globalization;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Beskar.Secrets.AspNetCore.HealthChecks;

/// <summary>
/// ASP.NET Core <see cref="IHealthCheck"/> reporting readiness, seal state, sealing epoch, and replication lag
/// for <see cref="SyncedSecretVault"/>, <see cref="SealedFileVault"/>, or any <see cref="ISecretVault"/>.
/// </summary>
public sealed class BeskarSecretsHealthCheck : IHealthCheck
{
   private readonly ISecretVault _vault;
   private readonly BeskarSecretsHealthCheckOptions _options;

   /// <summary>Initializes a new <see cref="BeskarSecretsHealthCheck"/>.</summary>
   public BeskarSecretsHealthCheck(
      ISecretVault vault,
      BeskarSecretsHealthCheckOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(vault);

      _options = options ?? new BeskarSecretsHealthCheckOptions();
      ArgumentOutOfRangeException.ThrowIfNegative(_options.MaxHealthyReplicationLag);
      ArgumentOutOfRangeException.ThrowIfLessThan(_options.MaxDegradedReplicationLag, _options.MaxHealthyReplicationLag);

      _vault = vault;
   }

   /// <inheritdoc />
   public async Task<HealthCheckResult> CheckHealthAsync(
      HealthCheckContext context,
      CancellationToken cancellationToken = default)
   {
      if (_vault is SyncedSecretVault synced)
      {
         try
         {
            var health = await synced.GetHealthAsync(cancellationToken).ConfigureAwait(false);
            var data = new Dictionary<string, object>(StringComparer.Ordinal)
            {
               ["node_id"] = health.NodeId,
               ["local_revision"] = health.LocalRevision,
               ["store_revision"] = health.StoreRevision,
               ["replication_lag"] = health.ReplicationLag,
               ["sealing_epoch"] = health.CurrentSealingEpoch,
               ["active_secrets"] = health.ActiveSecretCount,
               ["key_versions"] = health.KeyVersionCount
            };

            if (!health.IsHealthy)
            {
               return HealthCheckResult.Unhealthy("SyncedSecretVault is not started or has been disposed.", data: data);
            }

            if (health.ReplicationLag > _options.MaxDegradedReplicationLag)
            {
               return HealthCheckResult.Unhealthy(
                  $"SyncedSecretVault replication lag ({health.ReplicationLag.ToString(CultureInfo.InvariantCulture)}) exceeds critical threshold.",
                  data: data);
            }

            if (health.ReplicationLag > _options.MaxHealthyReplicationLag)
            {
               return HealthCheckResult.Degraded(
                  $"SyncedSecretVault replication lag is {health.ReplicationLag.ToString(CultureInfo.InvariantCulture)} revisions.",
                  data: data);
            }

            return HealthCheckResult.Healthy("SyncedSecretVault is synchronized and healthy.", data);
         }
         catch (ObjectDisposedException)
         {
            return HealthCheckResult.Unhealthy("SyncedSecretVault has been disposed.");
         }
         catch (Exception ex) when (ex is not OperationCanceledException)
         {
            return HealthCheckResult.Unhealthy($"SyncedSecretVault health probe failed: {ex.Message}", ex);
         }
      }

      if (_vault is SealedFileVault sealedVault)
      {
         var data = new Dictionary<string, object>(StringComparer.Ordinal)
         {
            ["is_sealed"] = sealedVault.IsSealed,
            ["generation"] = sealedVault.Generation
         };

         return sealedVault.IsSealed
            ? HealthCheckResult.Unhealthy("SealedFileVault is currently sealed.", data: data)
            : HealthCheckResult.Healthy("SealedFileVault is unsealed and healthy.", data);
      }

      try
      {
         var listResult = await _vault.ListNamesAsync(prefix: null, cancellationToken).ConfigureAwait(false);

         if (listResult.Failed)
         {
            return HealthCheckResult.Unhealthy($"Vault probe failed: {listResult.Error}");
         }

         return HealthCheckResult.Healthy(
            "Secret vault is accessible.",
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
               ["active_secrets"] = listResult.Success!.Count
            });
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return HealthCheckResult.Unhealthy($"Vault probe threw an exception: {ex.Message}", ex);
      }
   }
}
