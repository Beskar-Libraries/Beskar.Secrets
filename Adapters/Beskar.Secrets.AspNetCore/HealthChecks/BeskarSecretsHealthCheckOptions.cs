namespace Beskar.Secrets.AspNetCore.HealthChecks;

/// <summary>
/// Thresholds governing <see cref="BeskarSecretsHealthCheck"/> status transitions.
/// </summary>
public sealed class BeskarSecretsHealthCheckOptions
{
   /// <summary>Gets or sets the maximum acceptable revision lag for a <c>SyncedSecretVault</c> to report <c>Healthy</c>. Defaults to 0.</summary>
   public long MaxHealthyReplicationLag { get; init; }

   /// <summary>Gets or sets the maximum revision lag reported as <c>Degraded</c> before transitioning to <c>Unhealthy</c>. Defaults to 100.</summary>
   public long MaxDegradedReplicationLag { get; init; } = 100;
}
