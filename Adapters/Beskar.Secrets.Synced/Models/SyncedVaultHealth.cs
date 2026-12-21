namespace Beskar.Secrets.Synced.Models;

/// <summary>
/// Operational health and replication-lag diagnostics snapshot for a stateless <see cref="Vault.SyncedSecretVault"/> node.
/// </summary>
/// <param name="NodeId">Logical node identifier.</param>
/// <param name="LocalRevision">Highest backing-log revision applied to this node's local L1 cache.</param>
/// <param name="StoreRevision">Highest committed revision currently in the backing store.</param>
/// <param name="ReplicationLag">Non-negative revision lag between the backing store and local cache.</param>
/// <param name="CurrentSealingEpoch">Currently active sealing key epoch on this node.</param>
/// <param name="ActiveSecretCount">Number of active, non-deleted, non-expired secrets cached locally.</param>
/// <param name="KeyVersionCount">Total number of key versions cached in the local key ring.</param>
/// <param name="IsHealthy">Whether this node is started and not disposed.</param>
public readonly record struct SyncedVaultHealth(
   string NodeId,
   long LocalRevision,
   long StoreRevision,
   long ReplicationLag,
   uint CurrentSealingEpoch,
   int ActiveSecretCount,
   int KeyVersionCount,
   bool IsHealthy);
