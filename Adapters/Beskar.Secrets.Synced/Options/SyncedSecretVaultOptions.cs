using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Diagnostics;

namespace Beskar.Secrets.Synced.Options;

/// <summary>
/// Configuration options for <see cref="Vault.SyncedSecretVault"/>.
/// </summary>
public sealed class SyncedSecretVaultOptions
{
   /// <summary>Gets or sets the unique logical identifier for this stateless node (used to suppress self-echo sync triggers).</summary>
   public string NodeId { get; init; } = $"node-{Guid.NewGuid():N}";

   /// <summary>Gets or sets the AEAD cipher used to encrypt backing database log rows. Defaults to <see cref="CipherAlgorithm.Aes256Gcm"/>.</summary>
   public CipherAlgorithm SealingAlgorithm { get; init; } = CipherAlgorithm.Aes256Gcm;

   /// <summary>Gets or sets the maximum number of log records pulled per delta batch during catch-up. Defaults to 256.</summary>
   public int SyncBatchSize { get; init; } = 256;

   /// <summary>Gets or sets the maximum automatic retries on concurrent unconditional write conflicts. Defaults to 20.</summary>
   public int MaxConcurrentWriteRetries { get; init; } = 20;

   /// <summary>
   /// Gets or sets an optional background fallback delta-sync interval in case pub/sub messages are dropped silently.
   /// Leave <see langword="null"/> to rely strictly on push notifications, reconnect catch-up, and explicit <see cref="Vault.SyncedSecretVault.SyncAsync"/>.
   /// </summary>
   public TimeSpan? FallbackSyncInterval { get; init; }

   /// <summary>Gets or sets the <see cref="System.TimeProvider"/> used for timestamps, TTLs, and optional fallback timers.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

   /// <summary>Gets or sets the audit sink notified of secret, key, compaction, and guard operations on this node.</summary>
   public ISecretAuditSink AuditSink { get; init; } = NullSecretAuditSink.Instance;
}
