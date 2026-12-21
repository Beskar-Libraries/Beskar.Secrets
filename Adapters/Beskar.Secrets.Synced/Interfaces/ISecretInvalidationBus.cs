using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Interfaces;

/// <summary>
/// Transport-agnostic pub/sub invalidation bus (for example, <c>Beskar.Mqtt</c>) delivering secret-free
/// revision notifications and reconnect triggers to stateless cluster nodes.
/// </summary>
public interface ISecretInvalidationBus : IAsyncDisposable
{
   /// <summary>Publishes a secret-free invalidation notification after a database revision commits.</summary>
   public ValueTask PublishAsync(SecretSyncNotification notification, CancellationToken ct = default);

   /// <summary>Subscribes to incoming invalidation notifications and transport reconnection events.</summary>
   public ValueTask<IDisposable> SubscribeAsync(
      Func<SecretSyncNotification, ValueTask> onNotification,
      Func<ValueTask> onReconnected,
      CancellationToken ct = default);
}
