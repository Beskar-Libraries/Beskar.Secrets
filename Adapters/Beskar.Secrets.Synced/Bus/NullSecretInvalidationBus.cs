using Beskar.Secrets.Synced.Interfaces;
using Beskar.Secrets.Synced.Models;

namespace Beskar.Secrets.Synced.Bus;

/// <summary>
/// No-op <see cref="ISecretInvalidationBus"/> used for pure single-node database-backed deployments.
/// </summary>
public sealed class NullSecretInvalidationBus : ISecretInvalidationBus
{
   /// <summary>Gets the shared singleton instance.</summary>
   public static NullSecretInvalidationBus Instance { get; } = new();

   private NullSecretInvalidationBus()
   {
   }

   /// <inheritdoc />
   public ValueTask PublishAsync(SecretSyncNotification notification, CancellationToken ct = default)
      => ValueTask.CompletedTask;

   /// <inheritdoc />
   public ValueTask<IDisposable> SubscribeAsync(
      Func<SecretSyncNotification, ValueTask> onNotification,
      Func<ValueTask> onReconnected,
      CancellationToken ct = default)
      => ValueTask.FromResult<IDisposable>(NullDisposable.Instance);

   /// <inheritdoc />
   public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
