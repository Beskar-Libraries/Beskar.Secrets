using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Contracts.Interfaces;

/// <summary>
/// Receives real-time secret mutation notifications for automatic hot-reloading across single-exe and cluster nodes.
/// </summary>
public interface ISecretChangeObserver
{
   /// <summary>Invoked synchronously when a secret mutation commits. Implementations should avoid blocking the caller.</summary>
   public void OnChanged(in SecretChangeEvent changeEvent);
}
