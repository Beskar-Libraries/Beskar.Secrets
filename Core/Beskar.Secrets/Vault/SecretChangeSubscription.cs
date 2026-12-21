namespace Beskar.Secrets.Vault;

internal sealed class SecretChangeSubscription : IDisposable
{
   private Action? _unsubscribe;

   internal SecretChangeSubscription(Action unsubscribe)
   {
      _unsubscribe = unsubscribe;
   }

   public void Dispose()
   {
      var action = Interlocked.Exchange(ref _unsubscribe, null);
      action?.Invoke();
   }
}
