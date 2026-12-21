namespace Beskar.Secrets.Synced.Bus;

internal sealed class NullDisposable : IDisposable
{
   internal static NullDisposable Instance { get; } = new();

   private NullDisposable()
   {
   }

   public void Dispose()
   {
   }
}
