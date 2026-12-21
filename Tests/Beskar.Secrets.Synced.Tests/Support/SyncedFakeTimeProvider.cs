namespace Beskar.Secrets.Synced.Tests.Support;

public sealed class SyncedFakeTimeProvider : TimeProvider
{
   private DateTimeOffset _utcNow;

   public SyncedFakeTimeProvider(DateTimeOffset initialUtcNow)
   {
      _utcNow = initialUtcNow.ToUniversalTime();
   }

   public override DateTimeOffset GetUtcNow() => _utcNow;

   public void Advance(TimeSpan delta)
   {
      _utcNow = _utcNow.Add(delta);
   }
}
