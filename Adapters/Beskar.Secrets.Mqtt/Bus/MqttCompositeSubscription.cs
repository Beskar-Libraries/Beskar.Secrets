namespace Beskar.Secrets.Mqtt.Bus;

internal sealed class MqttCompositeSubscription : IDisposable
{
   private IDisposable? _first;
   private IDisposable? _second;

   internal MqttCompositeSubscription(IDisposable first, IDisposable second)
   {
      _first = first;
      _second = second;
   }

   public void Dispose()
   {
      Interlocked.Exchange(ref _first, null)?.Dispose();
      Interlocked.Exchange(ref _second, null)?.Dispose();
   }
}
