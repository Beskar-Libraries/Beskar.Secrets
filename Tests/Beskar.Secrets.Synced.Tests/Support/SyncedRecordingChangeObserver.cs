using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Synced.Tests.Support;

public sealed class SyncedRecordingChangeObserver : ISecretChangeObserver
{
   private readonly Lock _gate = new();
   private readonly List<SecretChangeEvent> _events = [];

   public void OnChanged(in SecretChangeEvent changeEvent)
   {
      lock (_gate)
      {
         _events.Add(changeEvent);
      }
   }

   public IReadOnlyList<SecretChangeEvent> Snapshot()
   {
      lock (_gate)
      {
         return [.. _events];
      }
   }
}
