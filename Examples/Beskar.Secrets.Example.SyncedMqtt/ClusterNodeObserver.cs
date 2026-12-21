using System.Globalization;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;

namespace Beskar.Secrets.Example.SyncedMqtt;

internal sealed class ClusterNodeObserver(string nodeId) : ISecretChangeObserver
{
   public void OnChanged(in SecretChangeEvent changeEvent)
   {
      Console.WriteLine($"   [{nodeId}] observed {changeEvent.Kind.ToFastString()} '{changeEvent.SecretName}' v{changeEvent.Version.ToString(CultureInfo.InvariantCulture)}");
   }
}
