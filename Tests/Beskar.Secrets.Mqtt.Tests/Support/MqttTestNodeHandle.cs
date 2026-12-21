using Beskar.Mqtt.Common.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Mqtt.Bus;
using Beskar.Secrets.Synced.Vault;

namespace Beskar.Secrets.Mqtt.Tests.Support;

public sealed class MqttTestNodeHandle : IAsyncDisposable
{
   public MqttTestNodeHandle(
      string nodeId,
      IMqttClient client,
      MqttSecretInvalidationBus bus,
      EpochSealingKeyRing sealingKeys,
      SyncedSecretVault vault)
   {
      NodeId = nodeId;
      Client = client;
      Bus = bus;
      SealingKeys = sealingKeys;
      Vault = vault;
   }

   public string NodeId { get; }

   public IMqttClient Client { get; }

   public MqttSecretInvalidationBus Bus { get; }

   public EpochSealingKeyRing SealingKeys { get; }

   public SyncedSecretVault Vault { get; }

   public async ValueTask DisposeAsync()
   {
      await Vault.DisposeAsync().ConfigureAwait(false);
      await Bus.DisposeAsync().ConfigureAwait(false);
      await Client.DisposeAsync().ConfigureAwait(false);
      SealingKeys.Dispose();
   }
}
