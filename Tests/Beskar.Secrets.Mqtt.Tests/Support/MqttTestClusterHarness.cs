using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Mqtt.Bus;
using Beskar.Secrets.Mqtt.Options;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Microsoft.Data.Sqlite;

namespace Beskar.Secrets.Mqtt.Tests.Support;

public sealed class MqttTestClusterHarness : IAsyncDisposable
{
   private readonly MqttServer _server;
   private readonly MemoryEndPoint _endpoint;
   private readonly MemoryTransportOptions _memoryOptions;
   private readonly List<MqttTestNodeHandle> _nodes;
   private readonly string _tempDir;

   private MqttTestClusterHarness(
      MqttServer server,
      MemoryEndPoint endpoint,
      MemoryTransportOptions memoryOptions,
      RelationalSecretBackingStore store,
      string tempDir,
      EpochSealingKeyRing rootSealingKeys,
      List<MqttTestNodeHandle> nodes)
   {
      _server = server;
      _endpoint = endpoint;
      _memoryOptions = memoryOptions;
      Store = store;
      _tempDir = tempDir;
      RootSealingKeys = rootSealingKeys;
      _nodes = nodes;
   }

   public RelationalSecretBackingStore Store { get; }

   public EpochSealingKeyRing RootSealingKeys { get; }

   public IReadOnlyList<MqttTestNodeHandle> Nodes => _nodes;

   public MemoryEndPoint Endpoint => _endpoint;

   public MemoryTransportOptions MemoryOptions => _memoryOptions;

   public static async Task<MqttTestClusterHarness> StartClusterAsync(
      int nodeCount = 3,
      ReadOnlyMemory<byte>? hmacKey = null,
      string topic = "beskar/secrets/test/invalidations")
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-mqtt-test-{Guid.NewGuid():N}");
      Directory.CreateDirectory(tempDir);

      var dbPath = Path.Combine(tempDir, "cluster.db");
      var connString = new SqliteConnectionStringBuilder
      {
         DataSource = dbPath,
         Mode = SqliteOpenMode.ReadWriteCreate,
         Cache = SqliteCacheMode.Shared,
         Pooling = false
      }.ToString();

      var endpoint = new MemoryEndPoint($"beskar-mqtt-test-{Guid.NewGuid():N}");
      var memoryOptions = new MemoryTransportOptions();

      var server = MqttServerFactory.CreateBuilder()
         .UseMemory(endpoint)
         .WithDefaultClientIdGenerator()
         .Build();

      var startRes = await server.StartAsync().ConfigureAwait(false);

      if (startRes.Failed)
      {
         throw new InvalidOperationException($"MQTT server failed to start: {startRes.Error}");
      }

      using var initialKey = SecretLease.CreateRandom(32);
      var rootSealingKeys = new EpochSealingKeyRing(initialKey.AsSpan(), initialEpoch: 1);
      var store = new RelationalSecretBackingStore(() => new SqliteConnection(connString), SecretSqlDialect.Sqlite);
      var nodes = new List<MqttTestNodeHandle>(nodeCount);

      for (var i = 0; i < nodeCount; i++)
      {
         var nodeId = $"mqtt-node-{i + 1}";
         var client = MqttClientFactory.Create(new MemoryNetworkClient(memoryOptions));
         var connRes = await client.ConnectAsync(new ConnectOptionsBuilder(endpoint)
            .WithProtocolVersion(MqttProtocolVersion.V50)
            .WithClientId(nodeId)
            .WithTimeout(TimeSpan.FromSeconds(5))
            .Build()).ConfigureAwait(false);

         if (connRes.Failed)
         {
            throw new InvalidOperationException($"MQTT client connect failed for {nodeId}: {connRes.Error}");
         }

         var bus = new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions
         {
            Topic = topic,
            HmacKey = hmacKey
         });

         var nodeRing = rootSealingKeys.Clone();
         var vault = new SyncedSecretVault(store, nodeRing, bus, new SyncedSecretVaultOptions { NodeId = nodeId });
         var vaultStart = await vault.StartAsync().ConfigureAwait(false);

         if (vaultStart.Failed)
         {
            throw new InvalidOperationException($"Vault start failed for {nodeId}: {vaultStart.Error}");
         }

         nodes.Add(new MqttTestNodeHandle(nodeId, client, bus, nodeRing, vault));
      }

      return new MqttTestClusterHarness(server, endpoint, memoryOptions, store, tempDir, rootSealingKeys, nodes);
   }

   public async Task<IMqttClient> ConnectRawClientAsync(string clientId)
   {
      var client = MqttClientFactory.Create(new MemoryNetworkClient(_memoryOptions));
      var res = await client.ConnectAsync(new ConnectOptionsBuilder(_endpoint)
         .WithProtocolVersion(MqttProtocolVersion.V50)
         .WithClientId(clientId)
         .WithTimeout(TimeSpan.FromSeconds(5))
         .Build()).ConfigureAwait(false);

      if (res.Failed)
      {
         throw new InvalidOperationException($"Raw MQTT connect failed: {res.Error}");
      }

      return client;
   }

   public async Task DisconnectNodeAsync(MqttTestNodeHandle node)
   {
      await node.Client.DisconnectAsync(new DisconnectOptionsBuilder()
         .WithReasonCode(DisconnectReasonCode.NormalDisconnection)
         .Build()).ConfigureAwait(false);
   }

   public async Task ReconnectNodeAsync(MqttTestNodeHandle node)
   {
      var res = await node.Client.ConnectAsync(new ConnectOptionsBuilder(_endpoint)
         .WithProtocolVersion(MqttProtocolVersion.V50)
         .WithClientId(node.NodeId)
         .WithTimeout(TimeSpan.FromSeconds(5))
         .Build()).ConfigureAwait(false);

      if (res.Failed)
      {
         throw new InvalidOperationException($"MQTT reconnect failed for {node.NodeId}: {res.Error}");
      }
   }

   public async Task WaitForNodesAtRevisionAsync(IEnumerable<MqttTestNodeHandle> targets, long revision, TimeSpan timeout)
   {
      var list = targets.ToList();
      var deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;

      while (Environment.TickCount64 < deadline)
      {
         var ready = true;

         for (var i = 0; i < list.Count; i++)
         {
            if (list[i].Vault.LastAppliedRevision < revision)
            {
               ready = false;
               break;
            }
         }

         if (ready)
         {
            return;
         }

         await Task.Delay(15).ConfigureAwait(false);
      }

      throw new TimeoutException($"Timed out waiting for synced nodes to reach revision {revision}.");
   }

   public async ValueTask DisposeAsync()
   {
      for (var i = 0; i < _nodes.Count; i++)
      {
         await _nodes[i].DisposeAsync().ConfigureAwait(false);
      }

      RootSealingKeys.Dispose();
      await _server.StopAsync().ConfigureAwait(false);
      await _server.DisposeAsync().ConfigureAwait(false);

      SqliteConnection.ClearAllPools();

      if (Directory.Exists(_tempDir))
      {
         Directory.Delete(_tempDir, recursive: true);
      }
   }
}
