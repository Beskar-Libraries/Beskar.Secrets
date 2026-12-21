using System.Globalization;
using System.Text;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Example.SyncedMqtt;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Mqtt.Bus;
using Beskar.Secrets.Mqtt.Options;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;
using Microsoft.Data.Sqlite;

Console.WriteLine("=== Beskar.Secrets Synced Cluster Example: SQLite WAL + Beskar.Mqtt v5.0 (HMAC-Authenticated) ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-secrets-ex-synced-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);

var dbPath = Path.Combine(tempDir, "secrets-cluster.db");
var connString = new SqliteConnectionStringBuilder
{
   DataSource = dbPath,
   Mode = SqliteOpenMode.ReadWriteCreate,
   Cache = SqliteCacheMode.Shared,
   Pooling = false
}.ToString();

var brokerEndpoint = new MemoryEndPoint($"beskar-secrets-mqtt-{Guid.NewGuid():N}");
var memoryOptions = new MemoryTransportOptions();

await using var mqttServer = MqttServerFactory.CreateBuilder()
   .UseMemory(brokerEndpoint)
   .WithDefaultClientIdGenerator()
   .Build();

var serverStart = await mqttServer.StartAsync();

if (serverStart.Failed)
{
   throw new InvalidOperationException($"Failed to start MQTT server: {serverStart.Error}");
}

using var epoch1Key = SecretLease.CreateRandom(32);
using var epoch2Key = SecretLease.CreateRandom(32);
using var busHmacKey = SecretLease.CreateRandom(32);

string[] nodeNames = ["api-1", "api-2", "api-3"];
var clients = new List<IMqttClient>();
var buses = new List<MqttSecretInvalidationBus>();
var rings = new List<EpochSealingKeyRing>();
var vaults = new List<SyncedSecretVault>();
var observerSubs = new List<IDisposable>();

try
{
   var sharedStore = new RelationalSecretBackingStore(() => new SqliteConnection(connString), SecretSqlDialect.Sqlite);

   for (var i = 0; i < nodeNames.Length; i++)
   {
      var nodeId = nodeNames[i];
      var client = MqttClientFactory.Create(new MemoryNetworkClient(memoryOptions));
      var connectRes = await client.ConnectAsync(new ConnectOptionsBuilder(brokerEndpoint)
         .WithProtocolVersion(MqttProtocolVersion.V50)
         .WithClientId(nodeId)
         .WithTimeout(TimeSpan.FromSeconds(5))
         .Build());

      if (connectRes.Failed)
      {
         throw new InvalidOperationException($"MQTT connect failed for {nodeId}: {connectRes.Error}");
      }

      var bus = new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions
      {
         Topic = "beskar/secrets/prod/invalidations",
         HmacKey = busHmacKey.AsMemory()
      });

      var sealingRing = new EpochSealingKeyRing(epoch1Key.AsSpan(), initialEpoch: 1);
      var vault = new SyncedSecretVault(
         sharedStore,
         sealingRing,
         bus,
         new SyncedSecretVaultOptions { NodeId = nodeId });

      observerSubs.Add(vault.Subscribe(new ClusterNodeObserver(nodeId)));
      var startRes = await vault.StartAsync();

      if (startRes.Failed)
      {
         throw new InvalidOperationException($"Vault start failed for {nodeId}: {startRes.Error}");
      }

      clients.Add(client);
      buses.Add(bus);
      rings.Add(sealingRing);
      vaults.Add(vault);
   }

   var api1 = vaults[0];
   var api2 = vaults[1];
   var api3 = vaults[2];

   Console.WriteLine("1) Any-Node Writes + Signed MQTT Push Invalidation + Generated [SecretSection]");
   await api1.SetUtf8Async("database/primary-password", "pg_ultra_secret_v1");
   await WaitUntilAllAtRevisionAsync(vaults, api1.LastAppliedRevision);

   using var dbSecretsOnApi2 = (await DatabaseSecrets.LoadAsync(api2)).Success!;
   Console.WriteLine($"   api-2 loaded from local RAM: {dbSecretsOnApi2} (v{dbSecretsOnApi2.LoadedVersions["database/primary-password"].ToString(CultureInfo.InvariantCulture)})");

   await api2.SetUtf8Async("database/primary-password", "pg_ultra_secret_v2");
   await WaitUntilAllAtRevisionAsync(vaults, api2.LastAppliedRevision);

   using var reloadedOnApi3 = (await DatabaseSecrets.ReloadAsync(api3)).Success!;
   Console.WriteLine($"   api-3 hot-reloaded after api-2 write: {reloadedOnApi3.PrimaryPassword.ExposeUtf8String()} (v{reloadedOnApi3.LoadedVersions["database/primary-password"].ToString(CultureInfo.InvariantCulture)})");
   Console.WriteLine();

   Console.WriteLine("2) Cross-Node Key Rotation + O(1) DEK Rewrap + Raw SQLite Ciphertext-Only Check");
   await api1.CreateKeyAsync("customer-pii", CipherAlgorithm.Aes256Gcm);
   await WaitUntilAllAtRevisionAsync(vaults, api1.LastAppliedRevision);

   var protector1 = new EnvelopeProtector(api1.KeyRing);
   var protector2 = new EnvelopeProtector(api2.KeyRing);
   var aad = "tenant:acme|record:77"u8.ToArray();
   var envelopeV1 = protector1.EncryptToArray("customer-pii", "DE89-IBAN-SECRET"u8, aad).Success!;

   await api2.RotateKeyAsync("customer-pii", CipherAlgorithm.ChaCha20Poly1305);
   await WaitUntilAllAtRevisionAsync(vaults, api2.LastAppliedRevision);

   var envelopeV2 = protector1.RewrapToArray(envelopeV1).Success!;
   using var decryptedOnApi2 = protector2.DecryptToLease(envelopeV2, aad).Success!;
   Console.WriteLine($"   api-2 decrypted rewrapped v2 envelope: {decryptedOnApi2.ExposeUtf8String()}");

   await using (var rawConn = new SqliteConnection(connString))
   {
      await rawConn.OpenAsync();
      var leaked = false;
      var rows = 0;

      await using var blobCmd = rawConn.CreateCommand();
      blobCmd.CommandText = "SELECT payload_blob FROM beskar_secret_log;";
      await using var blobReader = await blobCmd.ExecuteReaderAsync();

      while (await blobReader.ReadAsync())
      {
         rows++;
         var blob = (byte[])blobReader.GetValue(0);

         if (Encoding.Latin1.GetString(blob).Contains("pg_ultra_secret", StringComparison.Ordinal))
         {
            leaked = true;
         }
      }

      Console.WriteLine($"   Raw SQLite log rows inspected: {rows.ToString(CultureInfo.InvariantCulture)}, plaintext leaked: {leaked}");
   }

   Console.WriteLine();

   Console.WriteLine("3) Simulated MQTT Disconnect on api-3 -> Automatic Reconnect Watermark Catch-Up");
   await clients[2].DisconnectAsync(new DisconnectOptionsBuilder().WithReasonCode(DisconnectReasonCode.NormalDisconnection).Build());

   await api1.RevokeKeyAsync("customer-pii", version: 1);
   await api1.DestroyAsync("database/primary-password");
   await WaitUntilAllAtRevisionAsync([api1, api2], api1.LastAppliedRevision);

   Console.WriteLine($"   While offline: api-1 rev={api1.LastAppliedRevision.ToString(CultureInfo.InvariantCulture)}, api-3 stale rev={api3.LastAppliedRevision.ToString(CultureInfo.InvariantCulture)}");

   var reconnectRes = await clients[2].ConnectAsync(new ConnectOptionsBuilder(brokerEndpoint)
      .WithProtocolVersion(MqttProtocolVersion.V50)
      .WithClientId("api-3")
      .WithTimeout(TimeSpan.FromSeconds(5))
      .Build());

   if (reconnectRes.Failed)
   {
      throw new InvalidOperationException($"api-3 reconnect failed: {reconnectRes.Error}");
   }

   await WaitUntilAllAtRevisionAsync(vaults, api1.LastAppliedRevision);
   var protector3 = new EnvelopeProtector(api3.KeyRing);
   Console.WriteLine($"   api-3 reconnected & caught up to rev={api3.LastAppliedRevision.ToString(CultureInfo.InvariantCulture)}; v1 rejected={protector3.DecryptToLease(envelopeV1, aad).Error.Code.ToFastString()}");
   Console.WriteLine();

   Console.WriteLine("4) 2-Phase Sealing Epoch Rotation, Snapshot Compaction & Safe Epoch Retirement");

   for (var i = 0; i < rings.Count; i++)
   {
      rings[i].RegisterEpoch(2, epoch2Key.AsSpan(), promoteToCurrent: false);
   }

   for (var i = 0; i < rings.Count; i++)
   {
      rings[i].PromoteEpoch(2);
   }

   await api2.SetUtf8Async("cluster/epoch2-token", "sealed-under-epoch-2");
   await WaitUntilAllAtRevisionAsync(vaults, api2.LastAppliedRevision);

   var earlyRetire = await api1.RetireSealingEpochSafeAsync(1);
   Console.WriteLine($"   Retire epoch 1 before compaction blocked by guard: {earlyRetire.Error.Code.ToFastString()}");

   var compactedRev = (await api1.CompactAsync()).Success;
   var safeRetire = await api1.RetireSealingEpochSafeAsync(1);
   Console.WriteLine($"   Compacted at rev={compactedRev.ToString(CultureInfo.InvariantCulture)} -> RetireSealingEpochSafeAsync(1) succeeded: {safeRetire.IsSuccess}");
   Console.WriteLine($"   MQTT HMAC stats (api-1): published={buses[0].TotalPublished.ToString(CultureInfo.InvariantCulture)}, received={buses[0].TotalReceived.ToString(CultureInfo.InvariantCulture)}, rejected={buses[0].TotalRejected.ToString(CultureInfo.InvariantCulture)}");
}
finally
{
   for (var i = 0; i < observerSubs.Count; i++)
   {
      observerSubs[i].Dispose();
   }

   for (var i = 0; i < vaults.Count; i++)
   {
      await vaults[i].DisposeAsync();
   }

   for (var i = 0; i < buses.Count; i++)
   {
      await buses[i].DisposeAsync();
   }

   for (var i = 0; i < clients.Count; i++)
   {
      await clients[i].DisposeAsync();
   }

   for (var i = 0; i < rings.Count; i++)
   {
      rings[i].Dispose();
   }

   await mqttServer.StopAsync();
   SqliteConnection.ClearAllPools();

   if (Directory.Exists(tempDir))
   {
      Directory.Delete(tempDir, recursive: true);
   }
}

static async Task WaitUntilAllAtRevisionAsync(IReadOnlyList<SyncedSecretVault> vaults, long targetRevision)
{
   var deadline = Environment.TickCount64 + 4_000;

   while (Environment.TickCount64 < deadline)
   {
      var allSynced = true;

      for (var i = 0; i < vaults.Count; i++)
      {
         if (vaults[i].LastAppliedRevision < targetRevision)
         {
            allSynced = false;
            break;
         }
      }

      if (allSynced)
      {
         return;
      }

      await Task.Delay(15);
   }

   throw new TimeoutException($"Timed out waiting for nodes to reach revision {targetRevision.ToString(CultureInfo.InvariantCulture)}.");
}
