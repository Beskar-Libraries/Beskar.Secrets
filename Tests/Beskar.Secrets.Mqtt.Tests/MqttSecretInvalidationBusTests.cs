using System.Buffers;
using System.Text;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Mqtt.Tests.Support;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Mqtt.Tests;

public sealed class MqttSecretInvalidationBusTests
{
   [Test]
   public async Task ThreeNodeClusterReplicatesInstantlyAndCatchesUpAfterMqttDisconnect()
   {
      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(nodeCount: 3);

      var n1 = cluster.Nodes[0];
      var n2 = cluster.Nodes[1];
      var n3 = cluster.Nodes[2];

      await n1.Vault.SetUtf8Async("db/password", "pw-v1");
      await n1.Vault.CreateKeyAsync("customer-pii");
      await cluster.WaitForNodesAtRevisionAsync(cluster.Nodes, n1.Vault.LastAppliedRevision, TimeSpan.FromSeconds(5));

      using (var readOnN2 = (await n2.Vault.GetAsync("db/password")).Success!)
      {
         await Assert.That(readOnN2.Lease.ExposeUtf8String()).IsEqualTo("pw-v1");
      }

      var protector1 = new EnvelopeProtector(n1.Vault.KeyRing);
      var envV1 = protector1.EncryptToArray("customer-pii", "secret-row"u8).Success!;

      await cluster.DisconnectNodeAsync(n3);

      await n2.Vault.RotateKeyAsync("customer-pii", CipherAlgorithm.ChaCha20Poly1305);
      await n2.Vault.RevokeKeyAsync("customer-pii", 1);
      await n2.Vault.DestroyAsync("db/password");
      await cluster.WaitForNodesAtRevisionAsync([n1, n2], n2.Vault.LastAppliedRevision, TimeSpan.FromSeconds(5));

      await Assert.That(n3.Vault.LastAppliedRevision).IsLessThan(n2.Vault.LastAppliedRevision);

      await cluster.ReconnectNodeAsync(n3);
      await cluster.WaitForNodesAtRevisionAsync(cluster.Nodes, n2.Vault.LastAppliedRevision, TimeSpan.FromSeconds(5));

      var protector3 = new EnvelopeProtector(n3.Vault.KeyRing);
      await Assert.That(protector3.DecryptToLease(envV1).Error.Code).IsEqualTo(SecretErrorCode.KeyRevoked);
      await Assert.That((await n3.Vault.GetAsync("db/password")).Error.Code).IsEqualTo(SecretErrorCode.SecretDestroyed);
   }

   [Test]
   public async Task HmacAuthenticatedBusAcceptsSignedFramesAndRejectsUnsignedForgedAndDuplicateHeaders()
   {
      const string topic = "beskar/secrets/hmac-test/invalidations";
      using var hmacKey = SecretLease.CreateRandom(32);

      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(
         nodeCount: 2,
         hmacKey: hmacKey.AsMemory(),
         topic: topic);

      var n1 = cluster.Nodes[0];
      var n2 = cluster.Nodes[1];

      await n1.Vault.SetUtf8Async("signed/secret", "trusted-v1");
      await cluster.WaitForNodesAtRevisionAsync(cluster.Nodes, n1.Vault.LastAppliedRevision, TimeSpan.FromSeconds(5));

      await Assert.That(n1.Bus.TotalPublished).IsGreaterThanOrEqualTo(1L);
      await Assert.That(n2.Bus.TotalReceived).IsGreaterThanOrEqualTo(1L);
      await Assert.That(n2.Bus.TotalRejected).IsEqualTo(0L);

      await using var rogueClient = await cluster.ConnectRawClientAsync("rogue-attacker");
      var fakeNotification = new SecretSyncNotification(999L, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "fake", "rogue");
      var fakePayload = SecretSyncNotificationCodec.Encode(in fakeNotification);
      var topicBytes = Encoding.UTF8.GetBytes(topic);
      var headerBytes = "x-beskar-signature"u8.ToArray();

      var unsignedPublish = new PublishOptions(128)
      {
         TopicUtf8Bytes = topicBytes,
         Payload = new ReadOnlySequence<byte>(fakePayload),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      };

      var forgedPublish = new PublishOptions(128)
      {
         TopicUtf8Bytes = topicBytes,
         Payload = new ReadOnlySequence<byte>(fakePayload),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      };
      forgedPublish.UserProperties.Add(headerBytes, "sha256=0000000000000000000000000000000000000000000000000000000000000000"u8);

      var duplicatePublish = new PublishOptions(256)
      {
         TopicUtf8Bytes = topicBytes,
         Payload = new ReadOnlySequence<byte>(fakePayload),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      };
      duplicatePublish.UserProperties.Add(headerBytes, "sha256=1111111111111111111111111111111111111111111111111111111111111111"u8);
      duplicatePublish.UserProperties.Add(headerBytes, "sha256=2222222222222222222222222222222222222222222222222222222222222222"u8);

      await rogueClient.PublishAsync(unsignedPublish);
      await rogueClient.PublishAsync(forgedPublish);
      await rogueClient.PublishAsync(duplicatePublish);

      var deadline = Environment.TickCount64 + 3_000;

      while (Environment.TickCount64 < deadline && n2.Bus.TotalRejected < 3L)
      {
         await Task.Delay(15);
      }

      await Assert.That(n2.Bus.TotalRejected).IsEqualTo(3L);
   }
}
