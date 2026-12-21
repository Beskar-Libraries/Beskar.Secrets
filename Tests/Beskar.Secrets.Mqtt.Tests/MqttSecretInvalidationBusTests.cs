using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Networking.Transports.Memory;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Mqtt.Bus;
using Beskar.Secrets.Mqtt.Options;
using Beskar.Secrets.Mqtt.Tests.Support;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;
using Beskar.Secrets.Vault;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Secrets.Mqtt.Tests;

public sealed class MqttSecretInvalidationBusTests
{
   [Test]
   public async Task ConstructorAndLifecycleGuardsValidateOptionsAndDisposal()
   {
      await using var client = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      await Assert.That(() => new MqttSecretInvalidationBus(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { Topic = "" })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { Topic = "   " })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { HmacKey = ReadOnlyMemory<byte>.Empty })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { HmacKey = new byte[32], SignatureHeaderName = " " })).Throws<ArgumentException>();

      await using var bus = new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { Topic = "beskar/test/topic" });
      await Assert.That(bus.Topic).IsEqualTo("beskar/test/topic");
      await Assert.That(bus.TotalPublished).IsEqualTo(0L);
      await Assert.That(bus.TotalReceived).IsEqualTo(0L);
      await Assert.That(bus.TotalRejected).IsEqualTo(0L);

      await Assert.That(async () => await bus.SubscribeAsync(null!, () => ValueTask.CompletedTask)).Throws<ArgumentNullException>();
      await Assert.That(async () => await bus.SubscribeAsync(_ => ValueTask.CompletedTask, null!)).Throws<ArgumentNullException>();

      var notif = new SecretSyncNotification(1, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "a", "n1");
      await bus.PublishAsync(notif);
      await Assert.That(bus.TotalPublished).IsEqualTo(0L);

      await bus.DisposeAsync();
      await bus.DisposeAsync();
      await bus.PublishAsync(notif);
      await Assert.That(async () => await bus.SubscribeAsync(_ => ValueTask.CompletedTask, () => ValueTask.CompletedTask)).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task ConstructorRejectsWildcardOrNullTopicsAndUndersizedHmacKeys()
   {
      await using var client = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { Topic = "beskar/+/invalidations" })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { Topic = "beskar/secrets/#" })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { Topic = "beskar/secrets\0bad" })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { HmacKey = new byte[1] })).Throws<ArgumentException>();
      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { HmacKey = new byte[15] })).Throws<ArgumentException>();
   }

   [Test]
   public async Task ThreeNodeClusterReplicatesInstantlyIgnoresOtherTopicsAndCatchesUpAfterDisconnect()
   {
      const string topic = "beskar/secrets/cluster-a/invalidations";
      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(nodeCount: 3, topic: topic);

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

      var receivedBeforeNoise = n2.Bus.TotalReceived;
      var rejectedBeforeNoise = n2.Bus.TotalRejected;

      await using var noiseClient = await cluster.ConnectRawClientAsync("noise-publisher");
      await noiseClient.PublishAsync(new PublishOptions(128)
      {
         TopicUtf8Bytes = "unrelated/other/topic"u8.ToArray(),
         Payload = new ReadOnlySequence<byte>("garbage-on-other-topic"u8.ToArray()),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      });

      await n1.Vault.SetUtf8Async("db/password", "pw-v2");
      await cluster.WaitForNodesAtRevisionAsync(cluster.Nodes, n1.Vault.LastAppliedRevision, TimeSpan.FromSeconds(5));
      await Assert.That(n2.Bus.TotalReceived).IsGreaterThan(receivedBeforeNoise);
      await Assert.That(n2.Bus.TotalRejected).IsEqualTo(rejectedBeforeNoise);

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
   [Arguments(16, "short/key")]
   [Arguments(32, "medium/secret/path")]
   [Arguments(64, "very/long/secret/path/that/exceeds/stackalloc/threshold/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789")]
   public async Task HmacAuthenticatedBusReplicatesAcrossKeySizesAndLargePayloads(int hmacKeySize, string secretName)
   {
      using var hmacKey = SecretLease.CreateRandom(hmacKeySize);
      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(
         nodeCount: 2,
         hmacKey: hmacKey.AsMemory(),
         topic: "beskar/secrets/hmac-sizes/invalidations");

      var n1 = cluster.Nodes[0];
      var n2 = cluster.Nodes[1];

      await n1.Vault.SetUtf8Async(secretName, "authenticated-value");
      await cluster.WaitForNodesAtRevisionAsync(cluster.Nodes, n1.Vault.LastAppliedRevision, TimeSpan.FromSeconds(5));

      using var read = (await n2.Vault.GetAsync(secretName)).Success!;
      await Assert.That(read.Lease.ExposeUtf8String()).IsEqualTo("authenticated-value");
      await Assert.That(n2.Bus.TotalReceived).IsGreaterThanOrEqualTo(1L);
      await Assert.That(n2.Bus.TotalRejected).IsEqualTo(0L);
   }

   [Test]
   [Arguments("unsigned")]
   [Arguments("emptyHeader")]
   [Arguments("truncatedSignature")]
   [Arguments("oversizedSignature")]
   [Arguments("wrongPrefix")]
   [Arguments("uppercaseHex")]
   [Arguments("flippedSignatureBit")]
   [Arguments("flippedPayloadBit")]
   [Arguments("wrongKeySignature")]
   [Arguments("crossTopicReplay")]
   [Arguments("duplicateHeaderExact")]
   [Arguments("duplicateHeaderMixedCase")]
   [Arguments("validSigCorruptBinaryPayload")]
   public async Task HmacAuthenticatedBusRejectsEveryForgedTamperedReplayedAndMalformedAttackVector(string attackVector)
   {
      const string topic = "beskar/secrets/attack-matrix/invalidations";
      var keyBytes = new byte[32];
      var wrongKeyBytes = new byte[32];
      RandomNumberGenerator.Fill(keyBytes);
      RandomNumberGenerator.Fill(wrongKeyBytes);

      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(
         nodeCount: 2,
         hmacKey: keyBytes,
         topic: topic);

      var victim = cluster.Nodes[1];
      await using var attacker = await cluster.ConnectRawClientAsync("attacker");

      var validNotif = new SecretSyncNotification(777L, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "target", "rogue");
      var validPayload = SecretSyncNotificationCodec.Encode(in validNotif);
      var topicBytes = Encoding.UTF8.GetBytes(topic);
      var headerBytes = "x-beskar-signature"u8.ToArray();
      var validSig = ComputeValidSignature(topicBytes, validPayload, keyBytes);

      var publish = new PublishOptions(256)
      {
         TopicUtf8Bytes = topicBytes,
         Payload = new ReadOnlySequence<byte>(validPayload),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      };

      switch (attackVector)
      {
         case "unsigned":
            break;
         case "emptyHeader":
            publish.UserProperties.Add(headerBytes, ReadOnlySpan<byte>.Empty);
            break;
         case "truncatedSignature":
            publish.UserProperties.Add(headerBytes, validSig[..30]);
            break;
         case "oversizedSignature":
            publish.UserProperties.Add(headerBytes, [.. validSig, (byte)'0']);
            break;
         case "wrongPrefix":
            var wrongPrefix = Encoding.UTF8.GetString(validSig).Replace("sha256=", "sha512=", StringComparison.Ordinal);
            publish.UserProperties.Add(headerBytes, Encoding.UTF8.GetBytes(wrongPrefix));
            break;
         case "uppercaseHex":
            var upperHex = "sha256=" + Encoding.UTF8.GetString(validSig)[7..].ToUpperInvariant();
            publish.UserProperties.Add(headerBytes, Encoding.UTF8.GetBytes(upperHex));
            break;
         case "flippedSignatureBit":
            var flippedSig = validSig.ToArray();
            flippedSig[^1] = flippedSig[^1] == (byte)'a' ? (byte)'b' : (byte)'a';
            publish.UserProperties.Add(headerBytes, flippedSig);
            break;
         case "flippedPayloadBit":
            var mutatedPayload = validPayload.ToArray();
            mutatedPayload[^1] ^= 0x01;
            publish.Payload = new ReadOnlySequence<byte>(mutatedPayload);
            publish.UserProperties.Add(headerBytes, validSig);
            break;
         case "wrongKeySignature":
            publish.UserProperties.Add(headerBytes, ComputeValidSignature(topicBytes, validPayload, wrongKeyBytes));
            break;
         case "crossTopicReplay":
            var otherTopicSig = ComputeValidSignature("beskar/secrets/other-cluster/invalidations"u8, validPayload, keyBytes);
            publish.UserProperties.Add(headerBytes, otherTopicSig);
            break;
         case "duplicateHeaderExact":
            publish.UserProperties.Add(headerBytes, validSig);
            publish.UserProperties.Add(headerBytes, validSig);
            break;
         case "duplicateHeaderMixedCase":
            publish.UserProperties.Add(headerBytes, validSig);
            publish.UserProperties.Add("X-BESKAR-SIGNATURE"u8, validSig);
            break;
         case "validSigCorruptBinaryPayload":
            var corruptBytes = "NOT-A-VALID-BSKN-FRAME"u8.ToArray();
            publish.Payload = new ReadOnlySequence<byte>(corruptBytes);
            publish.UserProperties.Add(headerBytes, ComputeValidSignature(topicBytes, corruptBytes, keyBytes));
            break;
      }

      await attacker.PublishAsync(publish);

      var deadline = Environment.TickCount64 + 3_000;

      while (Environment.TickCount64 < deadline && victim.Bus.TotalRejected < 1L)
      {
         await Task.Delay(15);
      }

      await Assert.That(victim.Bus.TotalRejected).IsEqualTo(1L);
      await Assert.That(victim.Bus.TotalReceived).IsEqualTo(0L);
   }

   [Test]
   public async Task HmacAuthenticatedBusAcceptsCaseInsensitiveSignatureHeaderName()
   {
      const string topic = "beskar/secrets/case-header/invalidations";
      var keyBytes = new byte[32];
      RandomNumberGenerator.Fill(keyBytes);

      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(
         nodeCount: 2,
         hmacKey: keyBytes,
         topic: topic);

      var victim = cluster.Nodes[1];
      await using var sender = await cluster.ConnectRawClientAsync("case-sender");

      var notif = new SecretSyncNotification(1L, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "k", "remote-node");
      var payload = SecretSyncNotificationCodec.Encode(in notif);
      var topicBytes = Encoding.UTF8.GetBytes(topic);
      var sig = ComputeValidSignature(topicBytes, payload, keyBytes);

      var publish = new PublishOptions(256)
      {
         TopicUtf8Bytes = topicBytes,
         Payload = new ReadOnlySequence<byte>(payload),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      };
      publish.UserProperties.Add("X-BeSkAr-SiGnAtUrE"u8, sig);

      await sender.PublishAsync(publish);

      var deadline = Environment.TickCount64 + 3_000;

      while (Environment.TickCount64 < deadline && victim.Bus.TotalReceived < 1L)
      {
         await Task.Delay(15);
      }

      await Assert.That(victim.Bus.TotalReceived).IsEqualTo(1L);
      await Assert.That(victim.Bus.TotalRejected).IsEqualTo(0L);
   }

   [Test]
   public async Task ConstructorValidatesQualityOfServiceAndHandlesNullSignatureHeaderWithoutHmac()
   {
      await using var client = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      await Assert.That(() => new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { QualityOfService = (QualityOfServiceType)99 })).Throws<ArgumentOutOfRangeException>();

      await using var bus = new MqttSecretInvalidationBus(client, new MqttSecretInvalidationBusOptions { SignatureHeaderName = null! });
      await Assert.That(bus.Topic).IsEqualTo("beskar/secrets/invalidations");
   }

   [Test]
   public async Task OversizedPayloadIsRejectedBeforeVerification()
   {
      const string topic = "beskar/secrets/oversized/invalidations";
      var keyBytes = new byte[32];
      RandomNumberGenerator.Fill(keyBytes);

      await using var cluster = await MqttTestClusterHarness.StartClusterAsync(
         nodeCount: 2,
         hmacKey: keyBytes,
         topic: topic);

      var victim = cluster.Nodes[1];
      await using var sender = await cluster.ConnectRawClientAsync("oversized-sender");

      var oversizedPayload = new byte[19 + ushort.MaxValue + ushort.MaxValue + 1];
      var topicBytes = Encoding.UTF8.GetBytes(topic);
      var publish = new PublishOptions(oversizedPayload.Length + 256)
      {
         TopicUtf8Bytes = topicBytes,
         Payload = new ReadOnlySequence<byte>(oversizedPayload),
         QualityOfService = QualityOfServiceType.AtLeastOnce
      };
      publish.UserProperties.Add("x-beskar-signature"u8, ComputeValidSignature(topicBytes, oversizedPayload, keyBytes));

      await sender.PublishAsync(publish);

      var deadline = Environment.TickCount64 + 3_000;

      while (Environment.TickCount64 < deadline && victim.Bus.TotalRejected < 1L)
      {
         await Task.Delay(15);
      }

      await Assert.That(victim.Bus.TotalRejected).IsEqualTo(1L);
      await Assert.That(victim.Bus.TotalReceived).IsEqualTo(0L);
   }

   private static byte[] ComputeValidSignature(ReadOnlySpan<byte> topicUtf8, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> key)
   {
      var input = new byte[topicUtf8.Length + 1 + payload.Length];
      topicUtf8.CopyTo(input);
      input[topicUtf8.Length] = 0;
      payload.CopyTo(input.AsSpan(topicUtf8.Length + 1));

      var hash = HMACSHA256.HashData(key, input);
      return Encoding.UTF8.GetBytes($"sha256={Convert.ToHexStringLower(hash)}");
   }
}
