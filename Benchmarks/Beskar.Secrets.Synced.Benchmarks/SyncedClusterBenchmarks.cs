using BenchmarkDotNet.Attributes;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Crypto;
using Beskar.Secrets.Keys;
using Beskar.Secrets.Synced.Codecs;
using Beskar.Secrets.Synced.Enums;
using Beskar.Secrets.Synced.Models;
using Beskar.Secrets.Synced.Options;
using Beskar.Secrets.Synced.Stores;
using Beskar.Secrets.Synced.Vault;
using Beskar.Secrets.Vault;

namespace Beskar.Secrets.Synced.Benchmarks;

[MemoryDiagnoser]
[SimpleJob(launchCount: 1, warmupCount: 3, iterationCount: 8)]
public class SyncedClusterBenchmarks
{
   private InMemorySecretBackingStore _store = null!;
   private EpochSealingKeyRing _sealingKeys = null!;
   private SyncedSecretVault _vault = null!;
   private byte[] _secretValue = null!;
   private EncryptedBackingRecord _sealedRecord;
   private SecretSyncNotification _notification;
   private byte[] _encodedNotification = null!;
   private byte[] _keyDest = null!;

   [GlobalSetup]
   public void Setup()
   {
      using var epochKey = SecretLease.CreateRandom(AeadCipher.KeySizeBytes);
      _sealingKeys = new EpochSealingKeyRing(epochKey.AsSpan(), initialEpoch: 1);
      _store = new InMemorySecretBackingStore();
      _vault = new SyncedSecretVault(_store, _sealingKeys, options: new SyncedSecretVaultOptions { NodeId = "bench-node" });

      _vault.StartAsync().GetAwaiter().GetResult();
      _vault.SetUtf8Async("database/primary-password", "pg_benchmark_secret_value_0123456789").GetAwaiter().GetResult();
      _vault.CreateKeyAsync("customer-pii").GetAwaiter().GetResult();

      _secretValue = "pg_benchmark_secret_value_0123456789"u8.ToArray();
      var sealedRow = SecretSyncPayloadCodec.SealPutSecret(
         _sealingKeys,
         CipherAlgorithm.Aes256Gcm,
         "database/primary-password",
         1u,
         _secretValue,
         DateTimeOffset.UnixEpoch,
         expiresAt: null,
         maxVersions: 0,
         tags: null).Success;

      _sealedRecord = new EncryptedBackingRecord(
         Revision: 1L,
         SyncedEntityKind.Secret,
         "database/primary-password",
         1u,
         sealedRow.Epoch,
         DateTimeOffset.UnixEpoch.UtcTicks,
         sealedRow.Ciphertext);

      _notification = new SecretSyncNotification(42L, SyncedEntityKind.Secret, SyncedMutationKind.PutSecret, "database/primary-password", "api-node-01");
      _encodedNotification = SecretSyncNotificationCodec.Encode(in _notification);
      _keyDest = new byte[AeadCipher.KeySizeBytes];
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      _vault.Dispose();
      _sealingKeys.Dispose();
   }

   [Benchmark]
   public int SyncedVaultL1Get()
   {
      using var entry = _vault.GetAsync("database/primary-password").GetAwaiter().GetResult().Success!;
      return entry.Lease.Length;
   }

   [Benchmark]
   public uint SyncedKeyRingExportPrimary()
      => _vault.KeyRing.ExportPrimaryKey("customer-pii", KeyPurpose.EnvelopeEncryption, _keyDest).Success.Version;

   [Benchmark]
   public int PayloadCodecSealPutSecret()
      => SecretSyncPayloadCodec.SealPutSecret(
         _sealingKeys,
         CipherAlgorithm.Aes256Gcm,
         "database/primary-password",
         1u,
         _secretValue,
         DateTimeOffset.UnixEpoch,
         expiresAt: null,
         maxVersions: 0,
         tags: null).Success.Ciphertext.Length;

   [Benchmark]
   public int PayloadCodecUnsealRow()
   {
      using var lease = SecretSyncPayloadCodec.UnsealRow(_sealingKeys, in _sealedRecord).Success!;
      return lease.Length;
   }

   [Benchmark]
   public long NotificationCodecRoundtrip()
   {
      var encoded = SecretSyncNotificationCodec.Encode(in _notification);
      return SecretSyncNotificationCodec.Decode(encoded).Success.Revision;
   }

   [Benchmark]
   public long NotificationCodecDecodeOnly()
      => SecretSyncNotificationCodec.Decode(_encodedNotification).Success.Revision;
}
